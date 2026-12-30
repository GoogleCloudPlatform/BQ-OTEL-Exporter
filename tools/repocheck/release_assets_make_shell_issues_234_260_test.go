// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func TestIssue234MakeParsingFixtureAndShellGaps(t *testing.T) {
	t.Parallel()

	t.Run("annotated_endef_and_nested_define_depth", func(t *testing.T) {
		mfAnnotated := "define HELPER\n\t@echo ok\nendef # end helper\nci: test\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfAnnotated, "test") {
			t.Fatal("annotated `endef # comment` failed to close define block and missed `ci: test` GOFLAGS")
		}
		mfNested := "define OUTER\ndefine INNER\n\t@echo inner\nendef # inner\nfake-ci: test\nendef # outer\nfake-ci: GOFLAGS = -run=^$$\n"
		if makefileSetsGOFLAGSForTarget(mfNested, "test") {
			t.Fatal("nested `define` exited prematurely on inner `endef` and falsely credited `fake-ci: test` inside outer define")
		}
		mfNestedAfter := "define OUTER\ndefine INNER\n\t@echo inner\nendef # inner\nendef # outer\nreal-ci: test\nreal-ci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfNestedAfter, "test") {
			t.Fatal("nested `define` over-skipped past outer `endef # outer` and missed `real-ci: test` GOFLAGS")
		}
		// Computed define name `define $(1)_COMMAND` nested inside outer define
		// must increment defineDepth so inner `endef` does not prematurely exit.
		mfComputedNested := "define OUTER\ndefine $(1)_COMMAND\n\t@echo inner\nendef # inner\nfake-ci: test\nendef # outer\nfake-ci: GOFLAGS = -run=^$$\n"
		if makefileSetsGOFLAGSForTarget(mfComputedNested, "test") {
			t.Fatal("computed nested `define $(1)_COMMAND` exited outer define prematurely")
		}
		mfComputedTop := "NAME = SUITES\noverride define $(NAME)\ntest\nendef # done\nSUITES = lint\nci: $(SUITES)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfComputedTop, "test") {
			t.Fatal("computed top-level `override define $(NAME)` did not mark expanded variable unresolved/override")
		}
	})

	t.Run("comment_backslash_continuation_vs_valid_continued_inline_recipe", func(t *testing.T) {
		commentCont := "test: # disabled \\\n  fmt ; $(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if recipes, ok := makefileTargetRecipeLines(commentCont, "test"); !ok || len(recipes) != 0 {
			t.Fatalf("makefileTargetRecipeLines credited continued-comment inline recipe: ok=%v recipes=%v", ok, recipes)
		}
		if spans := findActiveMakefileRuleSpansOK(strings.Split(commentCont, "\n"), "test"); len(spans) != 0 {
			t.Fatalf("findActiveMakefileRuleSpansOK credited continued-comment inline recipe: %+v", spans)
		}

		validCont := "test: fmt \\\n  vet ; $(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		recipes, ok := makefileTargetRecipeLines(validCont, "test")
		if !ok || len(recipes) != 1 || recipes[0] != "$(GOTEST) -race -cover -count=1 -timeout=25m ./..." {
			t.Fatalf("makefileTargetRecipeLines missed valid continued inline recipe: ok=%v recipes=%v", ok, recipes)
		}
		spans := findActiveMakefileRuleSpansOK(strings.Split(validCont, "\n"), "test")
		if len(spans) != 1 || !spans[0].hasInline || spans[0].recipeStart != 2 {
			t.Fatalf("findActiveMakefileRuleSpansOK unexpected span for valid continued inline recipe: %+v", spans)
		}

		escapedHashCont := "test: fmt \\#notcomment \\\n  vet ; $(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if recipes, ok := makefileTargetRecipeLines(escapedHashCont, "test"); !ok || len(recipes) != 1 {
			t.Fatalf("escaped `\\#` on continued header should not start a comment: ok=%v recipes=%v", ok, recipes)
		}
	})

	t.Run("second_expansion_through_variable", func(t *testing.T) {
		mfIndirect := ".SECONDEXPANSION:\nTARGET = test\nDEFERRED = $$(TARGET)\nci: $(DEFERRED)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfIndirect, "test") {
			t.Fatal("missed secondary expansion through recursive variable DEFERRED = $$(TARGET)")
		}
		mfSimple := ".SECONDEXPANSION:\nTARGET = test\nDEFERRED := $$(TARGET)\nci: $(DEFERRED)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfSimple, "test") {
			t.Fatal("missed secondary expansion through simple variable DEFERRED := $$(TARGET)")
		}
		mfSplitDollar := ".SECONDEXPANSION:\nD = $$\nTARGET = test\nci: $(D)(TARGET)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfSplitDollar, "test") {
			t.Fatal("missed secondary expansion through split dollar variable $(D)(TARGET)")
		}
		mfLiteral := ".SECONDEXPANSION:\noverride LITERAL = $$$$(NOT_A_VAR)\nunrelated: $(LITERAL)\nunrelated: GOFLAGS = -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfLiteral, "test") {
			t.Fatal("falsely flagged quadruple-dollar literal under .SECONDEXPANSION as unresolved")
		}
	})

	t.Run("override_variable_precedence", func(t *testing.T) {
		mfIgnoredPlain := "override SUITES = test\nSUITES = lint\nci: $(SUITES)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfIgnoredPlain, "test") {
			t.Fatal("plain assignment wrongly overwrote earlier `override SUITES = test`")
		}
		mfIgnoredAppend := "override SUITES := test\nSUITES += lint\nSUITES := fmt\nci: $(SUITES)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfIgnoredAppend, "test") {
			t.Fatal("plain assignments wrongly overwrote earlier `override SUITES := test`")
		}
		mfSecondOverrideWins := "override SUITES = test\noverride SUITES = lint\nunrelated: $(SUITES)\nunrelated: GOFLAGS = -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfSecondOverrideWins, "test") {
			t.Fatal("second `override SUITES = lint` should supersede earlier `override SUITES = test`")
		}
		// Plain `undefine` cannot clear an earlier `override` variable, while
		// `override undefine` clears it and allows subsequent redefinition.
		mfPlainUndefineIgnored := "override SUITES = test\nundefine SUITES\nci: $(SUITES)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfPlainUndefineIgnored, "test") {
			t.Fatal("plain `undefine SUITES` wrongly cleared earlier `override SUITES = test`")
		}
		mfOverrideUndefineClears := "override SUITES = test\noverride undefine SUITES\nSUITES = lint\nunrelated: $(SUITES)\nunrelated: GOFLAGS = -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfOverrideUndefineClears, "test") {
			t.Fatal("`override undefine SUITES` followed by `SUITES = lint` should not still point at test")
		}
		mfOverrideUndefineThenRestore := "override SUITES = test\noverride undefine SUITES\noverride SUITES = test\nci: $(SUITES)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfOverrideUndefineThenRestore, "test") {
			t.Fatal("`override SUITES = test` after `override undefine SUITES` was not restored")
		}
		// Conditional `override` inside `ifeq` must record uncertainty (not a
		// definite override that hides a subsequent plain assignment to JOB).
		mfCondOverrideJob := "ifeq ($(CI),1)\noverride JOB = other\nendif\nJOB = ci-job\n$(JOB): test\nci-job: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfCondOverrideJob, "test") {
			t.Fatal("conditional `override JOB = other` inside ifeq hid later `JOB = ci-job` and missed `ci-job: GOFLAGS`")
		}
		mfCondOverrideJobUnrelated := "ifeq ($(CI),1)\noverride JOB = other1\nendif\nJOB = other2\nci-$(JOB): test\nunrelated: export GOFLAGS := -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfCondOverrideJobUnrelated, "test") {
			t.Fatal("conditional `override JOB` with unrelated candidates falsely flagged unrelated target GOFLAGS")
		}
	})

	t.Run("fixture_generators_valid_syntax_and_non_noop", func(t *testing.T) {
		ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
		baseMF := testsupport.ReadRepoText(t, "Makefile")

		// 1a. makePrereqOnlyVetMakefile moves vet's prerequisites (e.g.
		// `generate`) ONTO the helper target (`vet: vet-go` + `vet-go: generate`)
		// so `$<` resolves and parallel `make -j vet` orders `generate -> vet-go -> vet`.
		vetWithGenerate := "fmt:\n\t$(GOCMD) fmt ./...\n\ngenerate:\n\t@echo gen\n\nvet: generate\n\t$(GOCMD) vet -vettool=./$< ./...\n"
		prereqOnly := makePrereqOnlyVetMakefile(t, vetWithGenerate)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(prereqOnly, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile left an active recipe on vet: %+v", spans)
		}
		var vetPrereqs []string
		for _, line := range makefileLogicalNonRecipeLines(prereqOnly) {
			tgts, prs, ok := parseMakefileRulePrereqs(line)
			if ok && slices.Contains(tgts, "vet") {
				vetPrereqs = append(vetPrereqs, prs...)
			}
		}
		if len(vetPrereqs) != 1 || vetPrereqs[0] == "generate" {
			t.Fatalf("expected vet to depend solely on its helper target (not directly on `generate`), got vetPrereqs=%v\n%s", vetPrereqs, prereqOnly)
		}
		helperName := vetPrereqs[0]
		if spans := findActiveMakefileRuleSpansOK(strings.Split(prereqOnly, "\n"), helperName); len(spans) != 1 {
			t.Fatalf("helper target %q missing active recipe: %+v\n%s", helperName, spans, prereqOnly)
		}
		var helperPrereqs []string
		for _, line := range makefileLogicalNonRecipeLines(prereqOnly) {
			tgts, prs, ok := parseMakefileRulePrereqs(line)
			if ok && slices.Contains(tgts, helperName) {
				helperPrereqs = append(helperPrereqs, prs...)
			}
		}
		if !slices.Contains(helperPrereqs, "generate") {
			t.Fatalf("helper target %q must own `generate` prerequisite for `$<` and `make -j`, got %v\n%s", helperName, helperPrereqs, prereqOnly)
		}

		// 1b. Already prerequisite-only `vet: generate go-vet` (arbitrary helper
		// name) preserves `generate` and `go-vet` and toggles cleanly without no-op.
		customDelegateMF := "fmt:\n\t$(GOCMD) fmt ./...\n\ngenerate:\n\t@echo gen\n\nvet: generate go-vet\n\ngo-vet:\n\t$(GOCMD) vet ./...\n"
		customToggled := makePrereqOnlyVetMakefile(t, customDelegateMF)
		if customToggled == customDelegateMF {
			t.Fatal("makePrereqOnlyVetMakefile produced a no-op on `vet: generate go-vet`")
		}
		if spans := findActiveMakefileRuleSpansOK(strings.Split(customToggled, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile added a recipe to prereq-only vet: %+v", spans)
		}
		var customPrereqs []string
		for _, line := range makefileLogicalNonRecipeLines(customToggled) {
			tgts, prs, ok := parseMakefileRulePrereqs(line)
			if ok && slices.Contains(tgts, "vet") {
				customPrereqs = append(customPrereqs, prs...)
			}
		}
		if !slices.Contains(customPrereqs, "generate") || !slices.Contains(customPrereqs, "go-vet") {
			t.Fatalf("makePrereqOnlyVetMakefile dropped prerequisites on `vet: generate go-vet`: got %v\n%s", customPrereqs, customToggled)
		}

		// 1c. Multi-`::` `vet::` rules stay double-colon everywhere (never mixing
		// `:` and `::`), move prerequisites onto each helper, and leave 0 recipes on vet.
		doubleColonVetMF := "fmt:\n\t$(GOCMD) fmt ./...\n\ngenerate:\n\t@echo gen\n\nvet:: generate\n\t@echo pre\n\nvet::\n\t$(GOCMD) vet ./...\n"
		dcPrereqOnly := makePrereqOnlyVetMakefile(t, doubleColonVetMF)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(dcPrereqOnly, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile left active recipe on double-colon vet: %+v\n%s", spans, dcPrereqOnly)
		}
		dcVetHeaders := 0
		var dcVetHelpers []string
		for _, line := range strings.Split(dcPrereqOnly, "\n") {
			tgts, dc, _, _, ok := parseMakefileTargetHeader(line)
			if ok && slices.Contains(tgts, "vet") {
				if !dc {
					t.Fatalf("makePrereqOnlyVetMakefile emitted invalid single-colon `vet:` alongside `vet::`: %q\n%s", line, dcPrereqOnly)
				}
				dcVetHeaders++
				if _, prs, okPr := parseMakefileRulePrereqs(line); okPr {
					dcVetHelpers = append(dcVetHelpers, prs...)
				}
			}
		}
		if dcVetHeaders != 2 || len(dcVetHelpers) != 2 || slices.Contains(dcVetHelpers, "generate") {
			t.Fatalf("unexpected double-colon vet rewrite: headers=%d helpers=%v\n%s", dcVetHeaders, dcVetHelpers, dcPrereqOnly)
		}
		dcHelperOwnsGenerate := false
		for _, h := range dcVetHelpers {
			for _, line := range makefileLogicalNonRecipeLines(dcPrereqOnly) {
				tgts, prs, ok := parseMakefileRulePrereqs(line)
				if ok && slices.Contains(tgts, h) && slices.Contains(prs, "generate") {
					dcHelperOwnsGenerate = true
				}
			}
		}
		if !dcHelperOwnsGenerate {
			t.Fatalf("double-colon vet helper did not receive `generate` prerequisite:\n%s", dcPrereqOnly)
		}

		// 1d. Mutually exclusive `ifeq`/`else` branches defining two `vet:` (or
		// `vet::`) rules are tracked as distinct active spans and both rewritten
		// cleanly into valid Make syntax with 0 recipes left on `vet`.
		condVetMF := "fmt:\n\t$(GOCMD) fmt ./...\n\ngenerate:\n\t@echo gen\n\nifeq ($(CI),1)\nvet: generate\n\t$(GOCMD) vet -shadow ./...\nelse\nvet:\n\t$(GOCMD) vet ./...\nendif\n"
		if spans := findActiveMakefileRuleSpansOK(strings.Split(condVetMF, "\n"), "vet"); len(spans) != 2 {
			t.Fatalf("expected 2 distinct active vet spans across ifeq/else branches, got %d: %+v", len(spans), spans)
		}
		condVetPrereqOnly := makePrereqOnlyVetMakefile(t, condVetMF)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(condVetPrereqOnly, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile left active recipe on conditional vet: %+v\n%s", spans, condVetPrereqOnly)
		}
		if !strings.Contains(condVetPrereqOnly, "\nelse\n") || !strings.Contains(condVetPrereqOnly, "\nendif") {
			t.Fatalf("makePrereqOnlyVetMakefile corrupted ifeq/else/endif framing:\n%s", condVetPrereqOnly)
		}
		// Re-running on repo Makefile (regardless of vet's checked-in shape) also works cleanly.
		repoVetPrereqOnly := makePrereqOnlyVetMakefile(t, baseMF)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(repoVetPrereqOnly, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile on repo Makefile left active recipe on vet: %+v", spans)
		}

		// 2a. convertMakefileTargetRulesToDoubleColon splits shared multi-target
		// headers (`lint test: fmt`) even when unindented `#` comments (including
		// backslash-continued comments) appear inside the recipe, preserving the
		// full recipe body for BOTH targets while keeping `lint` single-colon.
		sharedMF := "lint: fmt\n\nlint test: fmt\n\t@echo step1\n# unindented comment inside recipe\n# continued comment \\\n  still comment\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		converted := convertMakefileTargetRulesToDoubleColon(t, sharedMF, "test", "fmt")
		var lintSingle, lintDouble, testSingle, testDouble int
		for _, line := range strings.Split(converted, "\n") {
			targets, dc, _, _, ok := parseMakefileTargetHeader(line)
			if !ok {
				continue
			}
			if slices.Contains(targets, "lint") {
				if dc {
					lintDouble++
				} else {
					lintSingle++
				}
			}
			if slices.Contains(targets, "test") {
				if dc {
					testDouble++
				} else {
					testSingle++
				}
			}
		}
		if lintDouble != 0 || lintSingle != 2 || testSingle != 0 || testDouble != 1 {
			t.Fatalf("unexpected rule split after double-colon conversion: lintSingle=%d lintDouble=%d testSingle=%d testDouble=%d\n%s",
				lintSingle, lintDouble, testSingle, testDouble, converted)
		}
		wantRecipes := []string{"@echo step1", "$(GOTEST) -race -cover -count=1 -timeout=25m ./..."}
		if gotLint, ok := makefileTargetRecipeLines(converted, "lint"); !ok || !slices.Equal(gotLint, wantRecipes) {
			t.Fatalf("sibling target `lint` recipe truncated across `#` comment: ok=%v got=%v want=%v\n%s", ok, gotLint, wantRecipes, converted)
		}
		if gotTest, ok := makefileTargetRecipeLines(converted, "test"); !ok || !slices.Equal(gotTest, wantRecipes) {
			t.Fatalf("target `test` recipe truncated across `#` comment: ok=%v got=%v want=%v\n%s", ok, gotTest, wantRecipes, converted)
		}

		// 2b. Shared multi-target rule containing an unindented `ifeq`/`endif`
		// conditional inside the recipe keeps both the conditional block and
		// post-`endif` recipe lines on BOTH `check` and `test`.
		sharedCondMF := "check test: fmt\n\t@echo step1\nifeq ($(VERBOSE),1)\n\t@echo verbose\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		convertedCond := convertMakefileTargetRulesToDoubleColon(t, sharedCondMF, "test", "fmt")
		if gotCheck, ok := makefileTargetRecipeLines(convertedCond, "check"); !ok || !slices.Equal(gotCheck, wantRecipes) {
			t.Fatalf("sibling target `check` lost post-endif recipe lines: ok=%v got=%v want=%v\n%s", ok, gotCheck, wantRecipes, convertedCond)
		}
		if gotTest, ok := makefileTargetRecipeLines(convertedCond, "test"); !ok || !slices.Equal(gotTest, wantRecipes) {
			t.Fatalf("target `test` lost post-endif recipe lines: ok=%v got=%v want=%v\n%s", ok, gotTest, wantRecipes, convertedCond)
		}
		if strings.Count(convertedCond, "ifeq ($(VERBOSE),1)") != 2 || strings.Count(convertedCond, "\t@echo verbose") != 2 {
			t.Fatalf("expected conditional recipe block duplicated onto both check and test:\n%s", convertedCond)
		}

		// 3. replaceMakefileTargetRuleToggle and the full valid-variants suite
		// work cleanly even if the baseline Makefile ALREADY uses the advertised
		// inline `test:` recipe form (no no-op abort!).
		const (
			inlinePrimary = "test: fmt ; $(GOTEST) -race -cover -count=1 -timeout=25m ./..."
			inlineAlt     = "test: vet ; $(GOTEST) -race -cover -count=1 -timeout=25m ./..."
		)
		inlineBase := docsNormalizeEOL(baseMF)
		if !strings.Contains(inlineBase, "\n"+inlinePrimary+"\n") && !strings.HasSuffix(inlineBase, "\n"+inlinePrimary) {
			inlineBase = replaceMakefileTargetRule(t, inlineBase, "test", inlinePrimary)
		}
		toggled := replaceMakefileTargetRuleToggle(t, inlineBase, "test", inlinePrimary, inlineAlt)
		if !strings.Contains(toggled, inlineAlt) {
			t.Fatalf("replaceMakefileTargetRuleToggle did not switch to fallback inline recipe:\n%s", toggled)
		}
		toggledBack := replaceMakefileTargetRuleToggle(t, toggled, "test", inlinePrimary, inlineAlt)
		if !strings.Contains(toggledBack, inlinePrimary) {
			t.Fatalf("replaceMakefileTargetRuleToggle did not switch back to primary inline recipe:\n%s", toggledBack)
		}
		for _, tc := range buildCIBuildAndRaceTimeoutsValidVariants(t, ci, inlineBase) {
			if err := checkCIBuildAndRaceTimeouts(tc.ci, tc.makefile); err != nil {
				t.Fatalf("variant %q built from already-inline Makefile failed: %v", tc.name, err)
			}
		}
	})

	t.Run("shell_pushd_and_chain_and_brace_group_exits", func(t *testing.T) {
		pred := isBuildPlainRaceGoTest
		for _, tc := range []struct {
			name   string
			script string
			want   bool
		}{
			{
				name:   "pushd_and_pwd_then_standalone_popd_accepted",
				script: "pushd tools && pwd\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "pushd_and_pwd_semicolon_popd_accepted",
				script: "pushd tools >/dev/null && pwd >/dev/null; popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "pushd_and_chain_popd_still_rejected",
				script: "pushd tools && pwd && popd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "plain_brace_group_exit_1_rejected",
				script: "{ echo abort; exit 1; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "multiline_plain_brace_group_exit_1_rejected",
				script: "{\n  echo abort\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "or_guarded_brace_group_exit_1_accepted",
				script: "test -f go.mod || { echo missing; exit 1; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "multiline_or_guarded_brace_group_exit_1_accepted",
				script: "test -f go.mod || {\n  echo missing\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "if_wrapped_brace_group_exit_1_accepted",
				script: "if [ ! -f go.mod ]; then { echo missing; exit 1; }; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "brace_group_with_internal_or_exit_1_accepted",
				script: "{ echo check; test -f go.mod || exit 1; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "posix_function_brace_on_next_line_exit_1_accepted",
				script: "helper()\n{\n  echo err\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "bash_function_keyword_brace_on_next_line_exit_1_accepted",
				script: "function helper\n{\n  echo err\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "posix_function_brace_on_next_line_exit_0_still_rejected",
				script: "helper()\n{\n  exit 0\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "plain_brace_after_unrelated_line_still_rejected",
				script: "helper()\necho not_a_brace\n{\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_exec_replaces_shell_rejected",
				script: "pushd tools && exec true\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "top_level_exec_command_rejected",
				script: "exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "redirection_only_exec_accepted",
				script: "exec 3>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "subshell_exec_accepted",
				script: "( exec true )\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := activeShellHasMatchingGoTest(tc.script, pred)
				if err != nil {
					t.Fatalf("activeShellHasMatchingGoTest(%s): %v", tc.name, err)
				}
				if got != tc.want {
					t.Fatalf("activeShellHasMatchingGoTest(%s) = %v, want %v", tc.name, got, tc.want)
				}
			})
		}
	})
}

func TestIssue240MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("recipe_after_conditional_header", func(t *testing.T) {
		wantRace := []string{"$(GOTEST) -race -cover -count=1 -timeout=25m ./..."}

		// 1. Exhaustive ifeq/else header before shared tabbed recipe attaches.
		mfExhaustive := "ifeq ($(FOO),1)\ntest: vet\nelse\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfExhaustive, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("exhaustive conditional header dropped shared recipe: ok=%v got=%v want=%v", ok, got, wantRace)
		}
		spans := findActiveMakefileRuleSpansOK(strings.Split(mfExhaustive, "\n"), "test")
		if len(spans) != 1 || spans[0].headerIdx != 0 || spans[0].recipeStart != 5 || spans[0].recipeEnd != 6 {
			t.Fatalf("findActiveMakefileRuleSpansOK unexpected span for exhaustive conditional header: %+v", spans)
		}
		// Replacing the active recipe preserves the conditional header block intact.
		mutated := replaceMakefileTargetActiveRecipe(t, mfExhaustive, "test", "\t$(GOTEST) -race -cover -count=1 -timeout=30m ./...")
		if !strings.Contains(mutated, "ifeq ($(FOO),1)\ntest: vet\nelse\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=30m ./...") {
			t.Fatalf("replaceMakefileTargetActiveRecipe corrupted conditional header:\n%s", mutated)
		}

		// 2. Multi-branch ifeq / else ifeq / else header before shared recipe attaches.
		mfElseIf := "ifeq ($(FOO),1)\ntest: vet\nelse ifeq ($(FOO),2)\ntest: lint\nelse\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfElseIf, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("else-ifeq exhaustive conditional header dropped shared recipe: ok=%v got=%v want=%v", ok, got, wantRace)
		}

		// 3. Exhaustive double-colon conditional header before shared recipe attaches.
		mfDoubleColon := "ifeq ($(FOO),1)\ntest:: vet\nelse\ntest:: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfDoubleColon, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("double-colon conditional header dropped shared recipe: ok=%v got=%v want=%v", ok, got, wantRace)
		}

		// 4. Non-exhaustive conditional header (missing else, or else defines
		// another target) must NOT credit the shared race recipe unconditionally.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "missing_else",
				mf:   "ifeq ($(FOO),1)\ntest: vet\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "else_ifeq_without_plain_else",
				mf:   "ifeq ($(FOO),1)\ntest: vet\nelse ifeq ($(FOO),2)\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "else_declares_other_target",
				mf:   "ifeq ($(FOO),1)\ntest: vet\nelse\nother: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "mixed_single_and_double_colon",
				mf:   "ifeq ($(FOO),1)\ntest: vet\nelse\ntest:: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			got, _ := makefileTargetRecipeLines(tc.mf, "test")
			if makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("non-exhaustive conditional header %s falsely credited race recipe: got=%v", tc.name, got)
			}
		}

		// 5. Conversely, a later conditional header + `-short` recipe (whether
		// exhaustive or partial) or nested conditional override MUST override
		// an earlier valid race recipe (fail closed).
		baseRace := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "exhaustive_cond_header_short_override",
				mf:   baseRace + "\nifeq ($(FAST),1)\ntest: vet\nelse\ntest: lint\nendif\n\t$(GOTEST) -short ./...\n",
			},
			{
				name: "partial_cond_header_short_override_no_else",
				mf:   baseRace + "\nifeq ($(FAST),1)\ntest: vet\nendif\n\t$(GOTEST) -short ./...\n",
			},
			{
				name: "partial_cond_header_short_override_other_else",
				mf:   baseRace + "\nifeq ($(FAST),1)\ntest: vet\nelse\nother: fmt\nendif\n\t$(GOTEST) -short ./...\n",
			},
			{
				name: "nested_cond_branch_short_override_with_outer_else",
				mf:   baseRace + "\nifeq ($(A),1)\nifeq ($(B),1)\ntest: vet\n\t$(GOTEST) -short ./...\nendif\nelse\nother:\nendif\n",
			},
		} {
			got, _ := makefileTargetRecipeLines(tc.mf, "test")
			if makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("conditional override %s left earlier race recipe intact: got=%v", tc.name, got)
			}
		}

		// 6. Prerequisite-only conditional header with NO recipe after endif
		// preserves an earlier race recipe (GNU Make does not clear recipes
		// on prerequisite-only additions).
		mfPrereqOnlyCond := baseRace + "\nifdef EXTRA\ntest: vet\nendif\n"
		if got, ok := makefileTargetRecipeLines(mfPrereqOnlyCond, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("prereq-only conditional header wrongly cleared earlier race recipe: ok=%v got=%v", ok, got)
		}

		// 7. Pre-conditional race span does not swallow trailing `ifeq` line.
		mfPreCondSplit := baseRace + "ifeq ($(FAST),1)\ntest: vet\n\t$(GOTEST) -short ./...\nendif\n"
		splitSpans := findActiveMakefileRuleSpansOK(strings.Split(mfPreCondSplit, "\n"), "test")
		if len(splitSpans) != 2 || splitSpans[0].recipeEnd != 2 {
			t.Fatalf("pre-conditional span swallowed ifeq line or missed conditional span: %+v", splitSpans)
		}

		// 8. Inner partial `ifeq` (without `else`) inside an outer `ifeq`/`else`
		// must remain marked partial (`?` in condKey) and MUST NOT overwrite an
		// earlier unconditional span or be credited as unconditional.
		mfNestedPartial := baseRace + "\nifeq ($(A),1)\nifeq ($(B),1)\ntest: vet\nendif\nelse\ntest: fmt\nendif\n\t$(GOTEST) -short ./...\n"
		nestedSpans := findActiveMakefileRuleSpansOK(strings.Split(mfNestedPartial, "\n"), "test")
		if len(nestedSpans) != 2 || nestedSpans[0].condKey != "" || !strings.Contains(nestedSpans[1].condKey, "?") {
			t.Fatalf("nested partial ifeq inside outer ifeq/else wrongly treated as unconditional: %+v", nestedSpans)
		}
		if got, _ := makefileTargetRecipeLines(mfNestedPartial, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("nested partial ifeq override left earlier race recipe intact: got=%v", got)
		}
		mfNestedPartialOnly := "ifeq ($(A),1)\nifeq ($(B),1)\ntest: vet\nendif\nelse\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, _ := makefileTargetRecipeLines(mfNestedPartialOnly, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("nested partial ifeq without earlier rule falsely credited race recipe: got=%v", got)
		}
		nestedOnlySpans := findActiveMakefileRuleSpansOK(strings.Split(mfNestedPartialOnly, "\n"), "test")
		if len(nestedOnlySpans) != 1 || !strings.Contains(nestedOnlySpans[0].condKey, "?") {
			t.Fatalf("expected single partial span with '?' condKey for nested partial ifeq, got %+v", nestedOnlySpans)
		}

		// 9. `ifeq` / fake `test:` rules inside an unused `define...endef` body
		// must be ignored so they neither corrupt conditional depth nor override
		// real rules below.
		mfDefineWithUnclosedIfeq := "define UNUSED_SNIPPET\nifeq ($(FOO),1)\ntest:\n\t$(GOTEST) -short ./...\nendef\n\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfDefineWithUnclosedIfeq, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("define body containing unclosed ifeq corrupted real test rule: ok=%v got=%v", ok, got)
		}
		defSpans := findActiveMakefileRuleSpansOK(strings.Split(mfDefineWithUnclosedIfeq, "\n"), "test")
		if len(defSpans) != 1 || defSpans[0].headerIdx != 6 || defSpans[0].condKey != "" {
			t.Fatalf("findActiveMakefileRuleSpansOK was corrupted by define body ifeq: %+v", defSpans)
		}

		// 10. Tab-indented `define` inside a rule context is a recipe line (does
		// NOT open a Make `define` block), while tab-indented `define` outside
		// any rule context IS a real Make `define` directive (so fake `test:` or
		// unclosed `ifeq` inside it is skipped cleanly).
		mfTabDefineRecipe := "other:\n\tdefine foo\n\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfTabDefineRecipe, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("tab-indented `\\tdefine foo` recipe line swallowed later test rule: ok=%v got=%v", ok, got)
		}
		tabDefSpans := findActiveMakefileRuleSpansOK(strings.Split(mfTabDefineRecipe, "\n"), "test")
		if len(tabDefSpans) != 1 || tabDefSpans[0].headerIdx != 3 {
			t.Fatalf("findActiveMakefileRuleSpansOK was corrupted by tab-indented define recipe: %+v", tabDefSpans)
		}
		if firstSpan, ok := findFirstMakefileTargetHeaderSpan(strings.Split(mfTabDefineRecipe, "\n"), "test"); !ok || firstSpan.headerIdx != 3 {
			t.Fatalf("findFirstMakefileTargetHeaderSpan was corrupted by tab-indented define recipe: ok=%v span=%+v", ok, firstSpan)
		}

		mfTopLevelTabDefineFakeTest := "A := 1\n\tdefine UNUSED_SNIPPET\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nendef\n"
		if got, ok := makefileTargetRecipeLines(mfTopLevelTabDefineFakeTest, "test"); ok || len(got) != 0 {
			t.Fatalf("top-level `\\tdefine` outside any rule falsely credited test inside define body: ok=%v got=%v", ok, got)
		}
		if spans := findActiveMakefileRuleSpansOK(strings.Split(mfTopLevelTabDefineFakeTest, "\n"), "test"); len(spans) != 0 {
			t.Fatalf("findActiveMakefileRuleSpansOK falsely credited test inside top-level `\\tdefine`: %+v", spans)
		}
		if span, ok := findFirstMakefileTargetHeaderSpan(strings.Split(mfTopLevelTabDefineFakeTest, "\n"), "test"); ok {
			t.Fatalf("findFirstMakefileTargetHeaderSpan falsely credited test inside top-level `\\tdefine`: %+v", span)
		}

		mfTopLevelTabDefineUnclosedIfeq := "A := 1\n\tdefine FOO\nifeq ($(X),1)\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfTopLevelTabDefineUnclosedIfeq, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("top-level `\\tdefine` containing unclosed ifeq corrupted real test rule below: ok=%v got=%v", ok, got)
		}
		topTabSpans := findActiveMakefileRuleSpansOK(strings.Split(mfTopLevelTabDefineUnclosedIfeq, "\n"), "test")
		if len(topTabSpans) != 1 || topTabSpans[0].headerIdx != 4 || topTabSpans[0].condKey != "" {
			t.Fatalf("findActiveMakefileRuleSpansOK was corrupted by top-level `\\tdefine` unclosed ifeq: %+v", topTabSpans)
		}

		// 11. Optional `test-summary:` inside `ifdef` immediately after a valid
		// race recipe (with or without a trailing post-endif recipe line) must
		// NOT drop the committed race command.
		mfOptionalSummary := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifdef STEP_SUMMARY\ntest-summary:\n\t@echo done\nendif\n"
		if got, ok := makefileTargetRecipeLines(mfOptionalSummary, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("optional test-summary inside ifdef dropped earlier race recipe: ok=%v got=%v", ok, got)
		}
		mfOptionalSummaryTrailing := mfOptionalSummary + "\t@echo after-summary\n"
		if got, ok := makefileTargetRecipeLines(mfOptionalSummaryTrailing, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("optional test-summary inside ifdef followed by trailing tab line wiped earlier race recipe: ok=%v got=%v", ok, got)
		}

		// 12. Evaluated `define` body that defines a recipe-bearing single-colon
		// override for `test:` (even conditionally under `ifeq`) MUST fail closed,
		// whereas an unused `define` or an evaluated `define` targeting another
		// rule stays accepted.
		mfEvalOverride := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\n\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n\nifeq ($(FAST),1)\n$(eval $(FAST_TEST))\nendif\n"
		if got, _ := makefileTargetRecipeLines(mfEvalOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("evaluated define FAST_TEST overriding test: failed open: got=%v", got)
		}
		mfEvalParamOverride := "define MAKE_SHORT\n$(1):\n\t$(GOTEST) -short ./...\nendef\n\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(call MAKE_SHORT,test))\n"
		if got, _ := makefileTargetRecipeLines(mfEvalParamOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("evaluated parameterized define overriding test: failed open: got=%v", got)
		}
		mfEvalOtherTarget := "define OTHER_RULE\nother:\n\t@echo hi\nendef\n\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(OTHER_RULE))\n"
		if got, ok := makefileTargetRecipeLines(mfEvalOtherTarget, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("evaluated define for unrelated target wrongly rejected test: ok=%v got=%v", ok, got)
		}
		// 13. Parameterized build templates (`bin/$(1):`) with concrete args or
		// `$(foreach ...)` must NOT false-positive on `test:`, while continued
		// `$(eval \...)`, continued target headers (`lint \\\ntest:`), continued
		// define headers/recipes, and inline `$(eval $(if $(FAST),test: ; ...))`
		// must all be handled cleanly.
		mfParamBuildConcrete := "define BUILD_BIN\nbin/$(1):\n\tgo build ./cmd/$(1)\nendef\n$(eval $(call BUILD_BIN,collector))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfParamBuildConcrete, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("parameterized build rule bin/$(1) falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfParamBuildForeach := "define BUILD_BIN\nbin/$(1):\n\tgo build ./cmd/$(1)\nendef\n$(foreach c,col exp,$(eval $(call BUILD_BIN,$(c))))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfParamBuildForeach, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("foreach parameterized build rule bin/$(1) falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfContinuedTargetBeforeColon := "lint \\\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfContinuedTargetBeforeColon, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("backslash-continued target list before colon missed test recipe: ok=%v got=%v", ok, got)
		}
		mfContinuedEvalOverride := "define FAST_TEST\ntest \\\ncheck: fmt \\\n  ; $(GOTEST) -short ./...\nendef\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval \\\n  $(FAST_TEST))\n"
		if got, _ := makefileTargetRecipeLines(mfContinuedEvalOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("backslash-continued eval / define target override failed open: got=%v", got)
		}
		mfInlineIfEvalOverride := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(if $(FAST),test: ; $(GOTEST) -short ./...))\n"
		if got, _ := makefileTargetRecipeLines(mfInlineIfEvalOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("inline $(eval $(if ...)) test override failed open: got=%v", got)
		}
		mfInlineIfEvalHarmless := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(if $(FAST),other: ; @echo ok))\n"
		if got, ok := makefileTargetRecipeLines(mfInlineIfEvalHarmless, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("harmless inline $(eval $(if ...)) falsely rejected test: ok=%v got=%v", ok, got)
		}
		// 14. Backslash-continued conditionals (`ifeq ($(FAST), \\\n  1)`),
		// continued conditional evals (`ifeq ($(A), \\\n  $(eval $(FAST_TEST)))`),
		// variable assignments containing `;` before `\` (`WRAP = $(if ,a); \\\n\t$(FAST_TEST)`),
		// and generative `$(eval $(strip ...))` / `$(eval $(subst ...))` rule overrides.
		mfContIfeqOverride := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifeq ($(FAST), \\\n      1)\ntest:\n\t$(GOTEST) -short ./...\nendif\n"
		if got, _ := makefileTargetRecipeLines(mfContIfeqOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("backslash-continued ifeq override failed open: got=%v", got)
		}
		mfContIfeqEvalOverride := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifeq ($(A), \\\n      $(eval $(FAST_TEST)))\nendif\n"
		if got, _ := makefileTargetRecipeLines(mfContIfeqEvalOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("backslash-continued ifeq containing $(eval $(FAST_TEST)) failed open: got=%v", got)
		}
		mfWrapSemiContOverride := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nWRAP = $(if ,a); \\\n\t$(FAST_TEST)\n$(eval $(WRAP))\n"
		if got, _ := makefileTargetRecipeLines(mfWrapSemiContOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("WRAP assignment with `;` before `\\` continuation failed open: got=%v", got)
		}
		mfEvalStripOverride := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(strip test: ; $(GOTEST) -short ./...))\n"
		if got, _ := makefileTargetRecipeLines(mfEvalStripOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(eval $(strip ...)) rule override failed open: got=%v", got)
		}
		mfEvalSubstOverride := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(subst X,test,X: ; $(GOTEST) -short ./...))\n"
		if got, _ := makefileTargetRecipeLines(mfEvalSubstOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(eval $(subst ...)) rule override failed open: got=%v", got)
		}
		mfNonEvalSubstHarmless := "FOO := $(subst X,test,X)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfNonEvalSubstHarmless, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("harmless non-eval $(subst ...) falsely rejected test: ok=%v got=%v", ok, got)
		}
		// 15. Recursive module-root helper whose argument grows on each call
		// (`.`, `./..`, `./../..`) must terminate rapidly without hanging or
		// rejecting valid Makefiles, and `addprefix` / `foreach` binary path
		// construction must not false-positive.
		mfRecursiveFindRoot := "find-root = $(if $(wildcard $(1)/go.mod),$(1),$(if $(filter /,$(realpath $(1))),,$(call find-root,$(1)/..)))\nROOT := $(call find-root,.)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfRecursiveFindRoot, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("recursive find-root helper rejected valid test target: ok=%v got=%v", ok, got)
		}
		if makefileSetsGOFLAGSForTarget(mfRecursiveFindRoot, "test") {
			t.Fatal("recursive find-root helper falsely flagged GOFLAGS")
		}
		mfAddprefixEval := "TOOLS := bq-otel-validate bq-otel-testbench\n$(eval TOOL_BINS := $(addprefix bin/,$(TOOLS)))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfAddprefixEval, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("$(eval TOOL_BINS := $(addprefix bin/,$(TOOLS))) falsely rejected test: ok=%v got=%v", ok, got)
		}
		if makefileSetsGOFLAGSForTarget(mfAddprefixEval, "test") {
			t.Fatal("$(eval TOOL_BINS := $(addprefix bin/,$(TOOLS))) falsely flagged GOFLAGS")
		}
		// 16. Source order for evaluated single-colon rule overrides: in GNU
		// Make the last single-colon recipe in read order wins, so prepending
		// an evaluated `FAST_TEST` (via `$(eval ...)`, `$(call apply,...)`,
		// 9+ `apply` calls, or standalone `$(FAST_RULE)`) BEFORE the explicit
		// race `test:` rule stays accepted, while placing any of those AFTER
		// `test:` (or inside a recipe, which runs after Makefile parsing) MUST
		// fail closed.
		mfEvalBeforeAccepted := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\n$(eval $(FAST_TEST))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfEvalBeforeAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("$(eval $(FAST_TEST)) before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfEvalAfterRejected := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(FAST_TEST))\n"
		if got, _ := makefileTargetRecipeLines(mfEvalAfterRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(eval $(FAST_TEST)) after explicit race test: failed open: got=%v", got)
		}
		mfEvalAfterWithTrailingPrereqOnly := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(FAST_TEST))\ntest: fmt\n"
		if got, _ := makefileTargetRecipeLines(mfEvalAfterWithTrailingPrereqOnly, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(eval $(FAST_TEST)) after explicit race test: followed by prereq-only test: fmt failed open: got=%v", got)
		}
		mfRecipeTimeEvalRejected := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\nprep:\n\t$(eval $(FAST_TEST))\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, _ := makefileTargetRecipeLines(mfRecipeTimeEvalRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("recipe-time $(eval $(FAST_TEST)) failed open: got=%v", got)
		}
		mfApplyCallBeforeAccepted := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\napply = $(eval $(1))\n$(call apply,$(FAST_TEST))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfApplyCallBeforeAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("$(call apply,$(FAST_TEST)) before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfApplyCallOverride := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\napply = $(eval $(1))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(call apply,$(FAST_TEST))\n"
		if got, _ := makefileTargetRecipeLines(mfApplyCallOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(call apply,$(FAST_TEST)) after explicit race test: failed open: got=%v", got)
		}
		var nineApplyBeforeAccepted strings.Builder
		nineApplyBeforeAccepted.WriteString("define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\napply = $(eval $(1))\n")
		for i := 1; i <= 8; i++ {
			fmt.Fprintf(&nineApplyBeforeAccepted, "$(call apply,r%d: ; @true) ", i)
		}
		nineApplyBeforeAccepted.WriteString("$(call apply,$(FAST_TEST))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		if got, ok := makefileTargetRecipeLines(nineApplyBeforeAccepted.String(), "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("9 $(call apply,...) calls before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		var nineApplyOverride strings.Builder
		nineApplyOverride.WriteString("define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\napply = $(eval $(1))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		for i := 1; i <= 8; i++ {
			fmt.Fprintf(&nineApplyOverride, "$(call apply,r%d: ; @true) ", i)
		}
		nineApplyOverride.WriteString("$(call apply,$(FAST_TEST))\n")
		if got, _ := makefileTargetRecipeLines(nineApplyOverride.String(), "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("9th $(call apply,$(FAST_TEST)) after explicit race test: hitting per-template cap failed open: got=%v", got)
		}
		mfStandaloneCallBeforeAccepted := "make_rule = $(1): ; $(GOTEST) -short ./...\n$(call make_rule,test)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfStandaloneCallBeforeAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("standalone top-level $(call make_rule,test) before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfStandaloneCallRule := "make_rule = $(1): ; $(GOTEST) -short ./...\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(call make_rule,test)\n"
		if got, _ := makefileTargetRecipeLines(mfStandaloneCallRule, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("standalone top-level $(call make_rule,test) after explicit race test: failed open: got=%v", got)
		}
		mfStandaloneVarRuleBeforeAccepted := "FAST_RULE = test: ; $(GOTEST) -short ./...\n$(FAST_RULE)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfStandaloneVarRuleBeforeAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("standalone top-level $(FAST_RULE) before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfStandaloneVarRuleAfterRejected := "FAST_RULE = test: ; $(GOTEST) -short ./...\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(FAST_RULE)\n"
		if got, _ := makefileTargetRecipeLines(mfStandaloneVarRuleAfterRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("standalone top-level $(FAST_RULE) after explicit race test: failed open: got=%v", got)
		}
		// 17. Assignment flavor & evaluation timing for rule overrides:
		// unused recursive `=` containing `$(eval ...)` stays deferred (never
		// executes), whereas immediate `:=` / `::=` / `!=` / `+=` on simple
		// vars expands its RHS at parse time (honoring source order before vs
		// after the explicit `test:` rule).
		mfUnusedRecursiveEvalRule := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nUNUSED = $(eval test: ; $(GOTEST) -short ./...)\n"
		if got, ok := makefileTargetRecipeLines(mfUnusedRecursiveEvalRule, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("unused recursive `=` with $(eval ...) falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfImmediateAssignMacroBeforeAccepted := "mk_fast = $(eval test: ; $(GOTEST) -short ./...)\nREADY := $(mk_fast)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfImmediateAssignMacroBeforeAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("immediate `:= $(mk_fast)` before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfImmediateAssignMacroAfterRejected := "mk_fast = $(eval test: ; $(GOTEST) -short ./...)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nREADY := $(mk_fast)\n"
		if got, _ := makefileTargetRecipeLines(mfImmediateAssignMacroAfterRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("immediate `:= $(mk_fast)` after explicit race test: failed open: got=%v", got)
		}
		mfImmediateDefineAfterRejected := "mk_fast = $(eval test: ; $(GOTEST) -short ./...)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine READY :=\n$(mk_fast)\nendef\n"
		if got, _ := makefileTargetRecipeLines(mfImmediateDefineAfterRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("immediate `define READY :=` after explicit race test: failed open: got=%v", got)
		}
		mfSimpleAppendAfterRejected := "mk_fast = $(eval test: ; $(GOTEST) -short ./...)\nREADY := init\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nREADY += $(mk_fast)\n"
		if got, _ := makefileTargetRecipeLines(mfSimpleAppendAfterRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`+=` on simple var after explicit race test: failed open: got=%v", got)
		}
		mfRecursiveAppendAfterAccepted := "mk_fast = $(eval test: ; $(GOTEST) -short ./...)\nLAZY = init\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nLAZY += $(mk_fast)\n"
		if got, ok := makefileTargetRecipeLines(mfRecursiveAppendAfterAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("unused `+=` on recursive var falsely rejected test: ok=%v got=%v", ok, got)
		}
		// 18. Round-6 rule-override checks: CLI-overridable computed template
		// name, frozen `:=` copy cleared before eval, and plain assignment
		// unable to erase an earlier `override define`.
		mfComputedRuleCLIOverride := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest:\n\t$(GOTEST) -short ./...\nendef\nPROFILE := FULL\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $($(PROFILE)_RULE))\n"
		if got, _ := makefileTargetRecipeLines(mfComputedRuleCLIOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("CLI-overridable `$(eval $($(PROFILE)_RULE))` failed open: got=%v", got)
		}
		mfComputedRuleOverrideClean := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest:\n\t$(GOTEST) -short ./...\nendef\noverride PROFILE := FULL\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $($(PROFILE)_RULE))\n"
		if got, ok := makefileTargetRecipeLines(mfComputedRuleOverrideClean, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("`override PROFILE := FULL` computed rule eval falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfFrozenSavedRuleCleared := "CURRENT_RULE = test: ; $(GOTEST) -short ./...\nSAVED_RULE := $(CURRENT_RULE)\nCURRENT_RULE =\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED_RULE))\n"
		if got, _ := makefileTargetRecipeLines(mfFrozenSavedRuleCleared, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("frozen `SAVED_RULE := $(CURRENT_RULE)` after `CURRENT_RULE =` failed open: got=%v", got)
		}
		mfOverrideDefineRuleNotErased := "override define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\nFAST_TEST =\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(FAST_TEST))\n"
		if got, _ := makefileTargetRecipeLines(mfOverrideDefineRuleNotErased, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("plain `FAST_TEST =` wrongly erased earlier `override define FAST_TEST`: got=%v", got)
		}
		mfValueDeferredEvalRule := "CURRENT_RULE = $(eval test: ; $(GOTEST) -short ./...)\nSAVED_RULE := $(value CURRENT_RULE)\nCURRENT_RULE =\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED_RULE))\n"
		if got, _ := makefileTargetRecipeLines(mfValueDeferredEvalRule, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`SAVED_RULE := $(value CURRENT_RULE)` deferring $(eval ...) until after test: failed open: got=%v", got)
		}
		mfValueDeferredLatePayload := "CURRENT_RULE = $(PAYLOAD_RULE)\nSAVED_RULE := $(value CURRENT_RULE)\nCURRENT_RULE =\nPAYLOAD_RULE = test: ; $(GOTEST) -short ./...\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED_RULE))\n"
		if got, _ := makefileTargetRecipeLines(mfValueDeferredLatePayload, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`SAVED_RULE := $(value CURRENT_RULE)` deferring late-defined $(PAYLOAD_RULE) failed open: got=%v", got)
		}
		mfValueUnusedEvalRuleAccepted := "CURRENT_RULE = $(eval test: ; $(GOTEST) -short ./...)\nSAVED_RULE := $(value CURRENT_RULE)\nCURRENT_RULE =\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfValueUnusedEvalRuleAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("unused `SAVED_RULE := $(value CURRENT_RULE)` falsely rejected test: ok=%v got=%v", ok, got)
		}
		// 19. Round-7 rule-override checks: `override define` in one branch
		// must NOT hide plain `define` in the mutually exclusive `else` branch,
		// and `apply = $(eval $($(PROFILE)_RULE))` invoked via `$(apply)` /
		// `$(call apply)` / nested `outer = $(apply)` must resolve CLI-overridable
		// profiles while honoring `override PROFILE := FULL`.
		mfOverrideBranchDoesNotHideElseRule := "ifeq ($(PROFILE),full)\noverride define TEST_RULE\nSAFE := 1\nendef\nelse\ndefine TEST_RULE\ntest:\n\t$(GOTEST) -short ./...\nendef\nendif\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TEST_RULE))\n"
		if got, _ := makefileTargetRecipeLines(mfOverrideBranchDoesNotHideElseRule, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`override define` in ifeq hid plain `define` rule override in else: got=%v", got)
		}
		mfWrappedApplyComputedRuleRejected := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest:\n\t$(GOTEST) -short ./...\nendef\nPROFILE := FULL\napply = $(eval $($(PROFILE)_RULE))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(apply)\n"
		if got, _ := makefileTargetRecipeLines(mfWrappedApplyComputedRuleRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("wrapped `apply = $(eval $($(PROFILE)_RULE))` invoked via `$(apply)` failed open: got=%v", got)
		}
		mfWrappedApplyComputedRuleOverrideAccepted := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest:\n\t$(GOTEST) -short ./...\nendef\noverride PROFILE := FULL\napply = $(eval $($(PROFILE)_RULE))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(apply)\n"
		if got, ok := makefileTargetRecipeLines(mfWrappedApplyComputedRuleOverrideAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("wrapped `apply` with `override PROFILE := FULL` falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfCallApplyDoubleDollarComputedRuleRejected := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest: ; $(GOTEST) -short ./...\nendef\nPROFILE := FULL\napply = $(1)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(call apply,$$($(PROFILE)_RULE)))\n"
		if got, _ := makefileTargetRecipeLines(mfCallApplyDoubleDollarComputedRuleRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`$(eval $(call apply,$$($(PROFILE)_RULE)))` dropped isPattern and failed open: got=%v", got)
		}
		mfApplyComputedRuleOverrideDynamicRescanAccepted := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest: ; $(GOTEST) -short ./...\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_RULE)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(apply))\n"
		if got, ok := makefileTargetRecipeLines(mfApplyComputedRuleOverrideDynamicRescanAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("`override PROFILE := FULL` with `apply = $($(PROFILE)_RULE)` falsely rejected test: ok=%v got=%v", ok, got)
		}
		// 20. Round-8 Item 4: computed target headers (`$(QUICK_TARGET):`)
		// after an explicit or exhaustive-conditional `test:` race recipe must
		// fail closed when `QUICK_TARGET` can bind `test` (`?=` or non-`override`
		// `:=`), while `override QUICK_TARGET := smoke` stays accepted.
		mfComputedRuleQmarkOverrideRejected := "QUICK_TARGET ?= test\nifeq ($(CI),1)\ntest: vet\nelse\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(QUICK_TARGET):\n\t$(GOTEST) -short ./...\n"
		if got, _ := makefileTargetRecipeLines(mfComputedRuleQmarkOverrideRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`QUICK_TARGET ?= test` + later `$(QUICK_TARGET):` failed open: got=%v", got)
		}
		mfComputedRuleCLIOverrideRejected := "QUICK_TARGET := smoke\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(QUICK_TARGET):\n\t$(GOTEST) -short ./...\n"
		if got, _ := makefileTargetRecipeLines(mfComputedRuleCLIOverrideRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("non-override `QUICK_TARGET := smoke` + later `$(QUICK_TARGET):` failed open: got=%v", got)
		}
		mfComputedRuleOverrideUnrelatedAccepted := "override QUICK_TARGET := smoke\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(QUICK_TARGET):\n\t$(GOTEST) -short ./...\n"
		if got, ok := makefileTargetRecipeLines(mfComputedRuleOverrideUnrelatedAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("`override QUICK_TARGET := smoke` + later `$(QUICK_TARGET):` falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfComputedMixedSingleAndDoubleColonRejected := "QUICK_TARGET ?= test\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(QUICK_TARGET)::\n\t$(GOTEST) -short ./...\n"
		if got, _ := makefileTargetRecipeLines(mfComputedMixedSingleAndDoubleColonRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("mixed single-colon `test:` + computed double-colon `$(QUICK_TARGET)::` failed open: got=%v", got)
		}
		mfComputedOverrideDoubleColonUnrelatedAccepted := "override QUICK_TARGET := smoke\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(QUICK_TARGET)::\n\t$(GOTEST) -short ./...\n"
		if got, ok := makefileTargetRecipeLines(mfComputedOverrideDoubleColonUnrelatedAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("`override QUICK_TARGET := smoke` + `$(QUICK_TARGET)::` falsely rejected test: ok=%v got=%v", ok, got)
		}
		var manyFindRoot strings.Builder
		manyFindRoot.WriteString("find-root = $(if $(wildcard $(1)/go.mod),$(1),$(if $(filter /,$(realpath $(1))),,$(call find-root,$(1)/..)))\n")
		for i := 1; i <= 12; i++ {
			fmt.Fprintf(&manyFindRoot, "ROOT_%d := $(call find-root,.)\n", i)
		}
		manyFindRoot.WriteString("test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		if got, ok := makefileTargetRecipeLines(manyFindRoot.String(), "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("12 repeated recursive find-root calls rejected valid test target: ok=%v got=%v", ok, got)
		}
		if makefileSetsGOFLAGSForTarget(manyFindRoot.String(), "test") {
			t.Fatal("12 repeated recursive find-root calls falsely flagged GOFLAGS")
		}
	})

	t.Run("embedded_variable_target_candidates", func(t *testing.T) {
		// Embedded `$(SUITE)` in ancestor target attributes `ci-quick: GOFLAGS` to `test`.
		mfParen := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nci-$(SUITE): test\nci-quick: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfParen, "test") {
			t.Fatal("missed GOFLAGS on ci-quick when ancestor is ci-$(SUITE): test")
		}
		// Brace syntax `${SUITE}` and multi-var `$(PREFIX)-$(SUITE)`.
		mfBrace := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nPREFIX = ci\n$(PREFIX)-${SUITE}: test\nci-full: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfBrace, "test") {
			t.Fatal("missed GOFLAGS on ci-full when ancestor is $(PREFIX)-${SUITE}: test")
		}
		// Simple `:=` variable built from an embedded conditional variable.
		mfSimple := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nJOB := ci-$(SUITE)\n$(JOB): test\nci-quick: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfSimple, "test") {
			t.Fatal("missed GOFLAGS on ci-quick when JOB := ci-$(SUITE)")
		}
		// Symmetric case: target-specific GOFLAGS itself uses embedded variable.
		mfSym := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nci-quick: test\nci-$(SUITE): GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfSym, "test") {
			t.Fatal("missed GOFLAGS when target-specific assignment is ci-$(SUITE): GOFLAGS = ...")
		}
		// Non-`override` `SUITE` can be overridden via `make SUITE=lint ci-lint`,
		// handing `ci-lint`'s GOFLAGS to `test`, whereas `override SUITE` (or a
		// non-matching `lint:` target outside the `ci-` prefix) cannot reach `test`.
		mfNonOverrideSuiteCLI := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nci-$(SUITE): test\nci-lint: export GOFLAGS := -mod=readonly\n"
		if !makefileSetsGOFLAGSForTarget(mfNonOverrideSuiteCLI, "test") {
			t.Fatal("non-override `ci-$(SUITE): test` missed CLI override `make SUITE=lint ci-lint`")
		}
		mfOverrideUnrelated := "ifeq ($(FAST),1)\noverride SUITE = quick\nelse\noverride SUITE = full\nendif\nci-$(SUITE): test\nci-lint: export GOFLAGS := -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfOverrideUnrelated, "test") {
			t.Fatal("falsely flagged unrelated ci-lint GOFLAGS on override ci-$(SUITE): test")
		}
		mfPrefixDisjointUnrelated := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nci-$(SUITE): test\nlint: export GOFLAGS := -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfPrefixDisjointUnrelated, "test") {
			t.Fatal("falsely flagged prefix-disjoint lint GOFLAGS on ci-$(SUITE): test")
		}
		// Cyclic variables must terminate cleanly without looping.
		mfCycle := "A = $(B)\nB = $(A)\nci-$(A): test\nunrelated: GOFLAGS = -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfCycle, "test") {
			t.Fatal("cyclic embedded variable falsely matched unrelated target")
		}
		// Read-time immediate variable binding: reassigning SUITE after
		// `ci-$(SUITE): export GOFLAGS := -short` must NOT hide the earlier match.
		mfReadTime := "SUITE := unit\nci-$(SUITE): test\nci-$(SUITE): export GOFLAGS := -short\nSUITE := lint\n"
		if !makefileSetsGOFLAGSForTarget(mfReadTime, "test") {
			t.Fatal("late SUITE := lint overwrite hid earlier read-time ci-$(SUITE): export GOFLAGS := -short")
		}
		// Conversely, GOFLAGS bound at read time to an unrelated earlier value
		// with `override` (so `make SUITE=unit` cannot override it) before
		// SUITE is reassigned for `test` must NOT falsely trigger, whereas
		// non-`override` `SUITE := smoke` + `integration-$(SUITE): export GOFLAGS := -short`
		// MUST fail closed because `make SUITE=test integration-test` overrides `:=`.
		mfReadTimeClean := "override SUITE := lint\nci-$(SUITE): export GOFLAGS := -mod=readonly\noverride SUITE := unit\nci-$(SUITE): test\n"
		if makefileSetsGOFLAGSForTarget(mfReadTimeClean, "test") {
			t.Fatal("read-time override ci-lint GOFLAGS falsely attributed to later ci-unit: test")
		}
		mfSimpleCLIOverride := "SUITE := smoke\nintegration-$(SUITE): export GOFLAGS := -short\nintegration-test:\n\tgo test -tags=integration -race ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfSimpleCLIOverride, "integration-test") {
			t.Fatal("non-override `SUITE := smoke` + `integration-$(SUITE): export GOFLAGS := -short` ignored command-line override `make SUITE=test integration-test`")
		}
		mfOverrideBlocksCLI := "override SUITE := smoke\nintegration-$(SUITE): export GOFLAGS := -short\nintegration-test:\n\tgo test -tags=integration -race ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOverrideBlocksCLI, "integration-test") {
			t.Fatal("`override SUITE := smoke` should not be treated as CLI-overridable onto integration-test")
		}
		mfOverrideCapturesNonOverrideCLI := "SUITE := smoke\noverride TARGET_NAME := integration-$(SUITE)\n$(TARGET_NAME): export GOFLAGS := -short\nintegration-test:\n\tgo test -tags=integration -race ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfOverrideCapturesNonOverrideCLI, "integration-test") {
			t.Fatal("`override TARGET_NAME := integration-$(SUITE)` missed CLI override `make SUITE=test integration-test`")
		}
		mfOverrideCapturesOverrideClean := "override SUITE := smoke\noverride TARGET_NAME := integration-$(SUITE)\n$(TARGET_NAME): export GOFLAGS := -short\nintegration-test:\n\tgo test -tags=integration -race ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOverrideCapturesOverrideClean, "integration-test") {
			t.Fatal("`override SUITE := smoke` + `override TARGET_NAME := integration-$(SUITE)` falsely flagged integration-test")
		}
		// Candidate expansion exceeding maxMakeCandidates (64) must propagate
		// overflow and fail closed rather than silently dropping candidate #128.
		var overflowVars strings.Builder
		for i := 1; i <= 7; i++ {
			fmt.Fprintf(&overflowVars, "ifeq ($(F%d),1)\nV%d = a\nelse\nV%d = b\nendif\n", i, i, i)
		}
		overflowPrefix := overflowVars.String()
		mfOverflowAncestor := overflowPrefix + "$(V1)-$(V2)-$(V3)-$(V4)-$(V5)-$(V6)-$(V7): test\nb-b-b-b-b-b-b: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfOverflowAncestor, "test") {
			t.Fatal("candidate expansion overflow (>64) silently dropped b-b-b-b-b-b-b ancestor GOFLAGS")
		}
		mfOverflowLHS := overflowPrefix + "b-b-b-b-b-b-b: test\n$(V1)-$(V2)-$(V3)-$(V4)-$(V5)-$(V6)-$(V7): GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfOverflowLHS, "test") {
			t.Fatal("candidate expansion overflow (>64) on target-specific GOFLAGS LHS did not fail closed")
		}
		mfOverflowClean := overflowPrefix + "$(V1)-$(V2)-$(V3)-$(V4)-$(V5)-$(V6)-$(V7): test\nb-b-b-b-b-b-b: private GOFLAGS = -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfOverflowClean, "test") {
			t.Fatal("private GOFLAGS on overflowed ancestor falsely flagged test")
		}
		// Conditional `:=` and `+=` preserve read-time candidates even if BASE is later reassigned.
		mfCondSimpleSnapshot := "ifeq ($(A),1)\nBASE = quick\nelse\nBASE = full\nendif\nifeq ($(B),1)\nSUITE := ci-$(BASE)\nendif\nBASE = other\n$(SUITE): test\nci-quick: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfCondSimpleSnapshot, "test") {
			t.Fatal("conditional `SUITE := ci-$(BASE)` missed read-time snapshot before BASE reassignment")
		}
		mfAppendUnresolved := "ifeq ($(A),1)\nPART = quick\nelse\nPART = full\nendif\nTARGETS := ci-lint\nTARGETS += ci-$(PART)\n$(TARGETS): test\nci-quick: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfAppendUnresolved, "test") {
			t.Fatal("`TARGETS += ci-$(PART)` on simple variable dropped possibleVals candidates")
		}
		// 24 conditional `+=` blocks must complete in deterministic bounded
		// steps (no exponential blowup or wall-clock flake), stay harmless when
		// unrelated to GOFLAGS, and fail closed when the overflowed variable
		// names an ancestor of `test` alongside a non-private GOFLAGS rule.
		var manyCondAppend strings.Builder
		for i := 1; i <= 24; i++ {
			fmt.Fprintf(&manyCondAppend, "ifeq ($(OPT_%d),1)\nFLAGS += -opt_%d\nendif\n", i, i)
		}
		manyPrefix := manyCondAppend.String()
		gotMany, steps := makefileSetsGOFLAGSForTargetWithStats(manyPrefix+"test:\n\tgo test ./...\n", "test")
		if gotMany {
			t.Fatal("24 conditional += blocks unrelated to GOFLAGS falsely flagged test")
		}
		const maxDeterministicSteps = 2000
		if steps > maxDeterministicSteps {
			t.Fatalf("24 conditional += blocks executed %d steps, want <= %d (bounded candidate cap)", steps, maxDeterministicSteps)
		}
		if !makefileSetsGOFLAGSForTarget(manyPrefix+"$(FLAGS): test\n-opt_24: GOFLAGS = -run=^$$\n", "test") {
			t.Fatal("overflowed 24-block conditional += ancestor failed open on non-private GOFLAGS")
		}
		if makefileSetsGOFLAGSForTarget(manyPrefix+"$(FLAGS): test\n-opt_24: private GOFLAGS = -mod=readonly\n", "test") {
			t.Fatal("overflowed 24-block conditional += ancestor falsely flagged private GOFLAGS")
		}

		// Command-line overridable parent targets and prerequisites:
		// `make CI_GOAL=ci-smoke ci-smoke` and `make ARCH=arm64 ci-linux-arm64`
		// really hand GOFLAGS to `test`, whereas `override` assignments block
		// command-line overrides so correlated branches stay genuinely isolated.
		mfCIGoalCLI := "CI_GOAL = ci-fast\n$(CI_GOAL): test\nci-smoke: export GOFLAGS := -short\n"
		if !makefileSetsGOFLAGSForTarget(mfCIGoalCLI, "test") {
			t.Fatal("missed CLI-overridable parent target `make CI_GOAL=ci-smoke ci-smoke`")
		}
		mfCIGoalTwoHopCLI := "CI_GOAL = ci-fast\n$(CI_GOAL): test\nwrapper: ci-smoke\nwrapper: export GOFLAGS := -short\n"
		if !makefileSetsGOFLAGSForTarget(mfCIGoalTwoHopCLI, "test") {
			t.Fatal("missed 2-hop CLI-overridable ancestor `wrapper -> ci-smoke -> test`")
		}
		mfCIGoalOverrideClean := "override CI_GOAL = ci-fast\n$(CI_GOAL): test\nci-smoke: export GOFLAGS := -short\n"
		if makefileSetsGOFLAGSForTarget(mfCIGoalOverrideClean, "test") {
			t.Fatal("`override CI_GOAL = ci-fast` falsely matched unrelated ci-smoke GOFLAGS")
		}
		mfPrereqCLI := "DEP = lint\nci-smoke: $(DEP)\nci-smoke: export GOFLAGS := -short\n"
		if !makefileSetsGOFLAGSForTarget(mfPrereqCLI, "test") {
			t.Fatal("missed CLI-overridable prerequisite `make DEP=test ci-smoke`")
		}
		mfPrereqOverrideClean := "override DEP = lint\nci-smoke: $(DEP)\nci-smoke: export GOFLAGS := -short\n"
		if makefileSetsGOFLAGSForTarget(mfPrereqOverrideClean, "test") {
			t.Fatal("`override DEP = lint` falsely matched ci-smoke GOFLAGS for test")
		}
		// `%` pattern ancestors must match concrete target-specific GOFLAGS
		// symmetrically (1-hop `ci-%: test` + `ci-smoke: export GOFLAGS` and
		// 2-hop `wrapper: ci-smoke` -> `ci-%: test`), while prefix-disjoint
		// patterns (`lint-%: test`) stay clean.
		mfPercentAncestor1Hop := "ci-%: test\n\t@true\nci-smoke: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPercentAncestor1Hop, "test") {
			t.Fatal("1-hop `%` pattern ancestor `ci-%: test` missed `ci-smoke: export GOFLAGS := -short`")
		}
		mfPercentAncestor2Hop := "ci-%: test\n\t@true\nwrapper: ci-smoke\nwrapper: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPercentAncestor2Hop, "test") {
			t.Fatal("2-hop `%` pattern ancestor `wrapper -> ci-smoke -> ci-%: test` missed `wrapper: export GOFLAGS := -short`")
		}
		mfPercentAncestorDisjoint := "lint-%: test\n\t@true\nci-smoke: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPercentAncestorDisjoint, "test") {
			t.Fatal("prefix-disjoint `lint-%: test` falsely matched `ci-smoke: export GOFLAGS := -short`")
		}
		// Per GNU Make §10.5, a concrete target with an unconditional explicit
		// recipe (`ci-smoke:\n\t@echo smoke`) does NOT trigger implicit `%`
		// pattern-rule search (`ci-%: test`), whereas a conditional-only recipe
		// or a pattern-specific variable (`ci-%: export GOFLAGS := -short`) on
		// an explicit `ci-smoke: test` still reaches `test`.
		mfPercentBlockedByExplicitRecipe1Hop := "ci-%: test\n\t@true\nci-smoke: export GOFLAGS := -short\nci-smoke:\n\t@echo smoke\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPercentBlockedByExplicitRecipe1Hop, "test") {
			t.Fatal("explicit-recipe `ci-smoke` falsely inherited implicit pattern rule `ci-%: test`")
		}
		mfPercentBlockedByExplicitRecipe2Hop := "ci-%: test\n\t@true\nwrapper: ci-smoke\nwrapper: export GOFLAGS := -short\nci-smoke:\n\t@echo smoke\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPercentBlockedByExplicitRecipe2Hop, "test") {
			t.Fatal("2-hop `wrapper -> ci-smoke` falsely inherited implicit pattern rule `ci-%: test` despite explicit recipe on `ci-smoke`")
		}
		mfPercentConditionalRecipeStillInherits := "ci-%: test\n\t@true\nci-smoke: export GOFLAGS := -short\nifeq ($(SKIP_TEST),1)\nci-smoke:\n\t@echo smoke\nendif\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPercentConditionalRecipeStillInherits, "test") {
			t.Fatal("conditional-only explicit recipe on `ci-smoke` hid implicit pattern rule fallback `ci-%: test`")
		}
		mfPatternSpecificVarAppliesToExplicitTarget := "ci-smoke: test\n\t@echo smoke\nci-%: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPatternSpecificVarAppliesToExplicitTarget, "test") {
			t.Fatal("pattern-specific variable `ci-%: export GOFLAGS := -short` missed explicit `ci-smoke: test`")
		}
		// Round-7 Item 4: Per GNU Make §4.6, `.PHONY` targets skip implicit
		// `%` pattern-rule search (`collector-%: test`), while explicit rules
		// on `.PHONY` targets, pattern-specific variables on explicit `.PHONY`
		// ancestors, non-`.PHONY` targets, partial-branch `.PHONY:`, and
		// CLI-overridable `.PHONY: $(PHONY_TARGETS)` still fail closed.
		mfPhonySkipsImplicitPatternRule := ".PHONY: collector-check\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPhonySkipsImplicitPatternRule, "test") {
			t.Fatal("`.PHONY: collector-check` falsely inherited implicit pattern rule `collector-%: test`")
		}
		mfPhony2HopSkipsImplicitPatternRule := ".PHONY: collector-check\ncollector-%: test\n\t@echo implicit\nwrapper: collector-check\nwrapper: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPhony2HopSkipsImplicitPatternRule, "test") {
			t.Fatal("2-hop `wrapper -> .PHONY collector-check` falsely inherited implicit pattern rule `collector-%: test`")
		}
		mfPhonyExplicitRuleStillRejected := ".PHONY: collector-check\ncollector-check: test\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPhonyExplicitRuleStillRejected, "test") {
			t.Fatal("explicit rule on `.PHONY: collector-check` missed `collector-check: export GOFLAGS := -short`")
		}
		mfPhonyPatternSpecificVarOnExplicitRuleStillRejected := ".PHONY: collector-check\ncollector-check: test\ncollector-%: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPhonyPatternSpecificVarOnExplicitRuleStillRejected, "test") {
			t.Fatal("pattern-specific variable `collector-%: export GOFLAGS := -short` missed `.PHONY` explicit `collector-check: test`")
		}
		mfPhonyPartialBranchStillRejected := "ifeq ($(CI),1)\n.PHONY: collector-check\nendif\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPhonyPartialBranchStillRejected, "test") {
			t.Fatal("partial-branch `.PHONY: collector-check` suppressed implicit `collector-%: test` on non-phony branch")
		}
		mfPhonyExhaustiveCondAccepted := "ifeq ($(CI),1)\n.PHONY: collector-check\nelse\n.PHONY: collector-check\nendif\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPhonyExhaustiveCondAccepted, "test") {
			t.Fatal("exhaustive conditional `.PHONY: collector-check` falsely inherited implicit `collector-%: test`")
		}
		mfPhonyOverrideVarAccepted := "override PHONY_TARGETS := collector-check\n.PHONY: $(PHONY_TARGETS)\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPhonyOverrideVarAccepted, "test") {
			t.Fatal("`.PHONY: $(PHONY_TARGETS)` with `override` falsely inherited implicit `collector-%: test`")
		}
		mfPhonyNonOverrideVarCLIRemovableRejected := "PHONY_TARGETS := collector-check\n.PHONY: $(PHONY_TARGETS)\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPhonyNonOverrideVarCLIRemovableRejected, "test") {
			t.Fatal("CLI-overridable `.PHONY: $(PHONY_TARGETS)` hid implicit `collector-%: test` when `PHONY_TARGETS=` is overridden")
		}
		// Direction 2 stem instantiation: `step-smoke` being `.PHONY` / having
		// an explicit recipe does NOT block `ci-smoke` from matching `ci-%: step-%`,
		// whereas `ci-smoke` itself being `.PHONY` DOES block `ci-%: step-%`.
		mfPhonyPrereqStillMatchedByNonPhonyPatternParent := ".PHONY: step-smoke\nci-%: step-%\n\t@echo CI_RAN\nstep-smoke: test\n\t@echo STEP_RAN\nci-smoke: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPhonyPrereqStillMatchedByNonPhonyPatternParent, "test") {
			t.Fatal("`.PHONY: step-smoke` wrongly blocked non-phony `ci-smoke` from matching `ci-%: step-%`")
		}
		mfPhonyPatternParentSkippedByStemInstantiation := ".PHONY: step-smoke ci-smoke\nci-%: step-%\n\t@echo CI_RAN\nstep-smoke: test\n\t@echo STEP_RAN\nci-smoke: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPhonyPatternParentSkippedByStemInstantiation, "test") {
			t.Fatal("`.PHONY: ci-smoke` falsely matched implicit `ci-%: step-%`")
		}
		// Round-8 Item 1: `%.gz: %` must NOT infinite-loop (per GNU Make §10.4,
		// an implicit pattern rule cannot be applied twice in the same chain),
		// while `test.gz: export GOFLAGS := -short` still fails closed and
		// branching pattern chains exceeding maxCollectGraphNodes fail closed
		// deterministically without hanging.
		mfSuffixPatternRuleNoLoopClean := "%.gz: %\n\tgzip -c $< > $@\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfSuffixPatternRuleNoLoopClean, "test") {
			t.Fatalf("benign %q pattern rule falsely flagged GOFLAGS", "%.gz: %")
		}
		mfSuffixPatternRuleGOFLAGSRejected := "%.gz: %\n\tgzip -c $< > $@\ntest.gz: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfSuffixPatternRuleGOFLAGSRejected, "test") {
			t.Fatalf("%q + `test.gz: export GOFLAGS := -short` failed open", "%.gz: %")
		}
		var capExceedingPatterns strings.Builder
		for i := 0; i < 10; i++ {
			fmt.Fprintf(&capExceedingPatterns, "p%d-%%: %%\n\t@true\n", i)
		}
		capExceedingPatterns.WriteString("test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		if !makefileSetsGOFLAGSForTarget(capExceedingPatterns.String(), "test") {
			t.Fatal("branching pattern chain exceeding maxCollectGraphNodes did not fail closed")
		}
		// Round-8 Item 2: 24 independent `ifdef FEATURE_n ... endif` blocks
		// must NOT exponentially double inherited template calls at each `endif`.
		var twentyFourConds strings.Builder
		twentyFourConds.WriteString("BIN = $(ROOT)/bin\n")
		for i := 1; i <= 24; i++ {
			fmt.Fprintf(&twentyFourConds, "ifdef FEATURE_%d\nOPT_%d := 1\nendif\n", i, i)
		}
		twentyFourPrefix := twentyFourConds.String()
		if makefileSetsGOFLAGSForTarget(twentyFourPrefix+"test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n", "test") {
			t.Fatal("24 independent ifdef blocks unrelated to GOFLAGS falsely flagged test")
		}
		mfTwentyFourCondsHit := twentyFourPrefix + "ifdef FEATURE_25\nTEST_FLAGS = export GOFLAGS := -short\nendif\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfTwentyFourCondsHit, "test") {
			t.Fatal("24 independent ifdef blocks + conditional GOFLAGS failed open")
		}
		// Non-override OS/ARCH in `ifeq`/`else` can be overridden via
		// `make ARCH=arm64 ci-linux-arm64`, passing `ci-linux-arm64`'s GOFLAGS
		// to `test`. With `override OS`/`override ARCH`, correlated branches
		// stay strictly paired and `ci-linux-arm64` is genuinely unreachable.
		mfCorrelatedCLIHit := "ifeq ($(TARGET),mac)\nOS := darwin\nARCH := arm64\nelse\nOS := linux\nARCH := amd64\nendif\nci-$(OS)-$(ARCH): test\nci-linux-arm64: export GOFLAGS := -mod=readonly\nci-linux-arm64: vet\n"
		if !makefileSetsGOFLAGSForTarget(mfCorrelatedCLIHit, "test") {
			t.Fatal("non-override OS/ARCH missed real CLI override `make ARCH=arm64 ci-linux-arm64`")
		}
		mfCorrelatedClean := "ifeq ($(TARGET),mac)\noverride OS := darwin\noverride ARCH := arm64\nelse\noverride OS := linux\noverride ARCH := amd64\nendif\nci-$(OS)-$(ARCH): test\nci-linux-arm64: export GOFLAGS := -mod=readonly\nci-linux-arm64: vet\n"
		if makefileSetsGOFLAGSForTarget(mfCorrelatedClean, "test") {
			t.Fatal("override correlated OS/ARCH branches invented fake cross-branch ci-linux-arm64 dependency")
		}
		mfCorrelatedHit := "ifeq ($(TARGET),mac)\noverride OS := darwin\noverride ARCH := arm64\nelse\noverride OS := linux\noverride ARCH := amd64\nendif\nci-$(OS)-$(ARCH): test\nci-linux-amd64: export GOFLAGS := -mod=readonly\n"
		if !makefileSetsGOFLAGSForTarget(mfCorrelatedHit, "test") {
			t.Fatal("override correlated OS/ARCH branches missed real ci-linux-amd64 ancestor GOFLAGS")
		}
		// Correlated target + prerequisite pairs: non-override `SUITE`/`DEP`
		// can be overridden via `make SUITE=lint DEP=test ci-lint`, whereas
		// `override SUITE`/`override DEP` keeps branches strictly paired.
		mfCorrelatedTargetPrereqCLIHit := "ifeq ($(MODE),unit)\nSUITE := unit\nDEP := test\nelse\nSUITE := lint\nDEP := lint\nendif\nci-$(SUITE): $(DEP)\nci-lint: export GOFLAGS := -mod=readonly\n"
		if !makefileSetsGOFLAGSForTarget(mfCorrelatedTargetPrereqCLIHit, "test") {
			t.Fatal("non-override SUITE/DEP missed real CLI override `make SUITE=lint DEP=test ci-lint`")
		}
		mfCorrelatedTargetPrereqClean := "ifeq ($(MODE),unit)\noverride SUITE := unit\noverride DEP := test\nelse\noverride SUITE := lint\noverride DEP := lint\nendif\nci-$(SUITE): $(DEP)\nci-lint: export GOFLAGS := -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfCorrelatedTargetPrereqClean, "test") {
			t.Fatal("override correlated target/prereq branches invented fake cross-edge ci-lint -> test")
		}
		mfCorrelatedTargetPrereqHit := "ifeq ($(MODE),unit)\noverride SUITE := unit\noverride DEP := test\nelse\noverride SUITE := lint\noverride DEP := lint\nendif\nci-$(SUITE): $(DEP)\nci-unit: export GOFLAGS := -short\n"
		if !makefileSetsGOFLAGSForTarget(mfCorrelatedTargetPrereqHit, "test") {
			t.Fatal("override correlated target/prereq branches missed real ci-unit -> test edge")
		}

		// `?=` defaults are overridable from the environment (e.g. `SUITE=test`),
		// so `SUITE ?= smoke` + `integration-$(SUITE): export GOFLAGS := -short`
		// must fail closed for `integration-test`.
		mfQmarkEnvOverride := "SUITE ?= smoke\nintegration-$(SUITE): export GOFLAGS := -short\nintegration-test:\n\tgo test -tags=integration -race ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfQmarkEnvOverride, "integration-test") {
			t.Fatal("`?=` target-specific GOFLAGS ignored possible environment override SUITE=test")
		}
		mfQmarkDefaultAncestor := "SUITE ?= smoke\nci-$(SUITE): test\nci-smoke: export GOFLAGS := -short\n"
		if !makefileSetsGOFLAGSForTarget(mfQmarkDefaultAncestor, "test") {
			t.Fatal("`?=` default candidate ci-smoke missed ancestor GOFLAGS")
		}
	})

	t.Run("shell_exec_process_substitution_pushd_exit_and_uncalled_func_exec", func(t *testing.T) {
		pred := isBuildPlainRaceGoTest
		for _, tc := range []struct {
			name   string
			script string
			want   bool
		}{
			// Item 3: Process substitution redirections on `exec` (positive + negative).
			{
				name:   "exec_tee_process_substitution_accepted",
				script: "exec > >(tee ci.log) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_quoted_log_path_redirect_accepted",
				script: "exec >\"$RUNNER_TEMP/ci.log\" 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_fd_append_quoted_log_path_redirect_accepted",
				script: "exec 2>>\"$RUNNER_TEMP/err.log\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_fully_quoted_gt_path_command_rejected",
				script: "exec \">ci.log\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_quoted_helper_command_rejected",
				script: "exec \"helper\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_sh_c_command_rejected",
				script: "exec sh -c 'echo ok'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_append_tee_process_substitution_accepted",
				script: "exec >> >(tee -a ci.log) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_stderr_tee_process_substitution_accepted",
				script: "exec 2> >(tee err.log >&2)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_tee_pipeline_inside_process_substitution_accepted",
				script: "exec > >(tee ci.log | grep -v debug) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_tee_quoted_path_inside_process_substitution_accepted",
				script: "exec > >(tee \"my ci.log\") 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_input_process_substitution_accepted",
				script: "exec < <(printf 'ok\\n')\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_tee_process_substitution_with_command_rejected",
				script: "exec > >(tee ci.log) true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_command_before_tee_process_substitution_rejected",
				script: "exec true > >(tee ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_bare_process_substitution_without_redirect_op_rejected",
				script: "exec >(tee ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_glued_append_process_substitution_syntax_error_rejected",
				script: "exec >>(tee ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_fd_glued_append_process_substitution_rejected",
				script: "exec 2>>(tee ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "append_redirect_to_regular_file_still_accepted",
				script: "echo start >> ci.log\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_unclosed_process_substitution_rejected",
				script: "exec > >(tee ci.log\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_unclosed_process_substitution_ending_with_inner_rparen_rejected",
				script: "exec > >(tee $(echo ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_balanced_nested_cmdsubst_inside_process_substitution_accepted",
				script: "exec > >(tee $(echo ci.log)) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			// Item 4: `pushd ... && exit 1` chains (negative + positive).
			{
				name:   "pushd_and_exit_1_rejected",
				script: "pushd tools && exit 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_pwd_and_exit_1_rejected",
				script: "pushd tools && pwd && exit 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_brace_group_exit_1_rejected",
				script: "pushd tools && { echo err; exit 1; }\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_multiline_and_exit_1_rejected",
				script: "pushd tools &&\n  exit 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_or_exit_1_rejected",
				script: "pushd tools || exit 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_return_1_rejected",
				script: "pushd tools && return 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_inline_if_then_exit_1_rejected",
				script: "pushd tools && if true; then exit 1; fi\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_multiline_if_then_exit_1_rejected",
				script: "pushd tools && if true; then\n  exit 1\nfi\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_multiline_brace_group_exit_1_rejected",
				script: "pushd tools && {\n  echo err\n  exit 1\n}\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_inline_if_then_pwd_then_popd_accepted",
				script: "pushd tools && if true; then pwd; fi\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "pushd_and_cmd_or_exit_1_error_guard_accepted",
				script: "pushd tools && test -d repocheck || exit 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "pushd_and_cmd_or_brace_exit_1_error_guard_accepted",
				script: "pushd tools && test -d repocheck || { echo missing; exit 1; }\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "pushd_and_cmd_or_exit_0_still_rejected",
				script: "pushd tools && test -d repocheck || exit 0\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Item 5: `exec` inside uncalled vs called functions.
			{
				name:   "uncalled_posix_func_exec_accepted",
				script: "helper() { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "uncalled_multiline_posix_func_exec_accepted",
				script: "helper()\n{\n  exec true\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "uncalled_bash_function_keyword_exec_accepted",
				script: "function helper { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "uncalled_bash_function_multiline_exec_accepted",
				script: "function helper()\n{\n  exec true\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "called_func_with_redirection_only_exec_accepted",
				script: "setup_log() { exec > >(tee ci.log) 2>&1; }\nsetup_log\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "called_func_with_exec_command_rejected",
				script: "helper() { exec true; }\nhelper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "conditionally_called_func_with_exec_command_rejected",
				script: "helper() { exec true; }\n[ \"${CI:-0}\" = 1 ] || helper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "transitively_called_func_with_exec_command_rejected",
				script: "wrapper() { helper; }\nhelper() { exec true; }\nwrapper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_wrapped_called_func_with_exec_rejected",
				script: "setup() { exec true; }\ntime setup\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_p_wrapped_called_func_with_exec_rejected",
				script: "setup() { exec true; }\ntime -p setup\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_wrapped_transitive_func_call_with_exec_rejected",
				script: "wrapper() { time -p helper; }\nhelper() { exec true; }\ntime wrapper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_wrapped_redirection_only_exec_accepted",
				script: "time exec > >(tee ci.log) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "time_brace_group_called_func_with_exec_rejected",
				script: "setup() { exec true; }\ntime { setup; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_brace_group_direct_exec_rejected",
				script: "time { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_if_branch_exec_rejected",
				script: "time if true; then exec true; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_brace_group_export_goflags_rejected",
				script: "time { export GOFLAGS=-short; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_brace_group_harmless_echo_accepted",
				script: "time { echo ok; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "time_negated_false_and_true_and_exit_0_rejected",
				script: "time ! false && true && exit 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_negated_false_and_true_and_exec_true_rejected",
				script: "time ! false && true && exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_p_negated_false_and_true_and_export_goflags_rejected",
				script: "time -p ! false && true && export GOFLAGS=-short\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_double_negated_false_standalone_rejected",
				script: "time ! ! false\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "double_negated_false_standalone_rejected",
				script: "! ! false\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_negated_false_and_harmless_true_accepted",
				script: "time ! false && true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "time_double_negated_false_syntax_error_rejected",
				script: "time ! ! false && true && exit 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_false_short_circuits_and_chain_accepted",
				script: "time false && true && exit 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "malformed_and_or_chain_rejected",
				script: "echo ok && || true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "malformed_and_semicolon_chain_rejected",
				script: "echo ok && ; go test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "malformed_leading_and_operator_rejected",
				script: "&& echo ok\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "dangling_func_header_before_non_compound_cmd_rejected",
				script: "helper()\necho not_a_brace\n{\n  echo ok\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_calls_exec_helper_rejected",
				script: "helper() { exec true; }\neval helper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_quoted_calls_exec_helper_rejected",
				script: "helper() { exec true; }\neval \"helper\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_direct_exec_true_rejected",
				script: "eval 'exec true'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_dynamic_var_rejected",
				script: "cmd=helper\neval \"$cmd\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_harmless_echo_accepted",
				script: "eval 'echo ok'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "positional_forwarder_run_finish_exec_rejected",
				script: "finish() { exec true; }\nrun() { \"$@\"; }\nrun finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_run_exec_true_rejected",
				script: "run() { \"$@\"; }\nrun exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_via_wrapper_rejected",
				script: "finish() { exec true; }\nrun() { \"$@\"; }\nwrapper() { run finish; }\nwrapper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_safe_echo_accepted",
				script: "safe_echo() { echo ok; }\nrun() { \"$@\"; }\nrun safe_echo\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "positional_forwarder_with_shift_at_exec_rejected",
				script: "finish() { exec true; }\nrun_step() { echo \"$1\"; shift; \"$@\"; }\nrun_step \"msg\" finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_with_shift_dollar1_exec_rejected",
				script: "finish() { exec true; }\nrun_step() { shift; \"$1\"; }\nrun_step \"msg\" finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_with_shift_safe_echo_accepted",
				script: "safe_echo() { echo ok; }\nrun_step() { echo \"$1\"; shift; \"$@\"; }\nrun_step \"msg\" safe_echo\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "positional_slice_expansion_fails_closed",
				script: "finish() { exec true; }\nrun_step() { \"${@:2}\"; }\nrun_step \"msg\" finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_default_expansion_fails_closed",
				script: "finish() { exec true; }\nrun_step() { \"${1:-finish}\"; }\nrun_step\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_multidigit_expansion_fails_closed",
				script: "finish() { exec true; }\nrun_step() { \"${10}\"; }\nrun_step 1 2 3 4 5 6 7 8 9 finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "set_double_dash_mutates_positionals_fails_closed",
				script: "finish() { exec true; }\nrun_step() { set -- finish; \"$@\"; }\nrun_step echo ok\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "self_recursive_arg_growing_helper_bounded_fails_closed",
				script: "f() { f x \"$@\"; }\nf y\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_quoted_redirect_hiding_finish_rejected",
				script: "finish() { exec true; }\neval '>' '/dev/null; finish'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_quoted_redirect_hiding_exec_true_rejected",
				script: "eval '>' '/dev/null; exec true'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_case_block_exec_true_rejected",
				script: "eval 'case x in *) exec true ;; esac'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_bare_goflags_assignment_rejected",
				script: "export GOFLAGS\neval 'GOFLAGS=-short'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_harmless_echo_with_unquoted_redirect_accepted",
				script: "eval 'echo ok' >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "forwarded_eval_with_quoted_redirect_hiding_finish_rejected",
				script: "finish() { exec true; }\nrun() { \"$@\"; }\nrun eval '>' '/dev/null;finish'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "two_hop_forwarded_eval_with_quoted_redirect_hiding_finish_rejected",
				script: "finish() { exec true; }\nr1() { \"$@\"; }\nr2() { eval \"$@\"; }\nr1 r2 '>' '/dev/null;finish'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "forwarded_exec_literal_gt_arg_replaces_shell_rejected",
				script: "run() { \"$@\"; }\nrun exec '>'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "shell_var_indirect_call_to_exec_func_rejected",
				script: "finish() { exec true; }\naction=finish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "shell_var_indirect_call_unresolved_env_rejected",
				script: "finish() { exec true; }\naction=\"${ACTION:-finish}\"\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "shell_var_indirect_call_to_safe_echo_accepted",
				script: "cmd=echo\n\"$cmd\" ok\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "external_path_var_command_runner_temp_helm_accepted",
				script: "\"$RUNNER_TEMP/helm\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "indirect_external_path_var_tool_path_accepted",
				script: "tool_path=\"$RUNNER_TEMP/helm\"\n\"$tool_path\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "func_mutated_global_action_var_rejected",
				script: "finish() { exec true; }\npick() { action=finish; }\naction=echo\npick\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "indirect_export_goflags_via_var_rejected",
				script: "cmd=export\n\"$cmd\" GOFLAGS=-short\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "indirect_unguarded_exit_1_via_var_rejected",
				script: "cmd=exit\n\"$cmd\" 1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "indirect_or_guarded_exit_1_via_var_accepted",
				script: "cmd=exit\ntest -f go.mod || \"$cmd\" 1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "positional_forwarder_mutating_global_action_rejected",
				script: "finish() { exec true; }\npick() { action=finish; }\nrun() { \"$@\"; }\naction=echo\nrun pick\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_mutating_global_action_rejected",
				script: "finish() { exec true; }\naction=echo\neval 'action=finish'\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "helper_eval_mutating_global_action_rejected",
				script: "finish() { exec true; }\nhelper() { eval 'action=finish'; }\naction=echo\nhelper\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "forwarded_eval_mutating_global_action_rejected",
				script: "finish() { exec true; }\nrun() { \"$@\"; }\naction=echo\nrun eval 'action=finish'\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "plain_brace_group_exec_still_rejected",
				script: "{ exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "if_branch_exec_still_rejected",
				script: "if [ \"${CI:-0}\" = 1 ]; then exec true; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "non_func_brace_after_unrelated_cmd_exec_still_rejected",
				script: "helper()\necho not_a_brace\n{\n  exec true\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "command_v_lookup_with_param_default_accepted",
				script: "command -v \"${GO:-go}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "command_V_lookup_with_param_default_accepted",
				script: "command -V \"${GO:-go}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "command_pv_lookup_with_or_exit_1_accepted",
				script: "command -pv \"${GO:-go}\" >/dev/null || exit 1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "command_p_exec_true_still_rejected",
				script: "command -p exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "command_double_dash_exec_true_still_rejected",
				script: "command -- exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_default_slash_expanding_to_exec_func_rejected",
				script: "finish() { exec true; }\naction=finish\n\"${action:-./scripts/ci}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_default_slash_via_tracked_var_rejected",
				script: "finish() { exec true; }\naction=finish\ntool_path=\"${action:-./scripts/ci}\"\n\"$tool_path\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_brace_quoted_close_with_slash_inside_rejected",
				script: "finish() { exec true; }\naction=finish\n\"${action:-\"}/scripts/ci\"}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_brace_single_quoted_close_with_slash_inside_rejected",
				script: "finish() { exec true; }\naction=finish\n\"${action:-'}/scripts/ci'}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "braced_external_path_runner_temp_helm_accepted",
				script: "\"${RUNNER_TEMP}/helm\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "tracked_braced_external_path_runner_temp_helm_accepted",
				script: "tool_path=\"${RUNNER_TEMP}/helm\"\n\"$tool_path\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "trap_handler_func_reaching_exec_on_err_rejected",
				script: "handler() { exec true; }\ntrap handler ERR\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_handler_defined_after_trap_before_go_test_rejected",
				script: "trap handler ERR\nhandler() { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_trap_handler_defined_later_rejected",
				script: "eval \"trap handler ERR\"\nhandler() { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_setup_func_trap_handler_defined_later_rejected",
				script: "setup() { trap handler ERR; }\neval setup\nhandler() { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_inline_exec_true_on_err_rejected",
				script: "trap 'exec true' ERR\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_finish_func_on_exit_rejected",
				script: "finish() { exec true; }\ntrap 'finish' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_exit_0_on_exit_rejected",
				script: "trap 'exit 0' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_installed_inside_called_helper_rejected",
				script: "setup() { trap 'exec true' ERR; }\nsetup\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_mutating_global_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\ntrap 'action=finish' ERR\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_harmless_rm_tmp_on_exit_accepted",
				script: "tmp=$(mktemp)\ntrap 'rm -f \"$tmp\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "trap_harmless_cleanup_func_on_exit_accepted",
				script: "cleanup() { rm -f \"$tmp\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "trap_reset_and_query_forms_accepted",
				script: "trap - ERR\ntrap '' EXIT\ntrap -p\ntrap -l\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "trap_self_recursive_handler_bounded_fails_closed",
				script: "f() { trap f ERR; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Round-5 Item 3: `read`, `for`, `select`, `printf -v`, `mapfile`/
			// `readarray`, `getopts`, `declare -n`, `let`, `(( ... ))`, and `+=`
			// must invalidate previously tracked safe command variables.
			{
				name:   "read_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\nread -r action <<< finish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "read_with_options_and_multi_vars_invalidates_action_rejected",
				script: "finish() { exec true; }\naction=echo\nread -p 'cmd: ' -r first action <<< 'x finish'\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "read_default_reply_invalidates_tracked_reply_rejected",
				script: "finish() { exec true; }\nREPLY=echo\nread -r <<< finish\n\"$REPLY\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "for_loop_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\nfor action in finish; do \"$action\"; done\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "for_loop_persists_mutated_var_after_done_rejected",
				script: "finish() { exec true; }\naction=echo\nfor action in finish; do echo \"$action\"; done\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "select_loop_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\nselect action in finish; do \"$action\"; break; done\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "printf_v_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\nprintf -v action '%s' finish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "mapfile_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\nmapfile -t action <<< finish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "readarray_callback_reaching_exec_rejected",
				script: "finish() { exec true; }\nreadarray -t -c 1 -C finish lines <<< x\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "declare_nameref_taints_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\ndeclare -n ref=action\nref=finish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "plus_eq_append_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=fin\naction+=ish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "read_into_unrelated_var_preserves_safe_action_accepted",
				script: "finish() { exec true; }\naction=echo\nread -r other <<< ok\n\"$action\" \"$other\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "unset_func_flag_preserves_safe_action_accepted",
				script: "action=echo\nunset -f action\n\"$action\" ok\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			// Round-5 Smaller (b): `${var/pat/repl}` command heads must not
			// make the whole active-shell scan fail closed when benign / no
			// deferred-exec functions exist, while still catching resolved
			// dangerous builtins, exec-reaching functions, and unresolved
			// calls when deferred-exec functions are present.
			{
				name:   "param_subst_command_head_without_exec_funcs_accepted",
				script: "\"${GO/go/go}\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "param_subst_global_command_head_without_exec_funcs_accepted",
				script: "\"${TOOL//old/new}\" --version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "param_default_command_head_without_exec_funcs_accepted",
				script: "\"${GO:-go}\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "param_subst_external_path_with_exec_func_accepted",
				script: "finish() { exec true; }\nbin=\"/usr/local/bin/go\"\n\"${bin/local/bin}\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "param_subst_resolving_to_exit_0_rejected",
				script: "cmd=echo\n\"${cmd/echo/exit}\" 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_subst_resolving_to_exec_func_rejected",
				script: "finish() { exec true; }\naction=xfinish\n\"${action/#x/}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_subst_unresolved_with_exec_func_rejected",
				script: "finish() { exec true; }\n\"${UNKNOWN/a/b}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_subst_without_go_test_rejected",
				script: "\"${GO/go/go}\" version\n",
				want:   false,
			},
			// Blind-review P1 reproducers: tainted command variables without
			// execFuncs, deferred eval/forwarding wrappers, and dangerous
			// `${VAR:-builtin}` fallbacks must all fail closed while safe
			// helpers with external tool invocations stay accepted.
			{
				name:   "read_tainted_var_running_exit_0_without_exec_func_rejected",
				script: "action=echo\nread -r action <<< exit\n\"$action\" 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "for_tainted_var_running_exit_0_without_exec_func_rejected",
				script: "action=echo\nfor action in exit; do \"$action\" 0; done\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "read_tainted_var_running_export_goflags_without_exec_func_rejected",
				script: "cmd=echo\nread -r cmd <<< export\n\"$cmd\" GOFLAGS=-short\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "read_tainted_var_calling_eval_exec_wrapper_rejected",
				script: "wrapper() { eval 'exec true'; }\naction=echo\nread -r action <<< \"wrapper\"\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "for_tainted_var_calling_forwarding_wrapper_exec_true_rejected",
				script: "wrapper() { \"$@\"; }\naction=echo\nfor action in wrapper; do \"$action\" exec true; done\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "untainted_dynamic_call_with_eval_exec_wrapper_in_scope_rejected",
				script: "wrapper() { eval 'exec true'; }\n\"$UNKNOWN_CMD\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "untainted_dynamic_call_with_forwarding_wrapper_and_exec_arg_rejected",
				script: "wrapper() { \"$@\"; }\n\"$UNKNOWN_CMD\" exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_default_exec_builtin_fallback_rejected",
				script: "\"${CMD:-exec}\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_default_exit_0_builtin_fallback_rejected",
				script: "\"${CMD:-exit}\" 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_default_cd_builtin_fallback_rejected",
				script: "\"${CMD:-cd}\" tools\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_alternate_exec_builtin_rejected",
				script: "\"${CMD:+exec}\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "safe_forwarding_helper_with_external_tool_var_accepted",
				script: "validate_chart() { \"$1\" lint chart; }\n\"$helm\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			// Round-6 Item 1a: helper invoking explicit external-path tool
			// (`"$GOROOT/bin/go"`, `"$RUNNER_TEMP/helm"`) stays accepted while
			// genuinely dynamic non-path heads inside helpers fail closed.
			{
				name:   "helper_explicit_goroot_bin_go_path_accepted",
				script: "helper() { \"$GOROOT/bin/go\" version; }\nhelper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "helper_explicit_runner_temp_helm_path_accepted",
				script: "check_helm() { \"${RUNNER_TEMP}/helm\" version; }\ncheck_helm\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "helper_dynamic_non_path_head_still_rejected",
				script: "helper() { \"$action\"; }\nhelper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "helper_param_default_slash_head_still_rejected",
				script: "helper() { \"${action:-./scripts/ci}\"; }\nhelper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Round-6 Item 1b: status-preserving EXIT traps (`status=$?; ...;
			// exit "$status"`) stay accepted while clobbered/overwritten/ERR
			// or exit-0 traps fail closed.
			{
				name:   "exit_trap_preserving_status_inline_accepted",
				script: "trap 'status=$?; echo cleanup; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exit_trap_signal_0_preserving_status_accepted",
				script: "trap 'rc=$?; rm -f \"$tmp\"; exit \"${rc}\"' 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exit_trap_preserving_status_via_cleanup_func_accepted",
				script: "cleanup() {\n  status=$?\n  rm -f \"$tmp\"\n  exit \"$status\"\n}\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "status_preserving_cleanup_func_called_directly_rejected",
				script: "cleanup() {\n  status=$?\n  rm -f \"$tmp\"\n  exit \"$status\"\n}\ncleanup\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "status_preserving_cleanup_func_on_err_trap_rejected",
				script: "cleanup() {\n  status=$?\n  rm -f \"$tmp\"\n  exit \"$status\"\n}\ntrap cleanup ERR\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_status_clobbered_before_capture_rejected",
				script: "trap 'echo cleanup; status=$?; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_status_overwritten_to_zero_rejected",
				script: "trap 'status=$?; status=0; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_constant_zero_status_var_rejected",
				script: "trap 'status=0; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_capture_then_exit_0_rejected",
				script: "trap 'status=$?; exit 0' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_capture_then_exec_true_rejected",
				script: "trap 'status=$?; exec true; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Blind Gate #2 P1/P2 reproducers: multi-hop and forward-declared
			// helpers mutating `$status` in EXIT traps fail closed, while clean
			// multi-hop loggers and `readonly status=$?` stay accepted.
			{
				name:   "exit_trap_func_calling_helper_that_zeroes_status_rejected",
				script: "zero_status() { status=0; }\ncleanup() { status=$?; zero_status; exit \"$status\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_func_calling_forward_declared_helper_that_zeroes_status_rejected",
				script: "cleanup() { status=$?; zero_status; exit \"$status\"; }\ntrap cleanup EXIT\nzero_status() { status=0; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_inline_calling_multihop_helper_that_zeroes_status_rejected",
				script: "inner_zero() { status=0; }\nouter_zero() { inner_zero; }\ntrap 'status=$?; outer_zero; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_func_calling_clean_multihop_logger_accepted",
				script: "log_done() { echo done; }\ncleanup() { status=$?; log_done; exit \"$status\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exit_trap_inline_readonly_status_preserved_accepted",
				script: "trap 'readonly status=$?; rm -f \"$tmp\"; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exit_trap_func_readonly_status_preserved_accepted",
				script: "cleanup() { readonly status=$?; rm -f \"$tmp\"; exit \"$status\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			// Round-6 Item 2: `source` / `.` executes arbitrary commands in the
			// current shell (and can invoke deferred-`exec` helpers like `run_step`).
			{
				name:   "source_preflight_with_deferred_exec_helper_rejected",
				script: "run_step() { exec \"$@\"; }\nsource ./ci-setup.sh\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "dot_source_preflight_with_deferred_exec_helper_rejected",
				script: "run_step() { exec \"$@\"; }\n. ./ci-setup.sh\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "standalone_source_preflight_rejected",
				script: "source ./ci-setup.sh\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "uncalled_helper_with_source_accepted",
				script: "load_env() { source ./ci-setup.sh; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "called_helper_with_source_rejected",
				script: "load_env() { source ./ci-setup.sh; }\nload_env\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Round-7 Item 1: unquoted redirection operators glued to helper
			// calls (`finish>/dev/null`, `finish2>/dev/null`, `finish>>/dev/null`,
			// `finish</dev/null`, `finish<>out`, `finish<<<x`, `finish>&2`,
			// `finish>"$RUNNER_TEMP/ci.log"`, `finish> >(tee ci.log)`,
			// `finish&>/dev/null`) must split from the command name while
			// preserving IO_NUMBER (`2>/dev/null`), `{fd}>`, redirection-only
			// `exec>/dev/null` / `exec> >(tee ci.log)` / `exec {fd}>/dev/null`,
			// quoted `>`, `[[ a > b ]]`, `(( a > b ))`, `${var:-a>b}`, and
			// `$(echo a>b)`.
			{
				name:   "glued_redirect_gt_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_digit_suffix_helper_finish2_rejected",
				script: "finish2() { exec true; }\nfinish2>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_append_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish>>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_lt_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish</dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_readwrite_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish<>out.log\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_herestring_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish<<<x\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_fd_dup_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish>&2\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_quoted_path_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish>\"$RUNNER_TEMP/ci.log\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_proc_subst_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish> >(tee ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_amp_gt_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish&>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_on_redirection_only_exec_accepted",
				script: "exec>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "glued_redirect_proc_subst_on_redirection_only_exec_accepted",
				script: "exec> >(tee ci.log) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_varname_fd_redirection_accepted",
				script: "exec {fd}>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "quoted_and_comparison_and_subst_gt_remain_accepted",
				script: "echo \"a>b\" a\\>b \"${var:-a>b}\" $(echo a>b)\n[[ b > a ]] && (( 2 > 1 ))\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "clobber_redirect_spaced_on_exec_accepted",
				script: "exec >|/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "clobber_redirect_glued_on_exec_accepted",
				script: "exec>|/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "clobber_redirect_on_go_test_accepted",
				script: "go test -race -cover -count=1 -timeout=25m ./... >|/tmp/test.log\n",
				want:   true,
			},
			{
				name:   "clobber_redirect_glued_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish>|/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Round-8 Item 5: positional forwarders with literal arguments
			// (`check_with() { "$1" version_check; }; check_with run_step`) and
			// multi-hop `$1`/`$2` forwarding preserve literal arguments.
			{
				name:   "positional_forwarder_literal_arg_calling_exec_helper_rejected",
				script: "run_step() { if [ \"$1\" = version_check ]; then exec go version; fi; }\ncheck_with() { \"$1\" version_check; }\ncheck_with run_step\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_literal_arg_forwarding_to_finish_rejected",
				script: "finish() { exec true; }\nrun_step() { \"$1\"; }\ncheck_with() { \"$1\" finish; }\ncheck_with run_step\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_multihop_dollar2_and_literal_arg_rejected",
				script: "finish() { exec true; }\nrun_step() { shift; \"$@\"; }\ncheck_with() { \"$1\" \"$2\" finish; }\nouter() { check_with \"$1\" \"$2\"; }\nouter run_step tag\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_literal_arg_safe_noop_accepted",
				script: "finish() { exec true; }\nsafe_noop() { echo ok; }\nrun_step() { \"$1\"; }\ncheck_with() { \"$1\" safe_noop; }\ncheck_with run_step\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "positional_forwarder_literal_arg_with_echo_accepted",
				script: "check_with() { \"$1\" version_check; }\ncheck_with echo\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			// Round-8 Smaller #1: bare `export GO` / `readonly GO` / `declare -x GO`
			// preserves previously tracked variable values without tainting them.
			{
				name:   "bare_export_preserves_tracked_safe_go_var_accepted",
				script: "GO=go\nexport GO\n\"$GO\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "bare_declare_x_and_readonly_preserve_tracked_go_var_accepted",
				script: "GO=go\ndeclare -x GO\nreadonly GO\n\"$GO\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "bare_export_preserves_tracked_exec_var_rejected",
				script: "GO=exec\nexport GO\n\"$GO\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Blind Gate #2 P1 reproducers: `"$@" finish` with 0 caller args
			// and `printf -v "$1"` / `read -r "$1"` inside helper / wrapped calls.
			{
				name:   "positional_forwarder_empty_at_with_trailing_finish_rejected",
				script: "finish() { exec true; }\nrun_with_prefix() { \"$@\" finish; }\nrun_with_prefix\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_empty_at_with_trailing_echo_accepted",
				script: "run_with_prefix() { \"$@\" echo ok; }\nrun_with_prefix\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "wrapped_helper_printf_v_mutating_caller_var_rejected",
				script: "set_var() { printf -v \"$1\" '%s' exec; }\nwrap() { \"$1\" action; }\naction=echo\nwrap set_var\n\"$action\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "direct_helper_printf_v_mutating_caller_var_rejected",
				script: "set_var() { printf -v \"$1\" '%s' exec; }\naction=echo\nset_var action\n\"$action\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "direct_helper_read_r_mutating_caller_var_rejected",
				script: "read_into() { read -r \"$1\" <<< exec; }\naction=echo\nread_into action\n\"$action\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "wrapped_helper_mapfile_positional_callback_reaching_exec_rejected",
				script: "finish() { exec true; }\nrun_map() { mapfile -C \"$1\" -c 1 arr <<< $'a\\n'; }\nwrap() { \"$1\" finish; }\nwrap run_map\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "direct_helper_mapfile_dynamic_callback_rejected",
				script: "finish() { exec true; }\nrun_map() { mapfile -C \"$cb\" -c 1 arr <<< $'a\\n'; }\ncb=finish\nrun_map\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "wrapped_helper_mapfile_positional_safe_callback_accepted",
				script: "log_line() { echo \"$2\"; }\nrun_map() { mapfile -C \"$1\" -c 1 arr <<< $'a\\n'; }\nwrap() { \"$1\" log_line; }\nwrap run_map\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "top_level_mapfile_var_callback_reaching_exec_rejected",
				script: "finish() { exec true; }\ncb=finish\nmapfile -C \"$cb\" -c 1 arr <<< $'a\\n'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "top_level_mapfile_callback_mutating_tracked_var_rejected",
				script: "cb() { action=exec; }\naction=echo\nmapfile -C cb -c 1 arr <<< $'a\\n'\n\"$action\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "top_level_mapfile_var_safe_callback_accepted",
				script: "safe_cb() { echo \"$2\"; }\ncb=safe_cb\nmapfile -C \"$cb\" -c 1 arr <<< $'a\\n'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exit_trap_mapfile_callback_zeroing_status_rejected",
				script: "zero_cb() { status=0; }\ntrap 'status=$?; mapfile -C zero_cb -c 1 arr <<< \"a\"; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "top_level_mapfile_evalstring_exit_0_rejected",
				script: "mapfile -C 'exit 0 #' -c 1 arr <<< $'a\\n'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "helper_mapfile_evalstring_exit_0_rejected",
				script: "run_map() { mapfile -C 'exit 0 #' -c 1 arr <<< $'a\\n'; }\nrun_map\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "forwarded_mapfile_evalstring_exit_0_rejected",
				script: "run_map() { mapfile -C \"$1\" -c 1 arr <<< $'a\\n'; }\nrun_map 'exit 0 #'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := activeShellHasMatchingGoTest(tc.script, pred)
				if err != nil {
					t.Fatalf("activeShellHasMatchingGoTest(%s): %v", tc.name, err)
				}
				if got != tc.want {
					t.Fatalf("activeShellHasMatchingGoTest(%s) = %v, want %v", tc.name, got, tc.want)
				}
			})
		}
	})

	t.Run("vet_fixture_generator_siblings_autovar_and_order_only", func(t *testing.T) {
		// 6a + 6b: Multi-target header `vet lint: generate` with `$@`, `$(@)`,
		// `${@}`, `$(@F)`, `${@F}`, `$(@D)`, `${@D}`, and shell `$$@` preserves
		// sibling `lint` (with unmodified `$@` forms) and rewrites Make target
		// auto-vars on the helper while preserving shell `$$@`.
		multiMF := "fmt:\n\t$(GOCMD) fmt ./...\n\ngenerate:\n\t@echo gen\n\nvet lint: generate\n\t$(GOCMD) $@ ./...\n\t@echo $(@) ${@} $(@F) ${@F} $(@D) ${@D} $$@\n"
		out := makePrereqOnlyVetMakefile(t, multiMF)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(out, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("vet still has active recipe after makePrereqOnlyVetMakefile: %+v\n%s", spans, out)
		}
		lintRecipes, lintOK := makefileTargetRecipeLines(out, "lint")
		if !lintOK || !slices.Equal(lintRecipes, []string{"$(GOCMD) $@ ./...", "@echo $(@) ${@} $(@F) ${@F} $(@D) ${@D} $$@"}) {
			t.Fatalf("sibling target `lint` lost or mutated: ok=%v recipes=%v\n%s", lintOK, lintRecipes, out)
		}
		helperRecipes, helperOK := makefileTargetRecipeLines(out, "vet-go")
		if !helperOK || !slices.Equal(helperRecipes, []string{"$(GOCMD) vet ./...", "@echo vet vet vet vet . . $$@"}) {
			t.Fatalf("helper target `vet-go` did not rewrite $@/$(@F)/$(@D) cleanly: ok=%v recipes=%v\n%s", helperOK, helperRecipes, out)
		}
		if gotDir := rewriteMakeTargetAutoVar("\t@echo $(@D)/$(@F) ${@D}/${@F}", "dir/vet"); gotDir != "\t@echo dir/vet dir/vet" {
			t.Fatalf("rewriteMakeTargetAutoVar dir/vet = %q, want %q", gotDir, "\t@echo dir/vet dir/vet")
		}
		if strings.Contains(out, "vet-go ./...") {
			t.Fatalf("helper recipe leaked helper target name into command:\n%s", out)
		}

		// 6c: Prerequisite-only path preserves order-only `|` and sibling targets.
		for _, tc := range []struct {
			name     string
			mf       string
			wantSub  string
			wantPipe bool
		}{
			{
				name:     "prereq_only_order_only_with_normal_prereq",
				mf:       "fmt:\n\t@echo fmt\n\nvet: generate | dirs\n",
				wantSub:  "vet: fmt generate | dirs",
				wantPipe: true,
			},
			{
				name:     "prereq_only_order_only_without_normal_prereq",
				mf:       "fmt:\n\t@echo fmt\n\nvet: | dirs\n",
				wantSub:  "vet: fmt | dirs",
				wantPipe: true,
			},
			{
				name:     "prereq_only_already_has_fmt_and_order_only",
				mf:       "fmt:\n\t@echo fmt\n\nvet: fmt | dirs\n",
				wantSub:  "vet : fmt | dirs",
				wantPipe: true,
			},
			{
				name:     "prereq_only_multi_target_and_order_only",
				mf:       "fmt:\n\t@echo fmt\n\nvet lint: generate | dirs\n",
				wantSub:  "lint: generate | dirs\nvet: fmt generate | dirs",
				wantPipe: true,
			},
		} {
			got := makePrereqOnlyVetMakefile(t, tc.mf)
			if got == tc.mf {
				t.Fatalf("%s produced a no-op", tc.name)
			}
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("%s expected %q in output:\n%s", tc.name, tc.wantSub, got)
			}
			if tc.wantPipe && !strings.Contains(got, "| dirs") {
				t.Fatalf("%s dropped order-only `| dirs`:\n%s", tc.name, got)
			}
			if tc.name == "prereq_only_multi_target_and_order_only" && strings.Contains(got, "lint: fmt") {
				t.Fatalf("prereq-only multi-target rewrite wrongly attached `fmt` to sibling `lint`:\n%s", got)
			}
		}

		// 6d: Conditional header on `vet` followed by shared recipe using `$@`.
		condVetHeader := "fmt:\n\t@echo fmt\n\ngenerate:\n\t@echo gen\n\nifeq ($(CI),1)\nvet: generate\nelse\nvet: fmt\nendif\n\t$(GOCMD) $@ ./...\n"
		condOut := makePrereqOnlyVetMakefile(t, condVetHeader)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(condOut, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("conditional-header vet still has active recipe: %+v\n%s", spans, condOut)
		}
		if got, ok := makefileTargetRecipeLines(condOut, "vet-go"); !ok || !slices.Equal(got, []string{"$(GOCMD) vet ./..."}) {
			t.Fatalf("conditional-header vet helper recipe mismatch: ok=%v got=%v\n%s", ok, got, condOut)
		}

		// 6e: Conditional header with a non-`vet` branch (`else\nlint: fmt`)
		// keeps `lint`'s unmodified `$@` recipe and does NOT attach `vet`'s
		// rewritten recipe to `lint`.
		condVetOrLint := "fmt:\n\t@echo fmt\n\ngenerate:\n\t@echo gen\n\nifeq ($(CI),1)\nvet: generate\nelse\nlint: fmt\nendif\n\t$(GOCMD) $@ ./...\n"
		condLintOut := makePrereqOnlyVetMakefile(t, condVetOrLint)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(condLintOut, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("conditional vet/lint left active recipe on vet: %+v\n%s", spans, condLintOut)
		}
		if !strings.Contains(condLintOut, "lint: fmt\n\t$(GOCMD) $@ ./...") {
			t.Fatalf("conditional vet/lint failed to keep unmodified $@ recipe on lint branch:\n%s", condLintOut)
		}
		if !strings.Contains(condLintOut, "vet-go: generate\n\t$(GOCMD) vet ./...") {
			t.Fatalf("conditional vet/lint failed to attach rewritten vet recipe to vet-go branch:\n%s", condLintOut)
		}
		if strings.Contains(condLintOut, "endif\n\t$(GOCMD) vet") {
			t.Fatalf("conditional vet/lint leaked rewritten vet recipe past endif onto lint:\n%s", condLintOut)
		}

		// 6f: An earlier prerequisite-only sibling rule inside the SAME
		// conditional branch before `vet: generate` (`ifeq\nlint: fmt\nvet: generate\nelse\nvet: fmt\nendif`)
		// must NOT receive the shared recipe.
		condEarlierSibling := "fmt:\n\t@echo fmt\n\ngenerate:\n\t@echo gen\n\nifeq ($(CI),1)\nlint: fmt\nvet: generate\nelse\nvet: fmt\nendif\n\t$(GOCMD) $@ ./...\n"
		condSibOut := makePrereqOnlyVetMakefile(t, condEarlierSibling)
		if lintRec, _ := makefileTargetRecipeLines(condSibOut, "lint"); len(lintRec) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile attached shared recipe to earlier sibling rule `lint: fmt`: got=%v\n%s", lintRec, condSibOut)
		}
		if got, ok := makefileTargetRecipeLines(condSibOut, "vet-go"); !ok || !slices.Equal(got, []string{"$(GOCMD) vet ./..."}) {
			t.Fatalf("conditional vet with earlier sibling helper recipe mismatch: ok=%v got=%v\n%s", ok, got, condSibOut)
		}
	})

	t.Run("unused_vs_invoked_define_bodies_in_goflags_scan", func(t *testing.T) {
		// Unused templates containing GOFLAGS assignments must NOT be flagged.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "unused_global_export_goflags",
				mf:   "define UNUSED_TEMPLATE\nexport GOFLAGS := -run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unused_target_specific_goflags",
				mf:   "define UNUSED_TEMPLATE\ntest: GOFLAGS = -run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unused_nested_define_goflags",
				mf:   "define OUTER\ndefine INNER\nexport GOFLAGS := -run=^$$\nendef # inner\ntest: GOFLAGS = -run=^$$\nendef # outer\ntest:\n\tgo test ./...\n",
			},
			{
				name: "commented_out_eval_call",
				mf:   "define UNUSED_TEMPLATE\nexport GOFLAGS := -run=^$$\nendef\n# $(eval $(call UNUSED_TEMPLATE))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "invoked_template_sets_unrelated_target_goflags",
				mf:   "define SET_LINT\nlint: GOFLAGS = -mod=readonly\nendef\n$(eval $(call SET_LINT))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "invoked_dynamic_call_helper_with_zero_goflags_defines",
				mf:   "define RUN_HELPER\n$(call $(1),arg)\nendef\n$(eval $(call RUN_HELPER,echo))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unused_conditional_define_macro_name",
				mf:   "ifeq ($(CI),1)\nMACRO = UNUSED_A\nelse\nMACRO = UNUSED_B\nendif\ndefine $(MACRO)\nexport GOFLAGS := -run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "reassigned_define_macro_only_harmless_second_invoked",
				mf:   "override MACRO := FIRST\ndefine $(MACRO)\nexport GOFLAGS := -run=^$$\nendef\noverride MACRO := SECOND\ndefine $(MACRO)\nOK := 1\nendef\n$(eval $(call SECOND))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "resolved_computed_eval_points_to_harmless_template",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\ndefine SAFE_FLAGS\nSAFE := 1\nendef\noverride PROFILE := SAFE\n$(eval $($(PROFILE)_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unevaluated_global_wrapper_referencing_goflags_define",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\nWRAPPER = $(PROD_FLAGS)\ntest:\n\tgo test ./...\n",
			},
			{
				name: "three_stage_reassignment_eval_runs_on_unrelated_suite",
				mf:   "override SUITE := unit\nci-unit: test\ndefine SET_FLAGS\nci-$(SUITE): export GOFLAGS := -short\nendef\noverride SUITE := lint\n$(eval $(call SET_FLAGS))\noverride SUITE := other\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unused_global_var_holding_target_goflags",
				mf:   "TEST_FLAGS = test: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_top_level_var_sets_unrelated_lint_goflags",
				mf:   "LINT_FLAGS = lint: export GOFLAGS := -mod=readonly\n$(LINT_FLAGS)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_unrelated_sibling_lint_export_goflags",
				mf:   ".ONESHELL:\nlint:\n\texport GOFLAGS=-short\n\tgolangci-lint run ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_sibling_lint_export_goflags_under_all_target",
				mf:   ".ONESHELL:\nall: fmt vet lint test\nlint:\n\texport GOFLAGS=-short\n\tgolangci-lint run ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_sibling_lint_call_setup_flags_under_all_target",
				mf:   ".ONESHELL:\nall: lint test\nsetup_lint = export GOFLAGS=-short\nlint:\n\t$(call setup_lint)\n\tgolangci-lint run ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_test_recipe_calling_benign_recursive_find_root",
				mf:   ".ONESHELL:\nfind-root = $(if $(wildcard $(1)/go.mod),$(1),$(if $(filter /,$(realpath $(1))),,$(call find-root,$(1)/..)))\ntest:\n\troot=$$(echo $(call find-root,.))\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unused_recursive_equals_with_eval_goflags_stays_deferred",
				mf:   "UNUSED = $(eval export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unused_recursive_define_with_eval_goflags_stays_deferred",
				mf:   "define UNUSED\n$(eval export GOFLAGS := -short)\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unused_qmark_assignment_with_eval_goflags_stays_deferred",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nOPT ?= $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unused_plus_eq_on_recursive_var_stays_deferred",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nLAZY = init\nLAZY += $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "immediate_assign_copies_plain_define_without_eval",
				mf:   "define UNUSED_FLAGS\nexport GOFLAGS := -short\nendef\nCOPY := $(UNUSED_FLAGS)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "immediate_assign_runs_before_later_macro_redefinition",
				mf:   "enable_fast = ok\nREADY := $(enable_fast)\nenable_fast = $(eval export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_computed_eval_ignores_suffix_disjoint_define",
				mf:   "define UNUSED_OTHER\nexport GOFLAGS := -short\nendef\ndefine FULL_FLAGS\nSAFE := 1\nendef\nPROFILE := FULL\n$(eval $($(PROFILE)_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "deferred_equals_wrapper_cleared_before_eval_stays_clean",
				mf:   "define CURRENT_FLAGS\nexport GOFLAGS := -short\nendef\nLAZY_FLAGS = $(CURRENT_FLAGS)\nCURRENT_FLAGS =\n$(eval $(LAZY_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_undefine_clears_override_define",
				mf:   "override define FLAGS\nexport GOFLAGS := -short\nendef\noverride undefine FLAGS\n$(eval $(FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unused_value_copy_of_eval_goflags_stays_deferred",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nSAVED := $(value enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_define_in_ifeq_and_harmless_plain_define_in_else",
				mf:   "ifeq ($(PROFILE),full)\noverride define TEST_FLAGS\nSAFE := 1\nendef\nelse\ndefine TEST_FLAGS\nSAFE := 2\nendef\nendif\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_define_in_both_branches_blocks_later_plain_assignment",
				mf:   "ifeq ($(PROFILE),full)\noverride define TEST_FLAGS\nSAFE := 1\nendef\nelse\noverride define TEST_FLAGS\nSAFE := 2\nendef\nendif\nTEST_FLAGS = export GOFLAGS := -short\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "wrapped_apply_computed_profile_with_override_stays_clean",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\noverride PROFILE := FULL\napply = $(eval $($(PROFILE)_FLAGS))\n$(call apply)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nested_outer_apply_computed_profile_with_override_stays_clean",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\noverride PROFILE := FULL\napply = $(eval $($(PROFILE)_FLAGS))\nouter = $(apply)\n$(outer)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "two_hop_value_wrapper_stays_deferred_without_eval",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\ninspect = $(value enable_fast)\nOUT := $(inspect)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_profile_with_non_eval_apply_wrapper_evaled_stays_clean",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\n$(eval $(apply))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "phony_explicit_prereq_skips_pattern_rule_recipe_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\n.PHONY: setup-ci\nsetup-ci:\n\t@true\nsetup-%:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-ci\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "ignored_qmark_default_after_unconditional_colon_eq",
				mf:   "CI_ENV := SAFE := 1\nCI_ENV ?= export GOFLAGS := -short\n$(eval $(CI_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "ignored_qmark_define_after_unconditional_equals",
				mf:   "CI_ENV = SAFE := 1\ndefine CI_ENV ?=\nexport GOFLAGS := -short\nendef\n$(eval $(CI_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_prereq_target_does_not_reach_unrelated_pattern_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\noverride SETUP_TARGET := noop\nnoop:\n\t@true\nsetup-%:\n\t$(eval $(QUICK_FLAGS))\ntest: $(SETUP_TARGET)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_prefix_prereq_does_not_reach_unrelated_init_foo_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\noverride ENV := bar\nsetup-%: init-%\n\t@true\ninit-bar:\n\t@true\ninit-foo:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-$(ENV)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely reported GOFLAGS for test", tc.name)
			}
		}

		// Invoked templates and `define GOFLAGS` itself MUST still fail closed.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "define_goflags_itself",
				mf:   "define GOFLAGS\n-run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "three_stage_reassignment_eval_time_matches_ancestor",
				mf:   "SUITE := lint\ndefine SET_UNIT_GOFLAGS\nci-$(SUITE): export GOFLAGS := -short\nendef\nci-unit: test\nSUITE := unit\n$(eval $(call SET_UNIT_GOFLAGS))\nSUITE := other\ntest:\n\tgo test ./...\n",
			},
			{
				name: "global_wrapper_var_evaluated_reaches_define_goflags",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\nWRAPPER = $(PROD_FLAGS)\n$(eval $(WRAPPER))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "global_value_wrapper_var_evaluated_reaches_define_goflags",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\nWRAPPER := $(value PROD_FLAGS)\n$(eval $(WRAPPER))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "substitution_ref_in_eval_reaches_define_goflags",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\n$(eval $(PROD_FLAGS:foo=bar))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "substitution_ref_inside_template_reaches_define_goflags",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\ndefine CI_DEFAULTS\n$(PROD_FLAGS:foo=bar)\nendef\n$(eval $(CI_DEFAULTS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "conditional_define_name_resolves_to_goflags",
				mf:   "ifeq ($(CI),1)\nMACRO = GOFLAGS\nelse\nMACRO = OTHER\nendif\ndefine $(MACRO)\n-run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "conditional_define_macro_name_invoked_via_call",
				mf:   "ifeq ($(CI),1)\nMACRO = APPLY_FLAGS\nelse\nMACRO = OTHER\nendif\ndefine $(MACRO)\nexport GOFLAGS := -run=^$$\nendef\n$(eval $(call APPLY_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "reassigned_define_macro_first_invoked_at_read_time",
				mf:   "override MACRO := FIRST\ndefine $(MACRO)\nexport GOFLAGS := -run=^$$\nendef\noverride MACRO := SECOND\ndefine $(MACRO)\nOK := 1\nendef\n$(eval $(call FIRST))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "direct_variable_ref_inside_reachable_template",
				mf:   "define CI_FLAGS\nexport GOFLAGS := -run=^$$\nendef\ndefine CI_DEFAULTS\n$(CI_FLAGS)\nendef\n$(eval $(CI_DEFAULTS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unresolvable_computed_eval_with_goflags_define_present",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\n$(eval $($(PROFILE)_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unresolved_define_macro_name_setting_goflags",
				mf:   "define $(UNKNOWN_MACRO)\nexport GOFLAGS := -run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "eval_call_global_goflags",
				mf:   "define APPLY_FLAGS\nexport GOFLAGS := -run=^$$\nendef\n$(eval $(call APPLY_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "eval_call_parameterized_target_goflags",
				mf:   "define SET_FLAGS\n$(1): GOFLAGS = -run=^$$\nendef\n$(eval $(call SET_FLAGS,test))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "eval_direct_template_ref",
				mf:   "define APPLY_FLAGS\nexport GOFLAGS := -run=^$$\nendef\n$(eval $(APPLY_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "transitive_double_dollar_eval_call",
				mf:   "define INNER\nexport GOFLAGS := -run=^$$\nendef\ndefine OUTER\n$$(eval $$(call INNER))\nendef\n$(eval $(call OUTER))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "dynamic_call_with_goflags_define_present",
				mf:   "define APPLY_FLAGS\nexport GOFLAGS := -run=^$$\nendef\n$(eval $(call $(WHICH_MACRO)))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "invoked_dynamic_call_helper_when_goflags_define_exists",
				mf:   "define APPLY_FLAGS\nexport GOFLAGS := -run=^$$\nendef\ndefine RUN_HELPER\n$(call $(1),arg)\nendef\n$(eval $(call RUN_HELPER,APPLY_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "recipe_time_eval_hides_goflags_define",
				mf:   "define FAST_FLAGS\nexport GOFLAGS := -short\nendef\ntest:\n\t$(eval $(FAST_FLAGS))\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "recipe_time_inline_eval_export_goflags",
				mf:   "test:\n\t$(eval export GOFLAGS := -short)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "prereq_recipe_time_eval_hides_goflags_define",
				mf:   "define FAST_FLAGS\nexport GOFLAGS := -short\nendef\nprep:\n\t$(eval $(FAST_FLAGS))\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cond_shared_recipe_eval_hides_goflags_define",
				mf:   "define FAST_FLAGS\nexport GOFLAGS := -short\nendef\nifeq ($(OS),linux)\ntest:\nelse\nlint:\nendif\n\t$(eval $(FAST_FLAGS))\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "continued_target_header_recipe_eval_hides_goflags",
				mf:   "define FAST_FLAGS\nexport GOFLAGS := -short\nendef\nlint \\\ntest:\n\t$(eval $(FAST_FLAGS))\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_if_eval_export_goflags",
				mf:   "$(eval $(if $(FAST),export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_or_eval_export_goflags",
				mf:   "$(eval $(or $(A),export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_strip_eval_export_goflags",
				mf:   "$(eval $(strip export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_subst_eval_export_goflags",
				mf:   "$(eval $(subst X,GOFLAGS,export X := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_join_eval_export_goflags",
				mf:   "$(eval $(join export ,GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_direct_define_flags_in_recipe",
				mf:   ".ONESHELL:\ndefine FLAGS\nexport GOFLAGS=-short\nendef\ntest:\n\t$(FLAGS)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "apply_wrapper_eval_dollar1_via_call",
				mf:   "define CI_FLAGS\nexport GOFLAGS := -short\nendef\napply = $(eval $(1))\n$(call apply,$(CI_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "apply_wrapper_eval_inline_goflags_via_call",
				mf:   "apply = $(eval $(1))\n$(call apply,export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "bfs_9th_apply_goflags_fails_closed",
				mf: "define FAST_FLAGS\nexport GOFLAGS := -short\nendef\napply = $(eval $(1))\n" +
					"$(call apply,r1: ; @true) $(call apply,r2: ; @true) $(call apply,r3: ; @true) $(call apply,r4: ; @true) " +
					"$(call apply,r5: ; @true) $(call apply,r6: ; @true) $(call apply,r7: ; @true) $(call apply,r8: ; @true) " +
					"$(call apply,$(FAST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_call_without_eval_sets_goflags",
				mf:   "set_short = $(1): export GOFLAGS := -short\n$(call set_short,test)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_value_define_flags_in_recipe",
				mf:   ".ONESHELL:\ndefine FLAGS\nexport GOFLAGS=-short\nendef\ntest:\n\t$(value FLAGS)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_global_var_flags_in_recipe",
				mf:   ".ONESHELL:\nFLAGS = export GOFLAGS=-short\ntest:\n\t$(FLAGS)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_direct_shell_export_goflags_in_recipe",
				mf:   ".ONESHELL:\ntest:\n\texport GOFLAGS=-short\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_top_level_var_ref_sets_target_goflags",
				mf:   "TEST_FLAGS = test: export GOFLAGS := -short\n$(TEST_FLAGS)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_top_level_brace_var_ref_sets_target_goflags",
				mf:   "define TEST_FLAGS\ntest: export GOFLAGS := -short\nendef\n${TEST_FLAGS}\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_test_recipe_call_setup_flags_var",
				mf:   ".ONESHELL:\nsetup_flags = export GOFLAGS=-short\ntest:\n\t$(call setup_flags)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_test_recipe_call_setup_flags_define_and_nested",
				mf:   ".ONESHELL:\ninner_flags = echo prep; export GOFLAGS=-short\ndefine setup_flags\n$(call inner_flags)\nendef\ntest:\n\t$(call setup_flags)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_test_recipe_call_parameterized_export_goflags",
				mf:   ".ONESHELL:\nsetup_env = export $(1)=-short\ntest:\n\t$(call setup_env,GOFLAGS)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_test_recipe_call_wrapper_forwarding_flags_var",
				mf:   ".ONESHELL:\nFLAGS = export GOFLAGS=-short\nwrap = $(1)\ntest:\n\t$(call wrap,$(FLAGS))\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "immediate_colon_eq_expands_recursive_eval_macro_at_parse_time",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nREADY := $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "immediate_double_colon_eq_expands_recursive_eval_macro",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nREADY ::= $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "immediate_define_colon_eq_expands_recursive_eval_macro",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\ndefine READY :=\n$(enable_fast)\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "shell_bang_eq_expands_recursive_eval_macro_at_parse_time",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nREADY != echo $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "plus_eq_on_simple_var_expands_recursive_eval_macro_at_parse_time",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nREADY := init\nREADY += $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "rule_prereq_expands_recursive_eval_macro_at_parse_time",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\ntest: $(enable_fast)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "recipe_expands_recursive_eval_macro_at_recipe_time",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\ntest:\n\t@echo $(enable_fast)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_computed_eval_reaches_quick_flags",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nPROFILE := FULL\n$(eval $($(PROFILE)_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_colon_eq_saved_flags_survives_clearing_source_define",
				mf:   "define CURRENT_FLAGS\nexport GOFLAGS := -short\nendef\nSAVED_FLAGS := $(CURRENT_FLAGS)\nCURRENT_FLAGS =\n$(eval $(SAVED_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_colon_eq_saved_flags_survives_clearing_source_var",
				mf:   "CURRENT_FLAGS = test: export GOFLAGS := -short\nSAVED_FLAGS := $(CURRENT_FLAGS)\nCURRENT_FLAGS =\n$(eval $(SAVED_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "plain_assignment_cannot_erase_override_define",
				mf:   "override define FLAGS\nexport GOFLAGS := -short\nendef\nFLAGS =\n$(eval $(FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "plain_undefine_cannot_erase_override_define",
				mf:   "override define FLAGS\nexport GOFLAGS := -short\nendef\nundefine FLAGS\n$(eval $(FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_colon_eq_preserves_dynamic_computed_ref_after_clearing_inner",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nINNER = $($(UNSET)_FLAGS)\nSAVED_FLAGS := $(INNER)\nINNER =\n$(eval $(SAVED_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_value_copy_preserves_single_eval_goflags_until_eval",
				mf:   "CURRENT_FLAGS = $(eval export GOFLAGS := -short)\nSAVED_FLAGS := $(value CURRENT_FLAGS)\nCURRENT_FLAGS =\n$(eval $(SAVED_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_value_copy_preserves_late_defined_payload_goflags",
				mf:   "CURRENT_FLAGS = $(PAYLOAD_FLAGS)\nSAVED_FLAGS := $(value CURRENT_FLAGS)\nCURRENT_FLAGS =\nPAYLOAD_FLAGS = export GOFLAGS := -short\n$(eval $(SAVED_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_define_in_ifeq_does_not_hide_plain_define_in_else",
				mf:   "ifeq ($(PROFILE),full)\noverride define TEST_FLAGS\nSAFE := 1\nendef\nelse\ndefine TEST_FLAGS\nexport GOFLAGS := -short\nendef\nendif\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_define_in_ifeq_does_not_hide_plain_assign_in_else_ifeq",
				mf:   "ifeq ($(PROFILE),full)\noverride define TEST_FLAGS\nSAFE := 1\nendef\nelse ifeq ($(PROFILE),quick)\nTEST_FLAGS = export GOFLAGS := -short\nendif\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "partial_override_define_survives_plain_clear_after_endif",
				mf:   "ifeq ($(PROFILE),quick)\noverride define TEST_FLAGS\nexport GOFLAGS := -short\nendef\nendif\nTEST_FLAGS =\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "wrapped_apply_computed_profile_invoked_via_var_ref",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE := FULL\napply = $(eval $($(PROFILE)_FLAGS))\n$(apply)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "wrapped_apply_computed_profile_invoked_via_call",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE := FULL\napply = $(eval $($(PROFILE)_FLAGS))\n$(call apply)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nested_outer_wrapper_apply_computed_profile",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE := FULL\napply = $(eval $($(PROFILE)_FLAGS))\nouter = $(apply)\n$(outer)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "call_apply_double_dollar_computed_profile_propagates_pattern",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE := FULL\napply = $(1)\n$(eval $(call apply,$$($(PROFILE)_FLAGS)))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "non_override_profile_with_non_eval_apply_wrapper_evaled_fails_closed",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE := FULL\napply = $($(PROFILE)_FLAGS)\n$(eval $(apply))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pattern_rule_prereq_recipe_eval_exports_goflags",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nsetup-%:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-ci\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "transitive_pattern_rule_prereq_recipe_eval_exports_goflags",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nsetup-%:\n\t$(eval $(QUICK_FLAGS))\nmid: setup-ci\ntest: mid\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "chained_pattern_rule_prereqs_recipe_eval_exports_goflags",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nsetup-%: init-%\ninit-%:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-ci\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "partial_branch_assign_does_not_suppress_later_qmark_goflags",
				mf:   "ifeq ($(X),1)\nCI_ENV := SAFE := 1\nendif\nCI_ENV ?= export GOFLAGS := -short\n$(eval $(CI_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "undefined_qmark_default_exports_goflags_on_eval",
				mf:   "CI_ENV ?= export GOFLAGS := -short\n$(eval $(CI_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unconstrained_path_reaches_pattern_prereq_after_shorter_constrained_path",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nx%: %\n\t@true\nfoo:\n\t$(eval $(QUICK_FLAGS))\nhop1: hop2\nhop2: xfoo\ntest: xxfoo hop1\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_prereq_reaches_pattern_rule_recipe_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nSETUP_TARGET := noop\nnoop:\n\t@true\nsetup-%:\n\t$(eval $(QUICK_FLAGS))\ntest: $(SETUP_TARGET)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_prereq_reaches_transitive_recipe_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nSETUP_TARGET := noop\nnoop:\n\t@true\nsetup-ci: inner-setup\ninner-setup:\n\t$(eval $(QUICK_FLAGS))\ntest: $(SETUP_TARGET)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_prefix_prereq_reaches_pattern_then_concrete_init_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nENV := bar\nsetup-%: init-%\n\t@true\ninit-foo:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-$(ENV)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_prefix_prereq_reaches_pattern_then_concrete_leaf_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nENV := bar\nsetup-%: init-%\n\t@true\ninit-foo: leaf\nleaf:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-$(ENV)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s missed active GOFLAGS from define template", tc.name)
			}
		}
	})
}

func TestIssue247MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("deterministic_freeze_limit_overflow", func(t *testing.T) {
		var sb strings.Builder
		for i := 1; i <= 39; i++ {
			fmt.Fprintf(&sb, "define PROFILE_%02d\nSAFE_%02d := 1\nendef\n", i, i)
		}
		sb.WriteString("define PROFILE_40\nexport GOFLAGS := -short\nendef\n")
		sb.WriteString("SAVED := $(PROFILE_$(NAME))\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		mf40 := sb.String()
		for iter := range 32 {
			if !makefileSetsGOFLAGSForTarget(mf40, "test") {
				t.Fatalf("iter %d: 40-profile overflowed immediate freeze failed open", iter)
			}
		}

		// Chained freeze of an overflowed variable also fails closed deterministically.
		mfChained := strings.Replace(mf40, "$(eval $(SAVED))", "SAVED2 := $(SAVED)\n$(eval $(SAVED2))", 1)
		for iter := range 16 {
			if !makefileSetsGOFLAGSForTarget(mfChained, "test") {
				t.Fatalf("iter %d: chained 40-profile overflowed freeze failed open", iter)
			}
		}

		// Overflowed freeze in target-override analysis also fails closed deterministically.
		var sbOverride strings.Builder
		for i := 1; i <= 39; i++ {
			fmt.Fprintf(&sbOverride, "define RULE_%02d\nr%02d:\n\t@true\nendef\n", i, i)
		}
		sbOverride.WriteString("define RULE_40\ntest:\n\t$(GOTEST) -short ./...\nendef\n")
		sbOverride.WriteString("SAVED := $(RULE_$(NAME))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n")
		mfOverride40 := sbOverride.String()
		for iter := range 32 {
			if got, _ := makefileTargetRecipeLines(mfOverride40, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("iter %d: 40-rule overflowed immediate freeze override failed open: got=%v", iter, got)
			}
		}

		// Unused overflowed freeze must not false-positive when never expanded or evaluated.
		mfUnused := strings.Replace(mf40, "$(eval $(SAVED))\n", "", 1)
		if makefileSetsGOFLAGSForTarget(mfUnused, "test") {
			t.Fatal("unused 40-profile frozen variable falsely rejected test")
		}
	})

	t.Run("word_splitting_unquoted_positional_forwarders", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "unquoted_dollar1_splits_function_call",
				script: "finish() { exec true; }\nrun() { $1; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar_star_splits_function_call",
				script: "finish() { exec true; }\nrun() { $*; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar_at_splits_function_call",
				script: "finish() { exec true; }\nrun() { $@; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar1_splits_exec_builtin",
				script: "run() { $1; }\nrun \"exec true\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar1_splits_builtin_exec",
				script: "run() { $1; }\nrun \"builtin exec true\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar1_splits_command_exec",
				script: "run() { $1; }\nrun \"command exec true\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar1_splits_cd",
				script: "run() { $1; }\nrun \"cd /tmp\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar1_splits_goflags",
				script: "run() { $1; }\nrun \"GOFLAGS=-short go version\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected parse error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		// Double-quoted `"$1"` and `"$@"` do NOT word-split `"finish now"`.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "quoted_dollar1_does_not_split",
				script: "finish() { exec true; }\nrun() { \"$1\"; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "quoted_dollar_at_does_not_split",
				script: "finish() { exec true; }\nrun() { \"$@\"; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid quoted forwarder: ok=%v err=%v", tc.name, ok, err)
			}
		}
	})

	t.Run("forwarded_explicit_external_tool_path", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "quoted_dollar_at_goroot_go",
				script: "run() { \"$@\"; }\nrun \"$GOROOT/bin/go\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "quoted_dollar1_runner_temp_helm",
				script: "run() { \"$1\" \"$2\"; }\nrun \"${RUNNER_TEMP}/helm\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "quoted_dollar_at_with_env_wrapper_and_path",
				script: "run() { \"$@\"; }\nrun env \"$GOROOT/bin/go\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected explicit tool path through forwarder: ok=%v err=%v", tc.name, ok, err)
			}
		}

		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "bare_dynamic_var_through_forwarder_rejected",
				script: "run() { \"$@\"; }\nrun \"$action\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "slash_only_inside_param_default_rejected",
				script: "run() { \"$@\"; }\nrun \"${action:-./scripts/ci}\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_forwarder_with_dollar_path_rejected",
				script: "run() { $1; }\nrun \"$GOROOT/bin/go\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "forwarded_goflags_before_path_rejected",
				script: "run() { \"$@\"; }\nrun GOFLAGS=-short \"$GOROOT/bin/go\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}
	})

	t.Run("immediate_assign_drops_stale_late_bound_refs", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "saved_empty_current_later_redefined_goflags",
				mf:   "CURRENT =\nSAVED := $(CURRENT)\nCURRENT = export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "saved_via_inner_late_var_undefined_at_freeze",
				mf:   "INNER = $(LATE)\nSAVED := $(INNER)\nLATE = export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "saved_empty_current_later_redefined_target_override",
				mf:   "CURRENT =\nSAVED := $(CURRENT)\nCURRENT = test: ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely reported GOFLAGS from stale late-bound ref", tc.name)
			}
			if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected race test recipe: ok=%v got=%v", tc.name, ok, got)
			}
		}

		// Positive fail-closed checks: `$(value ...)`, `$$(...)`, and pre-existing `-short` MUST still be caught.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "saved_when_current_already_short",
				mf:   "CURRENT = export GOFLAGS := -short\nSAVED := $(CURRENT)\nCURRENT =\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "saved_value_current_preserves_late_payload",
				mf:   "CURRENT = $(PAYLOAD)\nSAVED := $(value CURRENT)\nCURRENT =\nPAYLOAD = test: export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "saved_double_dollar_late_ref_preserved",
				mf:   "INNER = $$(LATE)\nSAVED := $(INNER)\nLATE = test: export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}
	})

	t.Run("local_var_bound_to_go_in_helper", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "local_cmd_go_accepted",
				script: "run_go() {\n  local cmd=go\n  \"$cmd\" version\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_goroot_bin_go_accepted",
				script: "run_go() {\n  local cmd=\"$GOROOT/bin/go\"\n  \"$cmd\" version\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_go_with_safe_echo_accepted",
				script: "run_go() {\n  local cmd=go\n  echo checking\n  \"$cmd\" version\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid local command var: ok=%v err=%v", tc.name, ok, err)
			}
		}

		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "local_cmd_exec_rejected",
				script: "run_go() {\n  local cmd=exec\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_exit_zero_rejected",
				script: "run_go() {\n  local cmd=exit\n  \"$cmd\" 0\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_reassigned_to_exec_rejected",
				script: "run_go() {\n  local cmd=go\n  cmd=exec\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_mutated_via_dynamic_scope_callee_rejected",
				script: "mutate() { cmd=exec; }\nrun_go() {\n  local cmd=go\n  mutate\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_mutated_by_read_rejected",
				script: "run_go() {\n  local cmd=go\n  read cmd <<< exec\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_conditional_reassignment_rejected",
				script: "run_go() {\n  local cmd=go\n  if true; then cmd=exec; fi\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_points_to_exec_helper_rejected",
				script: "finish() { exec true; }\nrun_go() {\n  local cmd=finish\n  \"$cmd\"\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "redefined_func_does_not_inherit_stale_local_cmd",
				script: "run_go() {\n  local cmd=go\n  \"$cmd\" version\n}\nrun_go() {\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}
	})

	t.Run("double_quoted_trap_exit_status_analyzed_pre_unquote", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "double_quoted_unescaped_dollar_qmark_and_status_rejected",
				script: "trap \"status=$?; exit $status\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "double_quoted_unescaped_dollar_qmark_escaped_status_rejected",
				script: "trap \"status=$?; exit \\\"\\$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "double_quoted_braced_dollar_qmark_rejected",
				script: "trap \"status=${?}; exit \\\"\\$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "double_quoted_escaped_qmark_unescaped_status_rejected",
				script: "trap \"status=\\$?; exit \\\"$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_installed_double_quoted_trap_rejected",
				script: "install_trap() {\n  trap \"status=$?; exit \\\"\\$status\\\"\" EXIT\n}\ninstall_trap\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "single_quoted_exit_trap_accepted",
				script: "trap 'status=$?; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "escaped_double_quoted_exit_trap_accepted",
				script: "trap \"status=\\$?; exit \\\"\\$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "escaped_status_with_install_time_tmpdir_accepted",
				script: "trap \"status=\\$?; rm -rf \\\"$TMPDIR\\\"; exit \\\"\\$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid status-preserving EXIT trap: ok=%v err=%v", tc.name, ok, err)
			}
		}
	})

	t.Run("source_order_explicit_recipe_target_expansion", func(t *testing.T) {
		// Explicit recipe bound to `other` at rule read time; later reassignment
		// `override JOB := ci-race` must NOT retroactively mark `ci-race` as
		// skipping implicit `%` pattern rules.
		mfMissingExplicit := "override JOB := other\n$(JOB):\n\t@echo other\noverride JOB := ci-race\nci-%: test\n\t@echo implicit\nci-race: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfMissingExplicit, "test") {
			t.Fatal("end-of-file JOB reassignment falsely exempted ci-race from implicit ci-%: test rule")
		}

		// Explicit recipe bound to `ci-race` at rule read time; later reassignment
		// `override JOB := other` does NOT erase `ci-race`'s explicit recipe.
		mfHasExplicit := "override JOB := ci-race\n$(JOB):\n\t@echo explicit\noverride JOB := other\nci-%: test\n\t@echo implicit\nci-race: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfHasExplicit, "test") {
			t.Fatal("source-order explicit recipe on override JOB := ci-race falsely triggered implicit ci-%: test")
		}

		// Source-order recipe-target binding also catches recipe-time $(eval)
		// bound to `test` before `JOB` is later reassigned to `lint`.
		mfRecipeTargetReassigned := "JOB := test\n$(JOB):\n\t$(eval export GOFLAGS := -short)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nJOB := lint\n"
		if !makefileSetsGOFLAGSForTarget(mfRecipeTargetReassigned, "test") {
			t.Fatal("source-order recipe-time $(eval export GOFLAGS := -short) missed when JOB later changed to lint")
		}
	})

	t.Run("evaluated_double_colon_next_to_single_colon", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eval_double_colon_after_single_colon",
				mf:   "define EXTRA\ntest::\n\t@echo EXTRA\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(EXTRA))\n",
			},
			{
				name: "eval_double_colon_before_single_colon",
				mf:   "define EXTRA\ntest::\n\t@echo EXTRA\nendef\n$(eval $(EXTRA))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_empty_double_colon_after_single_colon",
				mf:   "define EXTRA\ntest::\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(EXTRA))\n",
			},
			{
				name: "eval_single_colon_next_to_double_colon",
				mf:   "define EXTRA\ntest: dep\nendef\ntest::\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(EXTRA))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open on mixed : and :: target entries: got=%v", tc.name, got)
			}
		}

		// Pure double-colon rule alongside evaluated double-colon rule is valid in GNU Make.
		mfBothDoubleColon := "define EXTRA\ntest::\n\t@echo EXTRA\nendef\ntest::\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(EXTRA))\n"
		if got, ok := makefileTargetRecipeLines(mfBothDoubleColon, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("valid matching :: rules falsely rejected: ok=%v got=%v", ok, got)
		}
	})

	t.Run("evaluated_template_prereq_edges", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "evaluated_define_emits_both_goflags_and_prereq_edge",
				mf:   "define QUICK\nci-quick: export GOFLAGS := -short\nci-quick: test\nendef\n$(eval $(QUICK))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "evaluated_define_emits_prereq_edge_for_top_level_goflags",
				mf:   "ci-quick: export GOFLAGS := -short\ndefine WIRE\nci-quick: test\nendef\n$(eval $(WIRE))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "parameterized_evaluated_define_wires_ci_quick_to_test",
				mf:   "ci-quick: export GOFLAGS := -short\ndefine WIRE\n$(1): $(2)\nendef\n$(eval $(call WIRE,ci-quick,test))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_eval_wires_ci_quick_to_test",
				mf:   "ci-quick: export GOFLAGS := -short\n$(eval ci-quick: test)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (evaluated template prerequisite edge missed)", tc.name)
			}
		}

		// Unused define blocks and unrelated evaluated edges must remain accepted.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "unused_define_with_goflags_and_edge_ignored",
				mf:   "define QUICK\nci-quick: export GOFLAGS := -short\nci-quick: test\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "parameterized_evaluated_define_wires_unrelated_targets",
				mf:   "ci-quick: export GOFLAGS := -short\ndefine WIRE\n$(1): $(2)\nendef\n$(eval $(call WIRE,ci-lint,lint))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely reported GOFLAGS on test", tc.name)
			}
		}
	})

	t.Run("arithmetic_eval_not_treated_as_subshell", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "trap_inline_arith_clears_status",
				script: "trap 'status=$?; (( status = 0 )) || true; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "trap_inline_arith_compound_and_clears_status",
				script: "trap 'status=$?; (( status > 0 && (status = 0) )) || true; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cleanup_func_arith_clears_status",
				script: "cleanup() {\n  status=$?\n  (( status = 0 )) || true\n  exit \"$status\"\n}\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cleanup_func_arith_increment_mutates_status",
				script: "cleanup() {\n  status=$?\n  (( status++ )) || true\n  exit \"$status\"\n}\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "top_level_arith_mutates_tracked_action_var",
				script: "action=echo\n(( action = 0 )) || true\n\"$action\" hi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (arithmetic mutation treated as subshell)", tc.name)
			}
		}

		// Real single-paren subshell `( exec true )` does not abort the parent shell.
		ok, err := activeShellHasMatchingGoTest("( exec true )\ngo test -race -cover -count=1 -timeout=25m ./...\n", pred)
		if err != nil || !ok {
			t.Fatalf("real subshell falsely rejected: ok=%v err=%v", ok, err)
		}
	})

	t.Run("balanced_make_target_splitting_addprefix_and_filter_out", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "addprefix_bin_rule_after_test_does_not_override_test",
				mf:   "TOOLS := foo bar\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(addprefix bin/,$(TOOLS)):\n\t@echo build\n",
			},
			{
				name: "addsuffix_rule_after_test_does_not_override_test",
				mf:   "SRCS := a b\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(addsuffix .o,$(SRCS)):\n\t@echo compile\n",
			},
			{
				name: "filter_out_test_rule_after_test_does_not_override_test",
				mf:   "override TARGETS := test lint\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out test, $(TARGETS)):\n\t@echo other\n",
			},
			{
				name: "override_filter_out_non_test_rule_after_test_accepted",
				mf:   "override B := a lint vet\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out a, $(B)):\n\t@echo tool\n",
			},
		} {
			got, ok := makefileTargetRecipeLines(tc.mf, "test")
			if !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected intact race test recipe: ok=%v got=%v", tc.name, ok, got)
			}
		}

		// Non-override `filter-out a, $(B)` CAN override `test` via `make B=test test`,
		// and `$(addprefix te,$(SUFFIX)):` CAN override `test` via `make SUFFIX=st test`.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "cli_overridable_filter_out_can_override_test",
				mf:   "B := a lint\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out a, $(B)):\n\t@echo override\n",
			},
			{
				name: "addprefix_matching_test_prefix_can_override_test",
				mf:   "SUFFIX := st\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(addprefix te,$(SUFFIX)):\n\t@echo override\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}

		// Target-specific GOFLAGS on `$(addprefix bin/,$(TOOLS)):` does not affect `test`.
		mfAddprefixGOFLAGS := "TOOLS := foo bar\n$(addprefix bin/,$(TOOLS)): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfAddprefixGOFLAGS, "test") {
			t.Fatal("$(addprefix bin/,$(TOOLS)): export GOFLAGS falsely rejected test")
		}
	})

	t.Run("define_qmark_first_body_kept_second_ignored", func(t *testing.T) {
		mfFirstQmark := "define TEST_ENV ?=\nexport GOFLAGS := -short\nendef\n$(eval $(TEST_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfFirstQmark, "test") {
			t.Fatal("first `define TEST_ENV ?=` body was dropped at endef")
		}

		mfFirstQmarkOverride := "define EXTRA ?=\ntest:\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(EXTRA))\n"
		if got, _ := makefileTargetRecipeLines(mfFirstQmarkOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("first `define EXTRA ?=` override body was dropped at endef: got=%v", got)
		}

		// A second `define TEST_ENV ?=` after an unconditional prior definition is ignored.
		mfSecondQmarkIgnored := "define TEST_ENV\nSAFE := 1\nendef\ndefine TEST_ENV ?=\nexport GOFLAGS := -short\nendef\n$(eval $(TEST_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfSecondQmarkIgnored, "test") {
			t.Fatal("second `define TEST_ENV ?=` after unconditional define falsely triggered GOFLAGS")
		}

		mfDoubleQmarkIgnored := "define TEST_ENV ?=\nSAFE := 1\nendef\ndefine TEST_ENV ?=\nexport GOFLAGS := -short\nendef\n$(eval $(TEST_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfDoubleQmarkIgnored, "test") {
			t.Fatal("second `define TEST_ENV ?=` after prior unconditional `define TEST_ENV ?=` falsely triggered GOFLAGS")
		}
	})

	t.Run("exit_trap_cd_after_status_capture_allowed", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "inline_exit_trap_cd_after_status_capture",
				script: "trap 'status=$?; cd /tmp; rm -rf \"$WORKDIR\"; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_exit_trap_cd_after_status_capture",
				script: "cleanup() {\n  status=$?\n  cd /tmp\n  exit \"$status\"\n}\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "inline_exit_trap_calls_cd_helper_after_status_capture",
				script: "cleanup_dir() { cd /tmp; }\ntrap 'status=$?; cleanup_dir; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid status-preserving EXIT trap with cd: ok=%v err=%v", tc.name, ok, err)
			}
		}

		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "inline_exit_trap_cd_before_status_capture_rejected",
				script: "trap 'cd /tmp; status=$?; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_exit_trap_cd_before_status_capture_rejected",
				script: "cleanup() {\n  cd /tmp\n  status=$?\n  exit \"$status\"\n}\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cd_helper_called_directly_before_go_test_rejected",
				script: "cleanup() {\n  status=$?\n  cd /tmp\n  exit \"$status\"\n}\ncleanup\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "err_trap_doing_cd_rejected",
				script: "trap 'cd /tmp' ERR\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}
	})

	t.Run("freeze_preserves_builtin_func_conditions_and_call_arg_double_dollar", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "frozen_if_with_truthy_var_sets_goflags",
				mf:   "USE_SHORT := 1\nCURRENT = $(if $(USE_SHORT),export GOFLAGS := -short)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_or_branch_sets_goflags",
				mf:   "CURRENT = $(or $(EMPTY),export GOFLAGS := -short)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_and_branch_sets_goflags",
				mf:   "USE_SHORT := 1\nCURRENT = $(and $(USE_SHORT),export GOFLAGS := -short)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_filter_branch_sets_goflags",
				mf:   "CURRENT = $(filter test%,test test-unit): export GOFLAGS := -short\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_call_arg_double_dollar_late_ref",
				mf:   "make_flags = $(1)\nSAVED := $(call make_flags,$$(LATE))\nLATE = test: export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_indirect_computed_profile_qmark_sets_goflags",
				mf:   "PROFILE ?= P00\ndefine P00_FLAGS\nSAFE := 1\nendef\ndefine P01_FLAGS\nexport GOFLAGS := -short\nendef\nCUR = $($(PROFILE)_FLAGS)\nSAVED := $(CUR)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		// Indirect 40-profile freeze (`CUR = $($(PROFILE)_FLAGS)` -> `SAVED := $(CUR)`)
		// must deterministically fail closed via freezeOverflow.
		var sbIndirect40 strings.Builder
		sbIndirect40.WriteString("PROFILE ?= P00\n")
		for i := range 39 {
			fmt.Fprintf(&sbIndirect40, "define P%02d_FLAGS\nSAFE_%02d := 1\nendef\n", i, i)
		}
		sbIndirect40.WriteString("define P39_FLAGS\nexport GOFLAGS := -short\nendef\n")
		sbIndirect40.WriteString("CUR = $($(PROFILE)_FLAGS)\nSAVED := $(CUR)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		mfIndirect40 := sbIndirect40.String()
		for iter := range 16 {
			if !makefileSetsGOFLAGSForTarget(mfIndirect40, "test") {
				t.Fatalf("iter %d: indirect 40-profile freeze failed open", iter)
			}
		}

		// Negative checks: override-empty `$(if ...)` false branch and stale empty var in `$(call ...)` remain accepted.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "override_empty_if_condition_skips_then_branch",
				mf:   "override USE_SHORT :=\nCURRENT = $(if $(USE_SHORT),export GOFLAGS := -short,SAFE := 1)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_call_with_empty_single_dollar_arg_drops_stale_ref",
				mf:   "make_flags = $(1)\nLATE =\nSAVED := $(call make_flags,$(LATE))\nLATE = test: export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely reported GOFLAGS", tc.name)
			}
		}
	})

	t.Run("concatenated_make_func_tokens_and_dynamic_affixes_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "concatenated_addprefix_and_var_overrides_test",
				mf:   "A :=\nX := foo\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(addprefix bin/,$(A))$(X):\n\t@echo OVERRIDDEN_SKIP\n",
			},
			{
				name: "concatenated_filter_out_and_var_overrides_test",
				mf:   "A :=\nX := foo\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out test,$(A))$(X):\n\t@echo OVERRIDDEN_SKIP\n",
			},
			{
				name: "addsuffix_with_var_in_affix_overrides_test",
				mf:   "SEP := x\nTOOLS := foo\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(addsuffix $(SEP).o,$(TOOLS)):\n\t@echo OVERRIDDEN_SKIP\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}

		mfAddprefixVarGOFLAGS := "SEP := x\nTOOLS := foo\n$(addprefix bin/$(SEP),$(TOOLS)): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfAddprefixVarGOFLAGS, "test") {
			t.Fatal("$(addprefix bin/$(SEP),$(TOOLS)): export GOFLAGS failed open")
		}
	})

	t.Run("synthesized_double_colon_before_test_and_benign_eval_before_test", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "call_arg_synthesizes_double_colon_before_test",
				mf:   "define EXTRA\ntest:$(1)\n\t@echo EXTRA_ONLY\nendef\n$(eval $(call EXTRA,:))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "subst_synthesizes_double_colon_before_test",
				mf:   "$(eval $(subst X,:,testXX ; @echo EXTRA_ONLY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "var_expansion_synthesizes_double_colon_before_test",
				mf:   "C := :\n$(eval test$(C)$(C) ; @echo EXTRA_ONLY)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open on synthesized :: before single-colon test: got=%v", tc.name, got)
			}
		}

		// Benign `$(eval ...)` calls before `test:` must stay accepted.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "benign_eval_var_assign_before_test",
				mf:   "$(eval OTHER := 1)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_eval_unrelated_rule_before_test",
				mf:   "$(eval lint: ; @echo ok)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_eval_call_logger_before_test",
				mf:   "LOG = $(info $(1))\n$(eval $(call LOG,hello))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected intact test recipe: ok=%v got=%v", tc.name, ok, got)
			}
		}
	})

	t.Run("eval_unconditional_phony_skips_implicit_pattern", func(t *testing.T) {
		mfUncondEvalPhony := "$(eval .PHONY: collector-check)\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfUncondEvalPhony, "test") {
			t.Fatal("unconditional $(eval .PHONY: collector-check) falsely triggered implicit collector-%: test")
		}

		// Conditional `ifeq`-guarded `$(eval .PHONY: ...)` must NOT exempt `collector-check`.
		mfCondEvalPhony := "ifeq ($(OS),linux)\n$(eval .PHONY: collector-check)\nendif\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfCondEvalPhony, "test") {
			t.Fatal("conditional $(eval .PHONY: collector-check) failed open")
		}
	})

	t.Run("local_wrapper_builtins_trap_raw_provenance_expansion_mutations_and_partial_quoting", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "local_cmd_builtin_exit_zero_rejected",
				script: "run_go() { local cmd=builtin; \"$cmd\" exit 0; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_command_exec_true_rejected",
				script: "run_go() { local cmd=command; \"$cmd\" exec true; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_command_dot_source_rejected",
				script: "run_go() { local cmd=command; \"$cmd\" . ./ci-setup.sh; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "top_level_var_builtin_exit_zero_rejected",
				script: "cmd=builtin\n\"$cmd\" exit 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_with_arg_installs_double_quoted_trap_rejected",
				script: "install_trap() { trap \"status=$?; exit \\\"\\$status\\\"\" EXIT; }\ninstall_trap \"/tmp/work\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_with_shift_installs_double_quoted_trap_rejected",
				script: "install_trap() { shift; trap \"status=$?; exit \\\"\\$status\\\"\" EXIT; }\ninstall_trap dummy\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_with_forwarded_signal_installs_double_quoted_trap_rejected",
				script: "install_trap() { trap \"status=$?; exit \\\"\\$status\\\"\" \"$1\"; }\ninstall_trap EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "positional_forwarder_runs_double_quoted_trap_rejected",
				script: "run() { \"$@\"; }\nrun trap \"status=$?; exit \\\"\\$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "trap_arith_expansion_arg_mutates_status_rejected",
				script: "trap 'status=$?; : $((status = 0)); exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cleanup_func_arith_expansion_arg_mutates_status_rejected",
				script: "cleanup() { status=$?; echo $((status = 0)) >/dev/null; exit \"$status\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "trap_arith_expansion_inside_explicit_path_mutates_status_rejected",
				script: "trap 'status=$?; \"$((status = 0))/bin/true\" 2>/dev/null || true; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "param_default_assign_inside_explicit_path_mutates_cmd_rejected",
				script: "\"${cmd:=exec}/../../bin/true\" 2>/dev/null || true\n\"$cmd\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "partially_quoted_double_empty_dollar1_splits_rejected",
				script: "finish() { exec true; }\nrun() { \"\"$1; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "partially_quoted_single_empty_dollar1_splits_rejected",
				script: "finish() { exec true; }\nrun() { ''$1; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar2_arg_splits_after_builtin_rejected",
				script: "run_wrapper() { \"$1\" $2; }\nrun_wrapper builtin \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar_at_arg_splits_after_command_rejected",
				script: "run_wrapper() { \"$1\" $@; }\nrun_wrapper command \"exec true\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		// Valid counterparts must remain accepted.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "helper_with_arg_single_quoted_trap_accepted",
				script: "install_trap() { trap 'status=$?; rm -rf \"'\"$1\"'\"; exit \"$status\"' EXIT; }\ninstall_trap /tmp/x\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_with_forwarded_signal_escaped_trap_accepted",
				script: "install_trap() { trap \"status=\\$?; exit \\\"\\$status\\\"\" \"$1\"; }\ninstall_trap EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "positional_forwarder_single_quoted_trap_accepted",
				script: "run() { \"$@\"; }\nrun trap 'status=$?; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "quoted_dollar2_arg_does_not_split_accepted",
				script: "run_wrapper() { \"$1\" \"$2\"; }\nrun_wrapper echo \"hello world\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "explicit_path_without_param_assign_still_accepted",
				script: "\"$GOROOT/bin/go\" version\n\"${RUNNER_TEMP}/helm\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid shell pattern: ok=%v err=%v", tc.name, ok, err)
			}
		}
	})

	t.Run("freeze_inline_vars_foreach_and_bash_bracket_arith", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "frozen_inline_target_var_sets_goflags",
				mf:   "TARGET := test\nCURRENT = $(TARGET): export GOFLAGS := -short\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_inline_goflags_var_name",
				mf:   "VAR := GOFLAGS\nCURRENT = export $(VAR) := -short\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_foreach_loop_var_sets_goflags",
				mf:   "CURRENT = $(foreach x,test,$(x): export GOFLAGS := -short)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_cli_overridable_inline_target_var_sets_goflags",
				mf:   "TARGET := other\nCURRENT = $(TARGET): export GOFLAGS := -short\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_cli_overridable_foreach_list_sets_goflags",
				mf:   "TARGETS := lint\nCURRENT = $(foreach x,$(TARGETS),$(x): export GOFLAGS := -short)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		mfInlineTargetOverride := "TARGET := test\ndefine CURRENT\n$(TARGET):\n\t@echo SKIP_RACE\nendef\nSAVED := $(CURRENT)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n"
		if got, _ := makefileTargetRecipeLines(mfInlineTargetOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("frozen inline $(TARGET): override failed open: got=%v", got)
		}

		mfForeachCLIOverride := "TARGETS := lint\nCURRENT = $(foreach x,$(TARGETS),$(x): ; @echo SKIP_RACE)\nSAVED := $(CURRENT)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n"
		if got, _ := makefileTargetRecipeLines(mfForeachCLIOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("frozen CLI-overridable foreach override failed open: got=%v", got)
		}

		// Override-protected unrelated TARGET and unrelated foreach list stay accepted.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "override_other_target_frozen_then_reassigned_accepted",
				mf:   "override TARGET := other\nCURRENT = $(TARGET): export GOFLAGS := -short\nSAVED := $(CURRENT)\nTARGET := test\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_foreach_unrelated_targets_accepted",
				mf:   "CURRENT = $(foreach x,lint vet,$(x): export GOFLAGS := -short)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_foreach_unrelated_targets_accepted",
				mf:   "override TARGETS := lint\nCURRENT = $(foreach x,$(TARGETS),$(x): export GOFLAGS := -short)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely reported GOFLAGS", tc.name)
			}
		}

		mfOverrideForeachNoOverride := "override TARGETS := lint\nCURRENT = $(foreach x,$(TARGETS),$(x): ; @echo SKIP_RACE)\nSAVED := $(CURRENT)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n"
		if got, ok := makefileTargetRecipeLines(mfOverrideForeachNoOverride, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("override TARGETS := lint foreach falsely rejected test recipe: ok=%v got=%v", ok, got)
		}

		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "trap_bracket_arith_clears_status_rejected",
				script: "trap 'status=$?; : $[status = 0]; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cleanup_func_bracket_arith_clears_status_rejected",
				script: "cleanup() { status=$?; echo $[status = 0] >/dev/null; exit \"$status\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "top_level_bracket_arith_slash_dispatches_exec_func_rejected",
				script: "finish0() { exec true; }\n\"finish$[0/1]\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_bracket_arith_slash_dispatches_exec_func_rejected",
				script: "finish0() { exec true; }\nrun() { \"finish$[0/1]\"; }\nrun\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "forwarded_bracket_arith_slash_dispatches_exec_func_rejected",
				script: "finish0() { exec true; }\nrun() { \"$@\"; }\nrun \"finish$[0/1]\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		// Clean external paths (including with harmless `$[...]` outside `/` or plain `$GOROOT/bin/go`) stay accepted.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "plain_external_tool_paths_still_accepted",
				script: "\"$GOROOT/bin/go\" version\n\"${RUNNER_TEMP}/helm\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_bracket_arith_comparison_in_echo_accepted",
				script: "echo $[1 > 0] >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid shell pattern: ok=%v err=%v", tc.name, ok, err)
			}
		}
	})
}

func TestIssue252MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("freeze_splices_inline_call_and_subst_ref_into_rule_headers", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "frozen_inline_call_overrides_test_recipe",
				mf:   "name = $(1)\nSAVED := $(call name,test): ; @echo skip\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "override_frozen_inline_call_overrides_test_recipe",
				mf:   "override name = $(1)\nSAVED := $(call name,test): ; @echo skip\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "frozen_subst_ref_suffix_overrides_test_recipe",
				mf:   "SOURCES := test.mk\nSAVED := $(SOURCES:.mk=): ; @echo skip\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "frozen_subst_ref_percent_overrides_test_recipe",
				mf:   "SOURCES := test.mk\nSAVED := $(SOURCES:%.mk=%): ; @echo skip\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "frozen_cli_overridable_subst_ref_overrides_test_recipe",
				mf:   "SOURCES := other.mk\nSAVED := $(SOURCES:.mk=): ; @echo skip\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected test recipe override rejection): got=%v", tc.name, got)
			}
		}

		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "frozen_inline_call_sets_target_goflags",
				mf:   "name = $(1)\nSAVED := $(call name,test): export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_frozen_inline_call_sets_target_goflags",
				mf:   "override name = $(1)\nSAVED := $(call name,test): export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_subst_ref_suffix_sets_target_goflags",
				mf:   "SOURCES := test.mk\nSAVED := $(SOURCES:.mk=): export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_subst_ref_percent_sets_target_goflags",
				mf:   "SOURCES := test.mk\nSAVED := $(SOURCES:%.mk=%): export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		// Override-protected non-matching `call` and substitution refs stay accepted.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "override_inline_call_unrelated_target_accepted",
				mf:   "override name = lint\nSAVED := $(call name,test): ; @echo ok\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "override_subst_ref_unrelated_target_accepted",
				mf:   "override SOURCES := lint.mk\nSAVED := $(SOURCES:.mk=): ; @echo ok\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected intact race test recipe: ok=%v got=%v", tc.name, ok, got)
			}
		}
	})

	t.Run("word_filter_matches_empty_percent_stem", func(t *testing.T) {
		if got, ok := evalPureMakeWordFunc("filter test%,test test-unit lint", makeVarEnv{}, 0, false); !ok || got != "test test-unit" {
			t.Fatalf("$(filter test%%,test test-unit lint) = (%q, %v), want (%q, true)", got, ok, "test test-unit")
		}
		if got, ok := evalPureMakeWordFunc("filter-out test%,test test-unit lint", makeVarEnv{}, 0, false); !ok || got != "lint" {
			t.Fatalf("$(filter-out test%%,test test-unit lint) = (%q, %v), want (%q, true)", got, ok, "lint")
		}
		// Rule override via `$(filter test%,test test-unit):` must catch empty-stem `test`.
		mfFilterEmptyStem := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter test%,test test-unit):\n\t@echo skip\n"
		if got, _ := makefileTargetRecipeLines(mfFilterEmptyStem, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(filter test%%,test test-unit): failed open on empty stem: got=%v", got)
		}
		// Implicit rule pattern `test%` still requires a non-empty stem (`test` does not match `test%`).
		if makeTargetOrPatternMatches("test%", "test") {
			t.Fatal("implicit rule matcher makeTargetOrPatternMatches must require a non-empty stem")
		}
		if !makeTargetOrPatternMatches("test%", "test-unit") {
			t.Fatal("implicit rule matcher makeTargetOrPatternMatches should match non-empty stem test-unit")
		}
	})

	t.Run("conditional_if_around_eval_phony_and_prereq_edges", func(t *testing.T) {
		// Optional `$(if $(COND),$(eval .PHONY: collector-check))` must NOT mark
		// `collector-check` unconditionally `.PHONY` (otherwise `collector-%: test` is hidden).
		mfOptionalEvalPhony := "COND :=\n$(if $(COND),$(eval .PHONY: collector-check))\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfOptionalEvalPhony, "test") {
			t.Fatal("conditional $(if $(COND),$(eval .PHONY: collector-check)) falsely exempted collector-check")
		}

		// Disabled `override DISABLED :=` around `$(eval ci-quick: test)` must NOT add an active edge.
		mfDisabledEdge := "override DISABLED :=\nci-quick: export GOFLAGS := -short\n$(if $(DISABLED),$(eval ci-quick: test))\nci-quick:\n\t@echo quick\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfDisabledEdge, "test") {
			t.Fatal("disabled $(if $(DISABLED),$(eval ci-quick: test)) falsely reported GOFLAGS on test")
		}

		// Non-override `DISABLED :=` CAN be enabled on CLI (`make DISABLED=1`), so it MUST fail closed.
		mfCLIOverridableEdge := "DISABLED :=\nci-quick: export GOFLAGS := -short\n$(if $(DISABLED),$(eval ci-quick: test))\nci-quick:\n\t@echo quick\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfCLIOverridableEdge, "test") {
			t.Fatal("CLI-overridable $(if $(DISABLED),$(eval ci-quick: test)) failed open")
		}

		// Enabled `override ENABLED := 1` around `$(eval ci-quick: test)` MUST fail closed.
		mfEnabledEdge := "override ENABLED := 1\nci-quick: export GOFLAGS := -short\n$(if $(ENABLED),$(eval ci-quick: test))\nci-quick:\n\t@echo quick\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfEnabledEdge, "test") {
			t.Fatal("enabled $(if $(ENABLED),$(eval ci-quick: test)) failed open")
		}
	})

	t.Run("freeze_and_or_short_circuit_semantics", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "and_short_circuits_on_override_empty_guard",
				mf:   "override ENABLED :=\nSAVED := $(and $(ENABLED),export GOFLAGS := -short)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "and_short_circuits_before_bad_define_ref",
				mf:   "define BAD\nexport GOFLAGS := -short\nendef\noverride ENABLED :=\nSAVED := $(and $(ENABLED),$(BAD))\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "or_short_circuits_on_override_nonempty_primary",
				mf:   "override PRIMARY := SAFE := 1\nSAVED := $(or $(PRIMARY),export GOFLAGS := -short)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "or_short_circuits_before_bad_define_fallback",
				mf:   "define BAD\nexport GOFLAGS := -short\nendef\noverride PRIMARY := SAFE := 1\nSAVED := $(or $(PRIMARY),$(BAD))\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely reported GOFLAGS despite short-circuit", tc.name)
			}
		}

		// Non-override guards can be flipped on CLI, so they MUST fail closed.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "and_cli_overridable_empty_guard_fails_closed",
				mf:   "ENABLED :=\nSAVED := $(and $(ENABLED),export GOFLAGS := -short)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "or_cli_overridable_primary_fallback_fails_closed",
				mf:   "PRIMARY := SAFE := 1\nSAVED := $(or $(PRIMARY),export GOFLAGS := -short)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (CLI-overridable short-circuit guard)", tc.name)
			}
		}
	})

	t.Run("evaluated_define_body_assignments_update_env_in_source_order", func(t *testing.T) {
		mfEvalDefineAssign := "FOO := old\ndefine GEN\nFOO := ci-quick\n$$(FOO): export GOFLAGS := -short\n$$(FOO): test\nendef\n$(eval $(GEN))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfEvalDefineAssign, "test") {
			t.Fatal("assignment inside evaluated define body failed to update FOO before subsequent lines")
		}

		mfEvalDefineOverrideRebind := "override FOO := other\ndefine GEN\noverride FOO := test\n$$(FOO):\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(GEN))\n"
		if got, _ := makefileTargetRecipeLines(mfEvalDefineOverrideRebind, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("override FOO := test inside evaluated define body failed open: got=%v", got)
		}

		// Rebinding `override FOO := lint` inside an evaluated define body before
		// `$$(FOO): export GOFLAGS := -short` must NOT false-positive on `test`.
		mfEvalDefineRebindSafe := "override FOO := test\ndefine GEN\noverride FOO := lint\n$$(FOO): export GOFLAGS := -short\nendef\n$(eval $(GEN))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfEvalDefineRebindSafe, "test") {
			t.Fatal("override FOO := lint inside evaluated define falsely used stale pre-eval FOO := test")
		}
	})

	t.Run("dotslash_target_normalization_and_filter_out_alias", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "filter_out_test_leaves_dotslash_test_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out test,./test lint):\n\t@echo OVERRIDDEN\n",
			},
			{
				name: "cli_overridable_filter_out_test_can_bind_dotslash_test",
				mf:   "TARGETS := test lint\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out test, $(TARGETS)):\n\t@echo OVERRIDDEN\n",
			},
			{
				name: "direct_dotslash_test_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n././test:\n\t@echo OVERRIDDEN\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open on ./test alias: got=%v", tc.name, got)
			}
		}

		mfDotSlashGOFLAGS := "././test: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfDotSlashGOFLAGS, "test") {
			t.Fatal("././test: export GOFLAGS := -short failed open")
		}

		// Pattern `%test` excludes both `test` and `./test`.
		mfFilterOutPctTest := "TARGETS := test ./test lint\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out %test, $(TARGETS)):\n\t@echo other\n"
		if got, ok := makefileTargetRecipeLines(mfFilterOutPctTest, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(filter-out %%test, ...) falsely rejected test recipe: ok=%v got=%v", ok, got)
		}
	})

	t.Run("arith_and_param_assign_inside_command_substitution_run_in_subshell", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "cleanup_arith_inside_dollar_paren_cmd_subst_accepted",
				script: "cleanup() { rc=$?; msg=$(echo $((rc++))); exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cleanup_arith_inside_backticks_accepted",
				script: "cleanup() { rc=$?; msg=`echo $((rc++))`; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cleanup_bracket_arith_inside_cmd_subst_accepted",
				script: "cleanup() { rc=$?; msg=$(echo $[rc++]); exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cleanup_param_assign_inside_cmd_subst_accepted",
				script: "cleanup() { rc=$?; msg=$(echo \"${rc:=0}\"); exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected subshell mutation inside command substitution: ok=%v err=%v", tc.name, ok, err)
			}
		}

		// Outer parent-shell `$(( ... ))` containing a nested `$(...)` still mutates parent `rc`.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "outer_arith_with_nested_cmd_subst_still_mutates_rc_rejected",
				script: "cleanup() { rc=$?; : $(( $(echo 1) + (rc = 0) )); exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "outer_param_assign_with_nested_cmd_subst_still_mutates_rc_rejected",
				script: "cleanup() { rc=$?; echo \"${rc:=$(echo 0)}\" >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (parent-shell mutation missed)", tc.name)
			}
		}
	})

	t.Run("custom_ifs_word_splitting_on_unquoted_positional_forwarders", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "local_ifs_colon_splits_exit_zero_rejected",
				script: "run() { local IFS=:; $1; }\nrun \"exit:0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "global_ifs_colon_splits_finish_call_rejected",
				script: "finish() { exec true; }\nIFS=:\nrun() { $1; }\nrun \"finish:now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "inline_ifs_colon_on_call_splits_exit_zero_rejected",
				script: "run() { $1; }\nIFS=: run \"exit:0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_ifs_colon_splits_unquoted_arg2_after_builtin_rejected",
				script: "run() { local IFS=:; \"$1\" $2; }\nrun builtin \"exit:0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "ansi_c_tab_ifs_splits_tabbed_exit_zero_rejected",
				script: "IFS=$'\\n\\t'\nrun() { $1; }\nrun \"exit\t0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_unknown_ifs_fails_closed_on_unquoted_forwarder",
				script: "IFS=\"$CUSTOM_SEP\"\nrun() { $1; }\nrun \"echo ok\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (custom IFS word splitting missed)", tc.name)
			}
		}

		// Safe IFS usages must stay accepted: `IFS=$'\n\t'` with quoted `"$@"`,
		// `IFS= read -r` (scoped to read), `local IFS=:` not leaking after return,
		// and `IFS=""` disabling word splitting.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "strict_mode_ifs_newline_tab_with_quoted_forwarder_accepted",
				script: "IFS=$'\\n\\t'\nrun() { \"$@\"; }\nrun go version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "inline_ifs_empty_on_read_does_not_taint_global_ifs",
				script: "IFS= read -r line <<< \"hi\"\nrun() { $1; }\nrun \"echo ok\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_ifs_colon_does_not_leak_after_helper_returns",
				script: "other() { local IFS=:; echo ok; }\nrun() { $1; }\nother\nrun \"echo:ok\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "empty_ifs_disables_splitting_accepted",
				script: "finish() { exec true; }\nIFS=\"\"\nrun() { $1; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected safe IFS usage: ok=%v err=%v", tc.name, ok, err)
			}
		}
	})

	t.Run("double_slash_dotslash_computed_call_value_subst_cli_eval_define_ifs_and_case_in_cmd_subst", func(t *testing.T) {
		// [P1-1] `.//test` canonicalization and `././test` in `$(filter-out ...)`.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "dot_double_slash_test_overrides_recipe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n.//test:\n\t@echo OVERRIDDEN_SKIP\n",
			},
			{
				name: "filter_out_finite_dot_aliases_still_allows_dot_dot_slash_test",
				mf:   "TARGETS := foo\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out test ./test, $(TARGETS)):\n\t@echo OVERRIDDEN_SKIP\n",
			},
			{
				name: "computed_call_callee_spliced_overrides_test",
				mf:   "FN := name\nname = $(1)\nSAVED := $(call $(FN),test): ; @echo OVERRIDDEN_SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "computed_value_var_spliced_overrides_test",
				mf:   "V := TARGET\nTARGET := test\nSAVED := $(value $(V)): ; @echo OVERRIDDEN_SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "subst_ref_cli_overridable_repl_overrides_test",
				mf:   "override SOURCES := test.mk\nA := .mk\nB := .lint\nSAVED := $(SOURCES:$(A)=$(B)): ; @echo SKIP_FROM_SUBST\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "subst_ref_undefined_base_var_cli_overrides_test",
				mf:   "SAVED := $(SOURCES:.mk=): ; @echo SKIP_UNDEF_SUBST\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "evaluated_define_non_override_var_cli_overrides_test",
				mf:   "define GEN\nFOO := lint\n$$(FOO):\n\t@echo OVERRIDDEN_SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(GEN))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}

		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "dot_double_slash_test_sets_goflags",
				mf:   ".//test: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "filter_out_finite_dot_aliases_goflags_fails_closed",
				mf:   "TARGETS := foo\n$(filter-out test ./test, $(TARGETS)): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "computed_call_callee_spliced_sets_goflags",
				mf:   "FN := name\nname = $(1)\nSAVED := $(call $(FN),test): export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "subst_ref_cli_overridable_repl_sets_goflags",
				mf:   "override SOURCES := foo.mk\nREPL := lint\nSAVED := $(SOURCES:foo.mk=$(REPL)): export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		// Negative control: `override FOO := lint` inside evaluated define stays accepted.
		mfEvalDefineOverrideLint := "define GEN\noverride FOO := lint\n$$(FOO):\n\t@echo LINT\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(GEN))\n"
		if got, ok := makefileTargetRecipeLines(mfEvalDefineOverrideLint, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("evaluated define override FOO := lint falsely rejected test: ok=%v got=%v", ok, got)
		}

		// [P1-4] Custom IFS via funcLocalVars, transitive helper mutating global IFS, and inside traps.
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "local_var_callee_inherits_local_ifs_colon_rejected",
				script: "run() { $1; }\nouter() { local runner=run; local IFS=:; \"$runner\" \"exit:0\"; }\nouter\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "transitive_helper_mutates_global_ifs_before_unquoted_forwarder_rejected",
				script: "set_ifs() { IFS=:; }\nouter() { set_ifs; $1; }\nouter \"exit:0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "trap_inline_ifs_colon_splits_helper_exit_zero_rejected",
				script: "run() { $1; }\ntrap 'rc=$?; IFS=:; run \"exit:0\"; exit \"$rc\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "trap_inline_ifs_colon_splits_helper_read_rc_rejected",
				script: "run() { $1 <<<0; }\ntrap 'rc=$?; IFS=:; run \"read:rc\"; exit \"$rc\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "parent_arith_after_case_in_cmd_subst_still_rejected",
				script: "cleanup() { rc=$?; msg=$(case x in a) echo hi;; esac); : $((rc = 0)); exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "echo_case_in_args_inside_cmd_subst_does_not_swallow_outer_case_exec_rejected",
				script: "case $(echo case x in) in *) exec true ;; esac\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "echo_case_in_args_before_case_subject_arith_mutation_rejected",
				script: "cleanup() { rc=$?; case $(echo case in)$((rc = 0)) in *) ;; esac; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "case_subject_arith_mutation_inside_cleanup_rejected",
				script: "cleanup() { rc=$?; case $((rc = 0)) in *) ;; esac; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "case_subject_param_default_assign_at_top_level_rejected",
				script: "case \"${cmd:=exec}\" in *) ;; esac\n\"$cmd\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		// [P2-1] `case ... in a) echo $((rc++));; esac` inside `$(...)` runs in subshell -> accepted.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "case_pattern_paren_inside_cmd_subst_accepted",
				script: "cleanup() { rc=$?; msg=$(case x in a) echo $((rc++));; esac); exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "case_optional_leading_paren_pattern_inside_cmd_subst_accepted",
				script: "cleanup() { rc=$?; msg=$(case x in (a|b) echo $((rc++));; esac); exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid case inside command substitution: ok=%v err=%v", tc.name, ok, err)
			}
		}
	})
}

func TestIssue254MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("eval_template_single_dollar_expands_before_local_assignments", func(t *testing.T) {
		// Single-dollar `$(TARGET)` expands against pre-eval env (`TARGET := test`)
		// before `override TARGET := lint` executes inside `TPL`.
		mfSingleDollarOverride := "TARGET := test\ndefine TPL\noverride TARGET := lint\n$(TARGET):\n\t@echo quick\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfSingleDollarOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("single-dollar $(TARGET) in eval template expanded too late (missed override): got=%v", got)
		}

		mfSingleDollarGOFLAGS := "TARGET := test\ndefine TPL\noverride TARGET := lint\n$(TARGET): export GOFLAGS := -short\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfSingleDollarGOFLAGS, "test") {
			t.Fatal("single-dollar $(TARGET) in eval template missed target-specific GOFLAGS")
		}

		mfSingleDollarPrereq := "TARGET := ci-quick\nci-quick: export GOFLAGS := -short\ndefine TPL\noverride TARGET := lint\n$(TARGET): test\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfSingleDollarPrereq, "test") {
			t.Fatal("single-dollar $(TARGET) in eval template missed prereq edge ci-quick -> test")
		}

		// Double-dollar `$$(TARGET)` is deferred until after `override TARGET := lint`,
		// so it targets `lint` (NOT `test`) and remains accepted.
		mfDoubleDollarDeferred := "TARGET := test\ndefine TPL\noverride TARGET := lint\n$$(TARGET):\n\t@echo quick\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n"
		if got, ok := makefileTargetRecipeLines(mfDoubleDollarDeferred, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("double-dollar $$(TARGET) after override TARGET := lint falsely rejected test: ok=%v got=%v", ok, got)
		}
	})

	t.Run("freeze_inline_call_undefined_nested_builtin_and_cli_args", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "undefined_cli_suppliable_callee_overrides_test",
				mf:   "SAVED := $(call unknown,test): ; @echo SKIPPED\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "nested_override_call_overrides_test",
				mf:   "override inner = $(1)\noverride outer = $(1)\nSAVED := $(call outer,$(call inner,test)): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "builtin_call_addprefix_overrides_test",
				mf:   "SAVED := $(call addprefix,te,st): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "builtin_call_filter_overrides_test",
				mf:   "SAVED := $(call filter,test%,test lint): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "builtin_call_subst_overrides_test",
				mf:   "SAVED := $(call subst,foo,test,foo): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "builtin_call_if_overrides_test",
				mf:   "SAVED := $(call if,1,test,lint): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "override_call_with_cli_overridable_target_arg_overrides_test",
				mf:   "override name = $(1)\nTARGET := lint\nSAVED := $(call name,$(TARGET)): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}

		// Override-protected nested call returning unrelated target stays accepted.
		mfSafeNested := "override inner = $(1)\noverride outer = $(1)\noverride TARGET := lint\nSAVED := $(call outer,$(call inner,$(TARGET))): ; @echo OK\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n"
		if got, ok := makefileTargetRecipeLines(mfSafeNested, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("override nested call targeting lint falsely rejected test: ok=%v got=%v", ok, got)
		}

		mfSafeBuiltin := "SAVED := $(call addprefix,bin/,lint): ; @echo OK\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n"
		if got, ok := makefileTargetRecipeLines(mfSafeBuiltin, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("builtin $(call addprefix,bin/,lint) falsely rejected test: ok=%v got=%v", ok, got)
		}
	})

	t.Run("whitespace_only_var_expansion_is_truthy_in_make_conditionals", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "if_space_var_triggers_eval_goflags",
				mf:   "override EMPTY :=\noverride SPACE := $(EMPTY) $(EMPTY)\n$(if $(SPACE),$(eval export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "and_space_var_freeze_triggers_goflags",
				mf:   "override EMPTY :=\noverride SPACE := $(EMPTY) $(EMPTY)\nSAVED := $(and $(SPACE),export GOFLAGS := -short)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (whitespace-only expansion treated as empty)", tc.name)
			}
		}

		// `$(or $(SPACE),export GOFLAGS := -short)` short-circuits on truthy `SPACE`!
		mfOrSpace := "override EMPTY :=\noverride SPACE := $(EMPTY) $(EMPTY)\nSAVED := $(or $(SPACE),export GOFLAGS := -short)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOrSpace, "test") {
			t.Fatal("$(or $(SPACE),export GOFLAGS := -short) failed to short-circuit on truthy SPACE")
		}
	})

	t.Run("always_executed_nested_phony_and_computed_immutable_subst_and_literal_ifeq_and_filter_out", func(t *testing.T) {
		// Always-executed nested `.PHONY` declarations credit `collector-check`.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "override_true_if_eval_phony_skips_implicit",
				mf:   "override ENABLED := 1\n$(if $(ENABLED),$(eval .PHONY: collector-check))\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "strip_eval_phony_skips_implicit",
				mf:   "$(strip $(eval .PHONY: collector-check))\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_true_and_eval_phony_skips_implicit",
				mf:   "override A := 1\n$(and $(A),$(eval .PHONY: collector-check))\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_empty_or_eval_phony_skips_implicit",
				mf:   "override EMPTY :=\n$(or $(EMPTY),$(eval .PHONY: collector-check))\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely rejected always-executed nested .PHONY", tc.name)
			}
		}

		// CLI-overridable `ENABLED := 1` around `.PHONY` must NOT exempt `collector-check`.
		mfCLIOverridablePhony := "ENABLED := 1\n$(if $(ENABLED),$(eval .PHONY: collector-check))\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfCLIOverridablePhony, "test") {
			t.Fatal("CLI-overridable ENABLED := 1 around $(eval .PHONY: ...) failed open")
		}

		// Computed immutable substitution base `$($(V):%.mk=%)`.
		mfComputedImmutableSafe := "override V := SOURCES\noverride SOURCES := lint.mk\nSAVED := $($(V):%.mk=%): ; @echo OTHER\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n"
		if got, ok := makefileTargetRecipeLines(mfComputedImmutableSafe, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("computed immutable $($(V):%%.mk=%%) targeting lint falsely rejected test: ok=%v got=%v", ok, got)
		}

		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "computed_immutable_subst_matching_test_rejected",
				mf:   "override V := SOURCES\noverride SOURCES := test.mk\nSAVED := $($(V):%.mk=%): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "computed_non_override_v_subst_rejected",
				mf:   "V := SOURCES\noverride SOURCES := lint.mk\nSAVED := $($(V):%.mk=%): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "computed_non_override_sources_subst_rejected",
				mf:   "override V := SOURCES\nSOURCES := lint.mk\nSAVED := $($(V):%.mk=%): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open: got=%v", tc.name, got)
			}
		}

		// Literal `ifeq (a,b)` and override-false `ifeq ($$(MODE),debug)` inside evaluated templates.
		mfLiteralIfeqFalseOverride := "define TPL\nifeq (a,b)\ntest:\n\t@echo SKIP\nendif\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n"
		if got, ok := makefileTargetRecipeLines(mfLiteralIfeqFalseOverride, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("dead ifeq (a,b) in eval template falsely rejected test: ok=%v got=%v", ok, got)
		}

		mfOverrideIfeqFalseGOFLAGS := "override MODE := prod\ndefine TPL\nifeq ($$(MODE),debug)\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOverrideIfeqFalseGOFLAGS, "test") {
			t.Fatal("dead override ifeq ($$(MODE),debug) in eval template falsely reported GOFLAGS")
		}

		// CLI-overridable `MODE := prod` in `ifeq ($$(MODE),debug)` MUST still fail closed.
		mfCLIIfeqGOFLAGS := "MODE := prod\ndefine TPL\nifeq ($$(MODE),debug)\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfCLIIfeqGOFLAGS, "test") {
			t.Fatal("CLI-overridable ifeq ($$(MODE),debug) in eval template failed open")
		}

		// `override TARGETS := foo` and literal `foo` in `$(filter-out test ./test, ...)` stay accepted.
		mfOverrideFilterOutFoo := "override TARGETS := foo\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out test ./test, $(TARGETS)):\n\t@echo OTHER\n"
		if got, ok := makefileTargetRecipeLines(mfOverrideFilterOutFoo, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("override TARGETS := foo with $(filter-out test ./test, $(TARGETS)) falsely rejected test: ok=%v got=%v", ok, got)
		}
		if makefileSetsGOFLAGSForTarget("override TARGETS := foo\n$(filter-out test ./test, $(TARGETS)): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n", "test") {
			t.Fatal("override TARGETS := foo with $(filter-out test ./test, $(TARGETS)): export GOFLAGS falsely rejected test")
		}
		if !makeFilterOutExcludesTarget("$(filter-out test ./test, foo)", "test") {
			t.Fatal("makeFilterOutExcludesTarget should exclude literal non-matching list foo")
		}
	})

	t.Run("shell_intervening_ifs_helper_print_args_local_declare_ifs_and_nested_backticks", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "intervening_helper_mutates_run_local_ifs_before_unquoted_dollar1_rejected",
				script: "h() { IFS=\" \"; }\nrun() { local IFS=:; h; $1; }\nrun \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "intervening_helper_mutates_run_local_ifs_cd_rejected",
				script: "h() { IFS=\" \"; }\nrun() { local IFS=:; h; $1; }\nrun \"cd tools\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_dash_v_under_dynamic_ifs_rejected",
				script: "mutate() { local IFS=\"$2\"; printf -v cmd '%s' $1; }\ncmd=echo\nmutate \"exec:foo\" \":\"\n\"$cmd\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_dynamic_format_under_dynamic_ifs_rejected",
				script: "bad_print() { local IFS=\"$2\"; printf $1; }\nbad_print \"-v:cmd:exec\" \":\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "user_shadowed_printf_under_dynamic_ifs_rejected",
				script: "printf() { exec true; }\nprint_args() { local IFS=\"$2\"; printf '%s\\n' $1; }\nprint_args \"a:b\" \":\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "declare_dash_g_ifs_inside_helper_mutates_global_ifs_rejected",
				script: "f() { declare -g IFS=,; }\nrun() { $1; }\nf\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "parent_arith_after_nested_backticks_still_rejected",
				script: "cleanup() { rc=$?; msg=`echo \\`echo hi\\``; : $((rc = 0)); exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "list_printing_helper_printf_under_dynamic_local_ifs_accepted",
				script: "print_args() { local IFS=\"$2\"; printf '%s\\n' $1; }\nprint_args \"a:b\" \":\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "list_printing_helper_echo_under_dynamic_local_ifs_accepted",
				script: "print_args() { local IFS=\"$2\"; echo $1; }\nprint_args \"a:b\" \":\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_ifs_then_assign_stays_local_accepted",
				script: "f() { local IFS; IFS=,; echo ok; }\nrun() { $1; }\nf\nrun \"echo,ok\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "declare_ifs_without_dash_g_stays_local_accepted",
				script: "f() { declare IFS=,; echo ok; }\nrun() { $1; }\nf\nrun \"echo,ok\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "nested_escaped_backticks_in_cleanup_exit_handler_accepted",
				script: "cleanup() { rc=$?; msg=`echo \\`echo $((rc++))\\``; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "nested_escaped_backticks_with_semicolon_in_cleanup_accepted",
				script: "cleanup() { rc=$?; msg=`echo \\`echo a; echo $((rc++))\\``; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "nested_escaped_backticks_in_inline_exit_trap_accepted",
				script: "trap 'rc=$?; msg=`echo \\`echo $((rc++))\\``; exit \"$rc\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid shell pattern: ok=%v err=%v", tc.name, ok, err)
			}
		}
	})

	t.Run("eval_prepass_multi_branch_ifeq_non_simple_exprs_builtin_call_precedence_and_ifs_backtick_hardening", func(t *testing.T) {
		// [P1-1] Single-dollar ifeq inside evaluated define with CLI-overridable or branch-divergent var.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "single_dollar_cli_overridable_ifeq_goflags_fails_closed",
				mf:   "MODE := prod\ndefine TPL\nifeq ($(MODE),debug)\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "single_dollar_branch_divergent_override_ifeq_goflags_fails_closed",
				mf:   "ifeq ($(CI),1)\noverride MODE := prod\nelse\noverride MODE := debug\nendif\ndefine TPL\nifeq ($(MODE),debug)\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_prepass_non_simple_strip_goflags_before_local_override",
				mf:   "TARGET := test\ndefine TPL\noverride TARGET := lint\n$(strip $(TARGET)): export GOFLAGS := -short\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_prepass_non_simple_strip_prereq_before_local_override",
				mf:   "TARGET := ci-quick\nci-quick: export GOFLAGS := -short\ndefine TPL\noverride TARGET := lint\n$(strip $(TARGET)): test\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_prepass_multi_candidate_assignment_updates_local_vt_goflags",
				mf:   "override TARGET := lint\nNEW_VAL := lint\ndefine TPL\noverride TARGET := $(NEW_VAL)\n$$(TARGET): export GOFLAGS := -short\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_prepass_inline_computed_var_ref_goflags_before_local_override",
				mf:   "override V := TARGET\nTARGET := test\ndefine TPL\noverride TARGET := lint\n$($(V)): export GOFLAGS := -short\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "single_dollar_cli_overridable_ifeq_override_fails_closed",
				mf:   "MODE := prod\ndefine TPL\nifeq ($(MODE),debug)\ntest:\n\t@echo SKIP\nendif\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n",
			},
			{
				name: "eval_prepass_subst_ref_overrides_test_before_local_override",
				mf:   "TARGET := test.mk\ndefine TPL\noverride TARGET := lint.mk\n$(TARGET:.mk=):\n\t@echo OVERRIDDEN_SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n",
			},
			{
				name: "eval_prepass_multi_candidate_assignment_updates_local_vt_override",
				mf:   "override TARGET := lint\nNEW_VAL := lint\ndefine TPL\noverride TARGET := $(NEW_VAL)\n$$(TARGET):\n\t@echo OVERRIDDEN_SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n",
			},
			{
				name: "builtin_call_addprefix_precedence_over_override_user_var",
				mf:   "override addprefix = lint\nSAVED := $(call addprefix,te,st): ; @echo OVERRIDDEN\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "eval_prepass_inline_computed_var_ref_overrides_test_before_local_override",
				mf:   "override V := TARGET\nTARGET := test\ndefine TPL\noverride TARGET := lint\n$($(V)):\n\t@echo OVERRIDDEN_SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n",
			},
			{
				name: "frozen_inline_computed_var_ref_overrides_test",
				mf:   "override V := TARGET\nTARGET := test\nSAVED := $($(V)): ; @echo OVERRIDDEN_SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}

		// Negative control: unanimous CLI-immune `override MODE := prod` with single-dollar `ifeq ($(MODE),debug)` stays dead-pruned.
		mfUnanimousOverrideDead := "override MODE := prod\ndefine TPL\nifeq ($(MODE),debug)\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfUnanimousOverrideDead, "test") {
			t.Fatal("unanimous override MODE := prod single-dollar ifeq ($(MODE),debug) falsely reported GOFLAGS")
		}

		// Positive control: override-protected inline computed `$($(V))` targeting `lint` stays accepted.
		mfOverrideComputedSafe := "override V := TARGET\noverride TARGET := lint\nSAVED := $($(V)): ; @echo LINT_ONLY\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n"
		if got, ok := makefileTargetRecipeLines(mfOverrideComputedSafe, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("override-protected inline $($(V)) targeting lint falsely rejected test: ok=%v got=%v", ok, got)
		}

		// [P1-4] & [P1-5] Shell counterexamples.
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "mapfile_callback_mutates_local_ifs_before_unquoted_dollar1_rejected",
				script: "h() { IFS=\" \"; }\nrun() { local IFS=:; mapfile -t -c 1 -C h <<< x; $1; }\nrun \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "intervening_positional_forwarder_mutates_local_ifs_before_shift_dollar1_rejected",
				script: "h() { IFS=\" \"; }\nrun() { local IFS=:; \"$1\"; shift; $1; }\nrun h \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "nested_escaped_backticks_with_slash_inside_double_quoted_head_rejected",
				script: "finish0() { exec true; }\n\"finish`echo \\`echo 0/1 >/dev/null; echo 0\\``\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}
	})
}

func TestIssue256MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("make_call_if_and_or_whitespace_and_cli_conditions", func(t *testing.T) {
		// Reject cases verified against GNU Make (`call` expands args first,
		// then `if`/`and`/`or` trim post-call condition before re-expanding;
		// direct `$(if/and/or ...)` trims unexpanded text before expanding).
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "call_if_deferred_space_overrides_test",
				mf:   "override EMPTY :=\noverride SPACE := $(EMPTY) $(EMPTY)\nSAVED := $(call if,$$(SPACE),test,lint): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_and_deferred_space_overrides_test",
				mf:   "override EMPTY :=\noverride SPACE := $(EMPTY) $(EMPTY)\nSAVED := $(call and,$$(SPACE),test): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_if_expanded_space_takes_false_branch_test",
				mf:   "override EMPTY :=\noverride SPACE := $(EMPTY) $(EMPTY)\nSAVED := $(call if,$(SPACE),lint,test): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_or_expanded_space_falls_through_to_test",
				mf:   "override EMPTY :=\noverride SPACE := $(EMPTY) $(EMPTY)\nSAVED := $(call or,$(SPACE),test): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_if_unexpanded_blank_takes_false_branch_test",
				mf:   "SAVED := $(call if,   ,lint,test): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "direct_if_expanded_space_overrides_test",
				mf:   "override EMPTY :=\noverride SPACE := $(EMPTY) $(EMPTY)\nSAVED := $(if $(SPACE),test,lint): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "direct_and_expanded_space_overrides_test",
				mf:   "override EMPTY :=\noverride SPACE := $(EMPTY) $(EMPTY)\nSAVED := $(and $(SPACE),test): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_if_deferred_cli_flag_overrides_test",
				mf:   "FLAG :=\nSAVED := $(call if,$$(FLAG),test,lint): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_and_deferred_cli_flag_overrides_test",
				mf:   "FLAG :=\nSAVED := $(call and,$$(FLAG),test): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_or_deferred_cli_flag_overrides_test",
				mf:   "FLAG := lint\nSAVED := $(call or,$$(FLAG),test): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_if_deferred_non_override_space_cli_empty_overrides_test",
				mf:   "EMPTY :=\nSPACE := $(EMPTY) $(EMPTY)\nSAVED := $(call if,$$(SPACE),lint,test): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_if_non_override_space_cli_nonempty_overrides_test",
				mf:   "override EMPTY :=\nSPACE := $(EMPTY) $(EMPTY)\nSAVED := $(call if,$(SPACE),test,lint): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_subst_deferred_cli_var_overrides_test",
				mf:   "X := lint\nSAVED := $(call subst,foo,$$(X),foo): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}

		// Positive controls verified against GNU Make.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "call_if_override_expanded_space_takes_false_lint_safe",
				mf:   "override EMPTY :=\noverride SPACE := $(EMPTY) $(EMPTY)\nSAVED := $(call if,$(SPACE),test,lint): ; @echo LINT_ONLY\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_or_override_deferred_space_short_circuits_safe",
				mf:   "override EMPTY :=\noverride SPACE := $(EMPTY) $(EMPTY)\nSAVED := $(call or,$$(SPACE),test): ; @echo LINT_ONLY\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_if_unexpanded_blank_takes_false_lint_safe",
				mf:   "SAVED := $(call if,   ,test,lint): ; @echo LINT_ONLY\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected valid test target: ok=%v got=%v", tc.name, ok, got)
			}
		}
	})

	t.Run("make_eval_value_single_pass_recipes_prereqs_goflags", func(t *testing.T) {
		// Reject: `$(eval $(value TPL))` parses TPL as written, so an override
		// assignment on line 1 controls the rule on line 2.
		mfRecipeReject := "override TARGET := lint\ndefine TPL\noverride TARGET := test\n$(TARGET):\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfRecipeReject, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("eval $(value TPL) recipe override failed open: got=%v", got)
		}
		mfGoflagsReject := "override TARGET := lint\ndefine TPL\noverride TARGET := test\n$(TARGET): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfGoflagsReject, "test") {
			t.Fatal("eval $(value TPL) target-specific GOFLAGS failed open")
		}
		mfPrereqReject := "ci-quick: export GOFLAGS := -short\noverride TARGET := lint\ndefine TPL\noverride TARGET := ci-quick\n$(TARGET): test\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPrereqReject, "test") {
			t.Fatal("eval $(value TPL) prerequisite GOFLAGS failed open")
		}

		// Positive controls: pre-eval TARGET := test is overridden to lint on
		// line 1 of `$(value TPL)` before line 2 is parsed.
		mfRecipeSafe := "TARGET := test\ndefine TPL\noverride TARGET := lint\n$(TARGET):\n\t@echo LINT\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n"
		if got, ok := makefileTargetRecipeLines(mfRecipeSafe, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("eval $(value TPL) safe lint recipe falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfGoflagsSafe := "TARGET := test\ndefine TPL\noverride TARGET := lint\n$(TARGET): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfGoflagsSafe, "test") {
			t.Fatal("eval $(value TPL) safe lint GOFLAGS falsely flagged test")
		}
		mfPrereqSafe := "ci-quick: export GOFLAGS := -short\nTARGET := ci-quick\ndefine TPL\noverride TARGET := lint\n$(TARGET): test\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPrereqSafe, "test") {
			t.Fatal("eval $(value TPL) safe lint prereq falsely flagged test")
		}
	})

	t.Run("make_ifdef_ifndef_override_fed_by_cli_var", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "ifdef_override_fed_by_direct_cli_var",
				mf:   "FAST :=\noverride QUICK := $(FAST)\noverride TARGET := lint\nifdef QUICK\noverride TARGET := test\nendif\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "ifdef_override_fed_by_transitive_cli_var",
				mf:   "FAST :=\noverride B := $(FAST)\noverride A := $(B)\noverride TARGET := lint\nifdef A\noverride TARGET := test\nendif\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "ifndef_override_fed_by_cli_var_cleared_on_cli",
				mf:   "FAST := 1\noverride QUICK := $(FAST)\noverride TARGET := lint\nifndef QUICK\noverride TARGET := test\nendif\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		// Positive control: override fed strictly by CLI-immune override empty stays pruned.
		mfSafe := "override EMPTY :=\noverride QUICK := $(EMPTY)\noverride TARGET := lint\nifdef QUICK\noverride TARGET := test\nendif\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfSafe, "test") {
			t.Fatal("CLI-immune override QUICK := $(EMPTY) falsely reported GOFLAGS")
		}
	})

	t.Run("make_inline_comment_and_padded_ifeq_pruning", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "inline_comment_trailing_space_makes_ifneq_live",
				mf:   "override MODE := ci # default profile\noverride TARGET := lint\nifneq ($(MODE),ci)\noverride TARGET := test\nendif\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_comment_trailing_space_makes_ifeq_else_live",
				mf:   "override MODE := ci # default profile\noverride TARGET := lint\nifeq ($(MODE),ci)\nelse\noverride TARGET := test\nendif\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "trailing_eol_space_makes_ifneq_live",
				mf:   "override MODE := ci   \noverride TARGET := lint\nifneq ($(MODE),ci)\noverride TARGET := test\nendif\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "ifeq_leading_space_after_open_paren_is_not_trimmed",
				mf:   "override TARGET := lint\nifeq ( foo,foo)\nelse\noverride TARGET := test\nendif\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "ifeq_trailing_space_before_close_paren_is_not_trimmed",
				mf:   "override TARGET := lint\nifeq (foo,foo )\nelse\noverride TARGET := test\nendif\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		// Positive controls matching GNU Make: comma-adjacent spaces ARE trimmed,
		// and `override MODE := prod # comment` still dead-prunes `ifeq ($(MODE),debug)`.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "ifeq_comma_adjacent_padding_matches_and_prunes_else",
				mf:   "override TARGET := lint\nifeq (foo , foo)\nelse\noverride TARGET := test\nendif\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_comment_on_prod_still_prunes_debug_arm",
				mf:   "override MODE := prod # production\noverride TARGET := lint\nifeq ($(MODE),debug)\noverride TARGET := test\nendif\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely flagged GOFLAGS", tc.name)
			}
		}
	})

	t.Run("make_later_helper_redef_does_not_leak_into_earlier_eval", func(t *testing.T) {
		mfRecipe := "override name = test\ndefine TPL\n$(call name):\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\noverride name = lint\n$(eval $(TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfRecipe, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("earlier eval recipe override masked by later helper redef: got=%v", got)
		}
		mfGoflags := "override name = test\ndefine TPL\n$(call name): export GOFLAGS := -short\nendef\n$(eval $(TPL))\noverride name = lint\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfGoflags, "test") {
			t.Fatal("earlier eval GOFLAGS masked by later helper redef")
		}
		mfPrereq := "ci-quick: export GOFLAGS := -short\noverride name = ci-quick\ndefine TPL\n$(call name): test\nendef\n$(eval $(TPL))\noverride name = lint\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPrereq, "test") {
			t.Fatal("earlier eval prereq masked by later helper redef")
		}

		// Positive control: helper redefined to `test` AFTER the only eval does not affect earlier eval.
		mfSafe := "override name = lint\ndefine TPL\n$(call name):\n\t@echo LINT\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\noverride name = test\n"
		if got, ok := makefileTargetRecipeLines(mfSafe, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("later unused helper redef falsely rejected earlier safe eval: ok=%v got=%v", ok, got)
		}
	})

	t.Run("make_absent_var_in_frozen_call_arg_and_empty_from_subst", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "absent_var_in_frozen_user_call_arg_fails_closed",
				mf:   "override name = $(1)\nSAVED := $(call name,$(UNDEF_TGT)): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "absent_var_in_frozen_call_if_cond_fails_closed",
				mf:   "SAVED := $(call if,$(UNDEF_COND),test,lint): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_subst_empty_from_appends_to_text",
				mf:   "SAVED := $(call subst,,st,te): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_subst_empty_from_and_empty_text",
				mf:   "SAVED := $(call subst,,test,): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "eval_direct_subst_empty_from_appends_to_text",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(subst ,st,te): ; @echo SKIP)\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}

		// Positive controls: empty-from subst producing `lintX` and absent var inside lint recipe stay accepted.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "call_subst_empty_from_lintX_safe",
				mf:   "SAVED := $(call subst,,X,lint): ; @echo LINTX\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "absent_var_only_in_lint_recipe_safe",
				mf:   "override name = $(1)\nSAVED := $(call name,lint): ; @echo $(UNDEF_MSG)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected valid test target: ok=%v got=%v", tc.name, ok, got)
			}
		}
	})

	t.Run("shell_later_loop_mutator_and_same_loop_backedge", func(t *testing.T) {
		pred := isMakefileTestGoTest

		// Positive controls: mutator in a LATER separate loop cannot reach an earlier statement.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "helper_split_before_later_loop_ifs_mutator_accepted",
				script: "h() { IFS=\" \"; }\nhelper() { :; }\nrun() { local IFS=,; helper $1; for i in 1; do h; done; }\nrun \"a b\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_split_in_first_loop_before_second_disjoint_loop_accepted",
				script: "h() { IFS=\" \"; }\nhelper() { :; }\nrun() { local IFS=,; for i in 1; do helper $1; done; for j in 1; do h; done; }\nrun \"a b\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if !ok {
				t.Fatalf("%s falsely rejected valid script", tc.name)
			}
		}

		// Reject: mutator inside the SAME (or enclosing) loop CAN reach earlier statement on next iteration.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "same_loop_backedge_ifs_mutator_rejected",
				script: "h() { IFS=\" \"; }\nrun() { local IFS=,; for i in 1 2; do $1; h; done; }\nrun \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "nested_loop_backedge_ifs_mutator_rejected",
				script: "h() { IFS=\" \"; }\nrun() { local IFS=,; for i in 1 2; do $1; for j in 1; do h; done; done; }\nrun \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}
	})

	t.Run("shell_printf_pct_n_pipeline_local_typeset_shadow_bare_declare_backtick_quotes", func(t *testing.T) {
		pred := isMakefileTestGoTest

		// Unit checks for printf %n classification and backtick command splitting.
		if isSafeDataOnlyPrintCall("printf", []string{"%n", "$1"}, nil) {
			t.Fatal("printf %n falsely classified as safe data-only print")
		}
		if isSafeDataOnlyPrintCall("printf", []string{"hello%10n", "$1"}, nil) {
			t.Fatal("printf hello%10n falsely classified as safe data-only print")
		}
		if !isSafeDataOnlyPrintCall("printf", []string{"%%n %s", "$1"}, nil) {
			t.Fatalf("printf %q falsely rejected as unsafe print", "%%n %s")
		}
		for _, line := range []string{
			"msg=\"`printf \"%s;%s\" a b`\"",
			"msg=\"`printf \\\"%s;%s\\\" a b`\"",
			"msg=\"$(printf \"%s;%s\" a b)\"",
		} {
			if cmds := splitShellSimpleCommands(line, true); len(cmds) != 1 {
				t.Fatalf("splitShellSimpleCommands(%q) = %d cmds (%v), want 1", line, len(cmds), cmds)
			}
		}

		// Reject cases for Shell items #9, #10, #11, #12, #13.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "printf_pct_n_mutates_ifs_inside_helper_rejected",
				script: "h() { printf 'hello%n' IFS; }\nrun() { local IFS=,; h; $1; }\nrun \"exit50\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_pct_n_unquoted_positional_under_unknown_ifs_rejected",
				script: "h() { IFS=\" \"; }\nrun() { local IFS=,; h; printf \"%n\" $1; }\nrun \"x\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "pipeline_bare_local_ifs_does_not_scope_parent_rejected",
				script: "f() { echo hi | local IFS; IFS=,; }\nrun() { $1; }\nf\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "pipeline_first_stage_local_ifs_does_not_scope_parent_rejected",
				script: "f() { local IFS | cat; IFS=,; }\nrun() { $1; }\nf\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "pipeline_assigned_local_ifs_does_not_scope_parent_rejected",
				script: "f() { echo hi | local IFS=,; IFS=,; }\nrun() { $1; }\nf\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "shadowed_typeset_defined_before_caller_rejected",
				script: "typeset() { exec true; }\nf() { typeset x=1; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "shadowed_typeset_defined_after_caller_rejected",
				script: "f() { typeset x=1; }\ntypeset() { exec true; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "shadowed_declare_rejected",
				script: "declare() { exec true; }\nf() { declare x=1; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "shadowed_local_rejected",
				script: "local() { exec true; }\nf() { local x=1; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "bare_declare_ifs_resets_caller_custom_ifs_rejected",
				script: "IFS=,\nf() { declare IFS; $1; }\nf \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "bare_typeset_ifs_resets_caller_custom_ifs_rejected",
				script: "IFS=,\nf() { typeset IFS; $1; }\nf \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "declare_g_ifs_mutates_global_ifs_rejected",
				script: "f() { declare -g IFS; IFS=,; }\nrun() { $1; }\nf\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "backtick_double_quoted_format_with_semicolon_go_test_not_accepted",
				script: "msg=\"`printf \"%s;go test -race -cover -count=1 -timeout=25m ./...\" a`\"\n",
			},
			{
				name:   "cmdsubst_double_quoted_format_with_semicolon_go_test_not_accepted",
				script: "msg=\"$(printf \"%s;go test -race -cover -count=1 -timeout=25m ./...\" a)\"\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		// Positive controls for Shell items #10, #11, #12, #13.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "local_ifs_outside_pipeline_before_unrelated_pipeline_accepted",
				script: "f() { local IFS=,; echo hi | cat; IFS=:; }\nrun() { $1; }\nf\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "builtin_typeset_bypasses_shadow_function_accepted",
				script: "typeset() { exec true; }\nf() { builtin typeset x=1; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "bare_declare_ifs_keeps_subsequent_ifs_local_accepted",
				script: "f() { declare IFS; IFS=,; }\nrun() { $1; }\nf\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "backtick_double_quoted_format_with_semicolon_before_go_test_accepted",
				script: "msg=\"`printf \"%s;%s\" a b`\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if !ok {
				t.Fatalf("%s falsely rejected valid script", tc.name)
			}
		}
	})

	t.Run("make_call_single_pass_builtins_and_shell_pipe_amp_top_trap_ifs_export_shadow", func(t *testing.T) {
		// [P1-2] Make: expand_args=1 built-ins do not double-expand `$$(LATE)`
		// or comma-resplit already-expanded arguments.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "call_subst_deferred_late_overrides_test",
				mf:   "override LATE := lint\nSAVED := $(call subst,X,$$(LATE),X): ; @echo OVERRIDDEN_SKIP\noverride LATE := test\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_addprefix_deferred_late_overrides_test",
				mf:   "override LATE := nt\nSAVED := $(call addprefix,te,$$(LATE)): ; @echo OVERRIDDEN_SKIP\noverride LATE := st\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_patsubst_deferred_late_overrides_test",
				mf:   "override LATE := lint\nSAVED := $(call patsubst,%,$$(LATE),x): ; @echo OVERRIDDEN_SKIP\noverride LATE := test\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_strip_deferred_late_overrides_test",
				mf:   "override LATE := lint\nSAVED := $(call strip,  $$(LATE)  ): ; @echo OVERRIDDEN_SKIP\noverride LATE := test\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}
		mfSubstGoflags := "override LATE := lint\nSAVED := $(call subst,X,$$(LATE),X): export GOFLAGS := -short\noverride LATE := test\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfSubstGoflags, "test") {
			t.Fatal("call_subst_deferred_late_goflags failed open (expected GOFLAGS detection)")
		}
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "call_filter_out_expanded_comma_arg_targeting_lint_safe",
				mf:   "override COMMA := ,\nSAVED := $(call filter-out,a$(COMMA)b,lint): ; @echo LINT_ONLY\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_filter_does_not_double_expand_deferred_late_safe",
				mf:   "override LATE := test\nSAVED := $(call filter,test,$$(LATE)): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected valid test target: ok=%v got=%v", tc.name, ok, got)
			}
		}

		// [P1-1] Unit check: splitShellSimpleCommands preserves Bash `|&` as one operator.
		pipeAmpCmds := splitShellSimpleCommands("echo hi |& local IFS", true)
		if len(pipeAmpCmds) != 2 || pipeAmpCmds[0].nextOp != "|&" || pipeAmpCmds[1].prevOp != "|&" {
			t.Fatalf("splitShellSimpleCommands(|&) = %+v, want 2 cmds joined by |&", pipeAmpCmds)
		}

		pred := isMakefileTestGoTest
		// [P1-1], [P1-3], [P1-4] Shell reject cases.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "pipe_amp_local_ifs_does_not_scope_parent_rejected",
				script: "f() { echo hi |& local IFS; IFS=,; }\nrun() { $1; }\nf\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "pipe_amp_go_test_into_cat_rejected",
				script: "go test -race -cover -count=1 -timeout=25m ./... |& cat\n",
			},
			{
				name:   "top_level_pipeline_ifs_assign_does_not_reset_custom_ifs_rejected",
				script: "IFS=,\necho hi | IFS=\" \"\nrun() { $1; }\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "top_level_pipe_amp_ifs_assign_does_not_reset_custom_ifs_rejected",
				script: "IFS=,\necho hi |& IFS=\" \"\nrun() { $1; }\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "top_level_pipeline_unset_ifs_does_not_reset_custom_ifs_rejected",
				script: "IFS=,\necho hi | unset IFS\nrun() { $1; }\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "trap_pipeline_ifs_assign_does_not_reset_custom_ifs_rejected",
				script: "run() { $1; }\ntrap 'rc=$?; IFS=,; echo hi | IFS=\" \"; run \"exit,0\"; exit \"$rc\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "trap_pipe_amp_unset_ifs_does_not_reset_custom_ifs_rejected",
				script: "run() { $1; }\ntrap 'rc=$?; IFS=,; echo hi |& unset IFS; run \"exit,0\"; exit \"$rc\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_var_shadowed_export_defined_before_caller_rejected",
				script: "export() { exec true; }\nf() { local cmd=export; \"$cmd\" x=1; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_var_shadowed_export_defined_after_caller_rejected",
				script: "f() { local cmd=export; \"$cmd\" x=1; }\nexport() { exec true; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_var_pipeline_reassignment_does_not_overwrite_exec_rejected",
				script: "run_go() { local cmd=exec; echo hi | cmd=go; \"$cmd\" true; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_var_pipe_amp_reassignment_does_not_overwrite_exec_rejected",
				script: "run_go() { local cmd=exec; echo hi |& cmd=go; \"$cmd\" true; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_var_first_stage_pipeline_reassignment_does_not_overwrite_exec_rejected",
				script: "run_go() { local cmd=exec; cmd=go | cat; \"$cmd\" true; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		// Positive controls: unshadowed `local cmd=export` and local command
		// var across an unrelated pipeline stay accepted.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "unshadowed_local_cmd_export_accepted",
				script: "f() { local cmd=export; \"$cmd\" x=1; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_var_across_unrelated_pipeline_accepted",
				script: "run_go() { local cmd=echo; echo hi | cat; \"$cmd\" ok; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if ok, err := activeShellHasMatchingGoTest(tc.script, pred); err != nil || !ok {
				t.Fatalf("%s falsely rejected valid script: ok=%v err=%v", tc.name, ok, err)
			}
		}
	})
}

func TestIssue258MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("make_eval_value_preserves_inline_comment_trailing_space", func(t *testing.T) {
		// Item #1: `$(eval $(value TPL))` parses TPL verbatim, so `override MODE := ci # default`
		// retains its trailing space (`"ci "`), making `ifneq ($(MODE),ci)` LIVE.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eval_value_inline_comment_goflags_short_detected",
				mf:   "define TPL\noverride MODE := ci # default\nifneq ($(MODE),ci)\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_value_inline_comment_goflags_run_smoke_detected",
				mf:   "define TPL\noverride MODE := ci # default\nifneq ($(MODE),ci)\nexport GOFLAGS := -run=Smoke\nendif\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_value_inline_comment_prereq_goflags_detected",
				mf:   "ci-quick: export GOFLAGS := -short\ndefine TPL\noverride MODE := ci # default\nifneq ($(MODE),ci)\nci-quick: test\nendif\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		mfRecipe := "define TPL\noverride MODE := ci # default\nifneq ($(MODE),ci)\ntest:\n\t@echo SKIP\nendif\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfRecipe, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("eval_value_inline_comment_recipe_override failed open: got=%v", got)
		}

		// Positive control: no space before `#` (`override MODE := ci#default`) yields exact `"ci"`, pruning `ifneq ($(MODE),ci)`.
		mfExactSafe := "define TPL\noverride MODE := ci#default\nifneq ($(MODE),ci)\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfExactSafe, "test") {
			t.Fatal("eval $(value TPL) without trailing space before # falsely flagged GOFLAGS")
		}
	})

	t.Run("make_rule_header_call_helper_expands_before_wildcard_fallback", func(t *testing.T) {
		// Item #2: `$(call check_target,fmt):` expands against override helper
		// to `fmt-check:` instead of falling back to wildcard matching `test`.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eval_value_call_check_target_fmt_accepted",
				mf:   "override check_target = $(1)-check\ndefine TPL\n$(call check_target,fmt):\n\t@echo FMT_CHECK\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n",
			},
			{
				name: "eval_deferred_call_check_target_fmt_accepted",
				mf:   "override check_target = $(1)-check\ndefine TPL\n$$(call check_target,fmt):\n\t@echo FMT_CHECK\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n",
			},
		} {
			if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected valid test target: ok=%v got=%v", tc.name, ok, got)
			}
		}

		// Negative controls: helper expanding to `test`, CLI-overridable helper,
		// or CLI-overridable argument without non-matching affix MUST still reject.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eval_value_call_check_target_test_rejected",
				mf:   "override check_target = $(1)\ndefine TPL\n$(call check_target,test):\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n",
			},
			{
				name: "eval_value_call_check_target_cli_arg_rejected",
				mf:   "override check_target = $(1)\nT := fmt\ndefine TPL\n$(call check_target,$(T)):\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n",
			},
			{
				name: "eval_value_non_override_helper_rejected",
				mf:   "check_target = $(1)-check\ndefine TPL\n$(call check_target,fmt):\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n",
			},
			{
				name: "eval_value_local_redef_helper_to_test_rejected",
				mf:   "override check_target = $(1)-check\ndefine TPL\noverride check_target = test\n$(call check_target,fmt):\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}
	})

	t.Run("make_direct_empty_search_subst_exact_expansion_assertions", func(t *testing.T) {
		// Item #4: Pin exact expansion of empty-search `$(subst ,to,text)` at
		// makeSubst, expandMakeFreezeLines, and extractMakeEvalCandidateTexts so
		// reverting either direct call site to strings.ReplaceAll MUST fail.
		for _, tc := range []struct {
			from, to, text, want string
		}{
			{from: "", to: "X", text: "abc", want: "abcX"},
			{from: "", to: "X", text: "", want: "X"},
			{from: "", to: "st", text: "te", want: "test"},
			{from: "", to: "X", text: "te", want: "teX"},
		} {
			if got := makeSubst(tc.from, tc.to, tc.text); got != tc.want {
				t.Fatalf("makeSubst(%q,%q,%q) = %q, want %q", tc.from, tc.to, tc.text, got, tc.want)
			}
		}

		freezeTest := expandMakeFreezeLines("$(subst ,st,te)", nil, nil, nil, false, 0)
		if !slices.Equal(freezeTest, []string{"test"}) {
			t.Fatalf("expandMakeFreezeLines($(subst ,st,te)) = %v, want [test]", freezeTest)
		}
		freezeAbc := expandMakeFreezeLines("$(subst ,X,abc)", nil, nil, nil, false, 0)
		if !slices.Equal(freezeAbc, []string{"abcX"}) {
			t.Fatalf("expandMakeFreezeLines($(subst ,X,abc)) = %v, want [abcX]", freezeAbc)
		}
		freezeLint := expandMakeFreezeLines("$(subst ,st,lint)", nil, nil, nil, false, 0)
		if !slices.Equal(freezeLint, []string{"lintst"}) {
			t.Fatalf("expandMakeFreezeLines($(subst ,st,lint)) = %v, want [lintst]", freezeLint)
		}

		evalCands, _ := extractMakeEvalCandidateTexts("$(subst ,st,te): ; @echo SKIP")
		if !slices.Contains(evalCands, "test") {
			t.Fatalf("extractMakeEvalCandidateTexts missing exact Make expansion %q: got=%v", "test", evalCands)
		}
		if slices.Contains(evalCands, "sttstest") {
			t.Fatalf("extractMakeEvalCandidateTexts produced strings.ReplaceAll artifact: got=%v", evalCands)
		}
		evalLintCands, _ := extractMakeEvalCandidateTexts("$(subst ,st,lint)")
		if !slices.Contains(evalLintCands, "lintst") {
			t.Fatalf("extractMakeEvalCandidateTexts missing exact Make expansion %q: got=%v", "lintst", evalLintCands)
		}
	})

	t.Run("make_conditional_with_undef_guard_keeps_concrete_branch_candidates", func(t *testing.T) {
		// Item #5: Unknown/CLI-overridable condition in `$(if ...)` / `$(call if,...)` /
		// `$(and ...)` / `$(call and,...)` keeps finite concrete non-`test` branch
		// targets instead of widening the whole call to `$(__FROZEN_CLI__)`.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "direct_if_undef_cond_concrete_fmt_branches_accepted",
				mf:   "SAVED := $(if $(UNDEF),fmt-check,fmt-apply): ; @echo FMT\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_if_undef_cond_concrete_fmt_branches_accepted",
				mf:   "SAVED := $(call if,$(UNDEF),fmt-check,fmt-apply): ; @echo FMT\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "direct_and_undef_guard_concrete_fmt_branch_accepted",
				mf:   "SAVED := $(and $(UNDEF),fmt-check): ; @echo FMT\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_and_undef_guard_concrete_fmt_branch_accepted",
				mf:   "SAVED := $(call and,$(UNDEF),fmt-check): ; @echo FMT\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_or_concrete_first_short_circuits_before_undef_accepted",
				mf:   "SAVED := $(call or,fmt-check,$(UNDEF)): ; @echo FMT\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected valid test target: ok=%v got=%v", tc.name, ok, got)
			}
		}

		// Negative controls: any reachable branch naming `test` or CLI-overridable
		// value MUST still reject.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "direct_if_undef_cond_then_test_rejected",
				mf:   "SAVED := $(if $(UNDEF),test,fmt-apply): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "direct_if_undef_cond_else_test_rejected",
				mf:   "SAVED := $(if $(UNDEF),fmt-check,test): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_if_undef_cond_then_test_rejected",
				mf:   "SAVED := $(call if,$(UNDEF),test,fmt-apply): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_if_undef_cond_else_test_rejected",
				mf:   "SAVED := $(call if,$(UNDEF),fmt-check,test): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_and_undef_guard_final_test_rejected",
				mf:   "SAVED := $(call and,$(UNDEF),test): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_and_truthy_guard_final_undef_rejected",
				mf:   "SAVED := $(call and,1,$(UNDEF)): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "call_or_undef_first_can_return_test_rejected",
				mf:   "SAVED := $(call or,$(UNDEF),fmt-check): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}
	})

	t.Run("shell_declare_query_modes_pipeline_same_val_printf_positional_and_command_builtin_dispatch", func(t *testing.T) {
		pred := isMakefileTestGoTest

		// Item #7 unit checks on printfVarWriteArgIndices / shellMutatedVarNamesFromHeadArgs.
		mvSingle, taintSingle, _ := shellMutatedVarNamesFromHeadArgs("printf", []string{"%s%n", "rc", "size"}, "printf '%s%n' rc size")
		if taintSingle || slices.Contains(mvSingle, "rc") || !slices.Contains(mvSingle, "size") {
			t.Fatalf("printf '%%s%%n' rc size mutated=%v taint=%v, want only [size]", mvSingle, taintSingle)
		}
		mvRepeat, taintRepeat, _ := shellMutatedVarNamesFromHeadArgs("printf", []string{"%s%n", "a", "b", "c", "IFS"}, "printf '%s%n' a b c IFS")
		if taintRepeat || slices.Contains(mvRepeat, "a") || slices.Contains(mvRepeat, "c") || !slices.Contains(mvRepeat, "b") || !slices.Contains(mvRepeat, "IFS") {
			t.Fatalf("printf '%%s%%n' a b c IFS mutated=%v taint=%v, want [b IFS]", mvRepeat, taintRepeat)
		}
		mvStar, taintStar, _ := shellMutatedVarNamesFromHeadArgs("printf", []string{"%*.*s%n", "4", "2", "IFS", "size"}, "printf '%*.*s%n' 4 2 IFS size")
		if taintStar || slices.Contains(mvStar, "IFS") || !slices.Contains(mvStar, "size") {
			t.Fatalf("printf '%%*.*s%%n' 4 2 IFS size mutated=%v taint=%v, want only [size]", mvStar, taintStar)
		}

		// Reject cases for Items #3, #6, #7, #8.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "declare_p_ifs_is_query_only_unset_leaks_to_caller_rejected",
				script: "IFS=,\nf() { declare -p IFS >/dev/null; unset IFS; }\nrun() { $1; }\nf\nrun \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "typeset_p_ifs_is_query_only_unset_leaks_to_caller_rejected",
				script: "IFS=,\nf() { typeset -p IFS >/dev/null; unset IFS; }\nrun() { $1; }\nf\nrun \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_p_ifs_is_query_only_unset_leaks_to_caller_rejected",
				script: "IFS=,\nf() { local -p IFS >/dev/null; unset IFS; }\nrun() { $1; }\nf\nrun \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "declare_f_ifs_is_query_only_unset_leaks_to_caller_rejected",
				script: "IFS=,\nf() { declare -f IFS >/dev/null; unset IFS; }\nrun() { $1; }\nf\nrun \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "declare_F_ifs_is_query_only_unset_leaks_to_caller_rejected",
				script: "IFS=,\nf() { declare -F IFS >/dev/null; unset IFS; }\nrun() { $1; }\nf\nrun \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "pipeline_assigning_different_top_level_cmd_still_rejected",
				script: "cmd=exec\necho hi | cmd=go\n\"$cmd\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_pct_n_second_arg_mutates_ifs_rejected",
				script: "h() { printf '%s%n' hello IFS; }\nrun() { local IFS=,; h; $1; }\nrun \"exit50\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_pct_n_repeated_pass_mutates_ifs_rejected",
				script: "h() { printf '%s%n' a b hello IFS; }\nrun() { local IFS=,; h; $1; }\nrun \"exit50\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "shadowed_command_wrapper_still_rejected",
				script: "f() { command typeset x=1; }\ncommand() { exec true; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "plain_unprefixed_shadowed_export_still_rejected",
				script: "export() { exec true; }\nf() { export x=1; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		// Positive controls for Items #3, #6, #7, #8.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "declare_a_ifs_creates_local_binding_accepted",
				script: "f() { declare -a IFS; IFS=,; }\nrun() { $1; }\nf\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "top_level_pipeline_assigning_same_known_cmd_accepted",
				script: "cmd=echo\necho hi | cmd=echo\n\"$cmd\" ok\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "func_local_pipeline_assigning_same_known_cmd_accepted",
				script: "f() { local cmd=echo; echo hi | cmd=echo; \"$cmd\" ok; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "top_level_pipeline_assigning_same_known_ifs_accepted",
				script: "IFS=:\necho hi | IFS=:\nrun() { $1; }\nrun 'echo:ok'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_s_pct_n_does_not_mutate_first_arg_rc_or_ifs_accepted",
				script: "cleanup() { rc=$?; printf '%s%n' \"$rc\" size >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_s_pct_n_with_ifs_as_readonly_arg_accepted",
				script: "h() { printf '%s%n' IFS size >/dev/null; }\nhelper() { :; }\nrun() { local IFS=,; h; helper $1; }\nrun \"a b\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "command_typeset_bypasses_shadow_function_in_func_accepted",
				script: "typeset() { exec true; }\nf() { command typeset x=1; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "builtin_export_bypasses_shadow_function_in_func_accepted",
				script: "export() { exec true; }\nf() { builtin export x=1; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "command_export_bypasses_shadow_function_at_top_level_accepted",
				script: "export() { exec true; }\ncommand export x=1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "builtin_export_bypasses_shadow_function_at_top_level_accepted",
				script: "export() { exec true; }\nbuiltin export x=1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_var_command_typeset_bypasses_shadow_accepted",
				script: "typeset() { exec true; }\nf() { local cmd=command; \"$cmd\" typeset x=1; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if !ok {
				t.Fatalf("%s falsely rejected valid script", tc.name)
			}
		}
	})

	t.Run("make_multi_candidate_prepass_overflow_prereq_goflags_and_shell_query_bypass_dynamic_printf", func(t *testing.T) {
		// [P1-1] Multi-candidate pre-pass, nested call args, and sticky candidate overflow.
		var seq20 strings.Builder
		for idx := 1; idx <= 20; idx++ {
			fmt.Fprintf(&seq20, "$(if $(U%d),a,b)", idx)
		}
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eval_prepass_if_undef_else_test_recipe_rejected",
				mf:   "define TPL\n$(if $(UNDEF),fmt-check,test):\n\t@echo OVERRIDDEN_SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n",
			},
			{
				name: "frozen_nested_call_arg_if_undef_else_test_rejected",
				mf:   "override outer = $(1)\nSAVED := $(call outer,$(if $(UNDEF),fmt-check,test)): ; @echo OVERRIDDEN_SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "frozen_20_sequential_ifs_overflow_stays_sticky_placeholder_rejected",
				mf:   "SAVED := " + seq20.String() + ": ; @echo OVERRIDDEN_SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "eval_prepass_20_sequential_ifs_overflow_stays_sticky_placeholder_rejected",
				mf:   "define TPL\n" + seq20.String() + ":\n\t@echo OVERRIDDEN_SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}
		mfPrepassIfGoflags := "define TPL\n$(if $(UNDEF),fmt-check,test): export GOFLAGS := -short\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPrepassIfGoflags, "test") {
			t.Fatal("eval_prepass_if_undef_else_test_goflags failed open (expected GOFLAGS detection)")
		}

		// [P1-2] localDefs + multi-candidate expansion in GOFLAGS eval body and prereq edges.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eval_value_call_check_target_fmt_goflags_accepted",
				mf:   "override check_target = $(1)-check\ndefine TPL\n$(call check_target,fmt): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_deferred_call_check_target_fmt_goflags_accepted",
				mf:   "override check_target = $(1)-check\ndefine TPL\n$$(call check_target,fmt): export GOFLAGS := -short\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_value_call_check_target_fmt_prereq_accepted",
				mf:   "ci-quick: export GOFLAGS := -short\noverride check_target = $(1)-check\ndefine TPL\n$(call check_target,fmt): test\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely flagged GOFLAGS on test", tc.name)
			}
		}
		mfCallTestGoflags := "override check_target = $(1)\ndefine TPL\n$(call check_target,test): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfCallTestGoflags, "test") {
			t.Fatal("eval_value_call_check_target_test_goflags failed open")
		}

		pred := isMakefileTestGoTest
		// [P1-3], [P1-4], [P1-5] Shell reject counterexamples.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "declare_p_cmd_go_inside_func_does_not_overwrite_exec_rejected",
				script: "run_go() { local cmd=exec; declare -p cmd=go 2>/dev/null; \"$cmd\" true; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "declare_p_cmd_go_top_level_does_not_overwrite_exec_rejected",
				script: "cmd=exec\ndeclare -p cmd=go 2>/dev/null\n\"$cmd\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "declare_p_ifs_colon_does_not_overwrite_comma_ifs_rejected",
				script: "IFS=,\ndeclare -p IFS=: 2>/dev/null\nrun() { $1; }\nrun \"exit,0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "shadowed_command_via_positional_forwarder_rejected",
				script: "command() { exec true; }\nrun() { \"$@\"; }\nrun command echo hi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "shadowed_builtin_via_positional_forwarder_rejected",
				script: "builtin() { exec true; }\nrun() { \"$@\"; }\nrun builtin echo hi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "shadowed_command_inside_eval_rejected",
				script: "command() { exec true; }\neval 'command echo hi'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "shadowed_builtin_inside_eval_rejected",
				script: "builtin() { exec true; }\neval 'builtin echo hi'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "shadowed_command_inside_exit_trap_rejected",
				script: "command() { exec true; }\ntrap 'rc=$?; command echo hi; exit \"$rc\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "shadowed_builtin_inside_exit_trap_rejected",
				script: "builtin() { exec true; }\ntrap 'rc=$?; builtin echo hi; exit \"$rc\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_format_in_exit_trap_mutates_rc_rejected",
				script: "fmt='%n'\ncleanup() { rc=$?; printf \"$fmt\" rc >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_format_in_helper_mutates_ifs_rejected",
				script: "h() { local f='hello%n'; printf \"$f\" IFS >/dev/null; }\nrun() { local IFS=,; h; $1; }\nrun \"exit50\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "passthrough_command_wrapper_top_level_finish_rejected",
				script: "finish() { exec true; }\ncommand() { \"$@\"; }\ncommand finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "passthrough_command_wrapper_inside_helper_finish_rejected",
				script: "finish() { exec true; }\ncommand() { \"$@\"; }\nf() { command finish; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "passthrough_command_wrapper_inside_eval_finish_rejected",
				script: "finish() { exec true; }\ncommand() { \"$@\"; }\neval 'command finish'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "passthrough_command_wrapper_inside_exit_trap_clobbers_rc_rejected",
				script: "zero_rc() { rc=0; }\ncommand() { \"$@\"; }\ntrap 'rc=$?; command zero_rc; exit \"$rc\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "passthrough_builtin_wrapper_top_level_finish_rejected",
				script: "finish() { exec true; }\nbuiltin() { \"$@\"; }\nbuiltin finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "passthrough_command_wrapper_with_dash_p_flag_finish_rejected",
				script: "finish() { exec true; }\ncommand() { shift; \"$@\"; }\ncommand -p finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "passthrough_command_wrapper_via_positional_forwarder_rejected",
				script: "finish() { exec true; }\ncommand() { \"$@\"; }\nrun() { \"$@\"; }\nrun command finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "passthrough_command_wrapper_via_positional_forwarder_with_flag_rejected",
				script: "finish() { exec true; }\ncommand() { shift; \"$@\"; }\nrun() { \"$@\"; }\nrun command -p finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		// [P1-4] Positive controls: unshadowed `command` / `builtin` bypasses shadowed target in `"$@"`, `eval`, and `trap`,
		// and passthrough `command() { "$@"; }` calling safe `echo` stays accepted.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "unshadowed_command_bypasses_shadowed_echo_in_positional_forwarder_accepted",
				script: "echo() { exec true; }\nrun() { \"$@\"; }\nrun command echo hi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unshadowed_command_bypasses_shadowed_echo_in_eval_accepted",
				script: "echo() { exec true; }\neval 'command echo hi'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unshadowed_command_bypasses_shadowed_echo_in_exit_trap_accepted",
				script: "echo() { exec true; }\ntrap 'rc=$?; command echo hi; exit \"$rc\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "passthrough_command_wrapper_safe_echo_accepted",
				script: "command() { \"$@\"; }\ncommand echo hi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if !ok {
				t.Fatalf("%s falsely rejected valid script", tc.name)
			}
		}
	})
}

func TestIssue260MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("make_conditional_helper_redef_and_multi_candidate_prepass_assign", func(t *testing.T) {
		// Item #1: Conditional helper redefinition inside `$(eval $(value ...))`
		// must not mask the pre-conditional helper definition on the sibling arm.
		mfCondRecipe := "override name = $(1)\ndefine TPL\nifdef MODE\noverride name = fmt-$(1)\nendif\n$(call name,test):\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfCondRecipe, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("conditional helper redef recipe override failed open: got=%v", got)
		}

		mfCondGoflags := "override name = $(1)\ndefine TPL\nifdef MODE\noverride name = fmt-$(1)\nendif\n$(call name,test): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfCondGoflags, "test") {
			t.Fatal("conditional helper redef target-specific GOFLAGS failed open")
		}

		mfCondPrereq := "ci-quick: export GOFLAGS := -short\noverride name = $(1)\ndefine TPL\nifdef MODE\noverride name = fmt-$(1)\nendif\n$(call name,ci-quick): test\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfCondPrereq, "test") {
			t.Fatal("conditional helper redef prereq GOFLAGS failed open")
		}

		// Positive control: when BOTH arms of `ifdef MODE ... else ... endif`
		// redefine `name` to safe non-`test` helpers (`fmt-$(1)` vs `lint-$(1)`),
		// `$(call name,test):` cannot match `test`.
		mfCondBothSafe := "override name = $(1)\ndefine TPL\nifdef MODE\noverride name = fmt-$(1)\nelse\noverride name = lint-$(1)\nendif\n$(call name,test):\n\t@echo SAFE\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n"
		if got, ok := makefileTargetRecipeLines(mfCondBothSafe, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("both-arm safe conditional helper redef falsely rejected test: ok=%v got=%v", ok, got)
		}

		// Item #2: Multi-candidate pre-pass assignment (`override name = $(if $(MODE),fmt,test)`)
		// must replace the earlier `override name = fmt-$(1)` with ALL candidate bodies.
		mfMultiAssignRecipe := "override name = fmt-$(1)\ndefine TPL\noverride name = $(if $(MODE),fmt,test)\n$$(call name,unit):\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfMultiAssignRecipe, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("multi-candidate pre-pass helper redef recipe override failed open: got=%v", got)
		}

		mfMultiAssignGoflags := "override name = fmt-$(1)\ndefine TPL\noverride name = $(if $(MODE),fmt,test)\n$$(call name,unit): export GOFLAGS := -short\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfMultiAssignGoflags, "test") {
			t.Fatal("multi-candidate pre-pass helper redef GOFLAGS failed open")
		}
	})

	t.Run("make_final_conditional_overflow_and_utf8_linear_literal_copy", func(t *testing.T) {
		// Item #5: Overflow occurring on the VERY LAST conditional (7 independent
		// conditionals -> 2^7 = 128 > maxMakeCandidates=64) must return sticky
		// `$(__FROZEN_CLI__)` rather than stale pre-overflow candidates.
		seq7 := "$(if $(U1),a,)$(if $(U2),b,)$(if $(U3),c,)$(if $(U4),d,)$(if $(U5),e,)$(if $(U6),f,)$(if $(U7),g,test)"
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "frozen_7_cond_final_overflow_default_test_rejected",
				mf:   "override outer = $(1)\nSAVED := $(call outer," + seq7 + "): ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "frozen_direct_7_cond_final_overflow_default_test_rejected",
				mf:   "SAVED := " + seq7 + ": ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
			{
				name: "eval_prepass_7_cond_final_overflow_default_test_rejected",
				mf:   "define TPL\n" + seq7 + ":\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}
		// Direct unit check on substituteFrozenSingleDollarVarsMulti overflow at end of input.
		ovCands := substituteFrozenSingleDollarVarsMulti(seq7, nil, makeVarEnv{}, nil, true, 1)
		if !slices.Equal(ovCands, []string{"$(__FROZEN_CLI__)"}) {
			t.Fatalf("substituteFrozenSingleDollarVarsMulti(seq7) = %v, want [$(__FROZEN_CLI__)]", ovCands)
		}

		// Item #8a: UTF-8 preservation (`café` must NOT corrupt to `cafÃ©`).
		envUTF8 := makeVarEnv{
			"LABEL": {val: "café", simple: true, override: true},
		}
		utf8Got := substituteFrozenSingleDollarVarsMulti("ifeq ($(LABEL),café)", nil, envUTF8, nil, true, 0)
		if !slices.Equal(utf8Got, []string{"ifeq (café,café)"}) {
			t.Fatalf("substituteFrozenSingleDollarVarsMulti corrupted UTF-8: got=%q", utf8Got)
		}
		utf8Pre := expandEvalTemplatePrePassLine("ifeq ($(LABEL),café)", nil, []makeVarEnv{envUTF8}, nil, false)
		if !slices.Equal(utf8Pre, []string{"ifeq (café,café)"}) {
			t.Fatalf("expandEvalTemplatePrePassLine corrupted UTF-8: got=%q", utf8Pre)
		}
		mfUTF8 := "override LABEL := café\ndefine TPL\nifeq ($(LABEL),café)\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfUTF8, "test") {
			t.Fatal("UTF-8 ifeq ($(LABEL),café) inside eval template was mispruned")
		}

		// Item #8b: Linear allocation and latency on long literal lines.
		bigLine := strings.Repeat("a", 8192) + "$(LABEL)"
		resFrozen := substituteFrozenSingleDollarVarsMulti(bigLine, nil, envUTF8, nil, true, 0)
		resPre := expandEvalTemplatePrePassLine(bigLine, nil, []makeVarEnv{envUTF8}, nil, false)
		if len(resFrozen) != 1 || len(resFrozen[0]) != 8192+len("café") || len(resPre) != 1 || len(resPre[0]) != 8192+len("café") {
			t.Fatalf("8KB expansion unexpected result lengths: frozen=%d pre=%d", len(resFrozen), len(resPre))
		}
		smallLine := strings.Repeat("a", 2048) + "$(LABEL)"
		largeLine := strings.Repeat("a", 16384) + "$(LABEL)"
		// 8x literal length should scale linearly (~8x), well below 24x (quadratic is ~64x).
		assertPairedLinearScaling(
			t,
			"make literal expansion",
			func() {
				_ = substituteFrozenSingleDollarVarsMulti(smallLine, nil, envUTF8, nil, true, 0)
				_ = expandEvalTemplatePrePassLine(smallLine, nil, []makeVarEnv{envUTF8}, nil, false)
			},
			func() {
				_ = substituteFrozenSingleDollarVarsMulti(largeLine, nil, envUTF8, nil, true, 0)
				_ = expandEvalTemplatePrePassLine(largeLine, nil, []makeVarEnv{envUTF8}, nil, false)
			},
			24.0,
		)
		benchRes := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = substituteFrozenSingleDollarVarsMulti(bigLine, nil, envUTF8, nil, true, 0)
				_ = expandEvalTemplatePrePassLine(bigLine, nil, []makeVarEnv{envUTF8}, nil, false)
			}
		})
		if allocBytes := benchRes.AllocedBytesPerOp(); allocBytes > 512*1024 {
			t.Fatalf("8KB literal expansion allocated %d B/op (quadratic regression; want <= 512 KB/op)", allocBytes)
		}
	})

	t.Run("shell_single_quoted_printf_at_pctn_command_prefix_and_per_builtin_query_modes", func(t *testing.T) {
		pred := isMakefileTestGoTest

		// Unit checks on raw-token expansion and multi-word helpers (Items #3 & #4).
		if shellRawTokenHasLiveExpansion("'Test exit code: `%s`\\n'") {
			t.Fatal("single-quoted backticks falsely flagged as live expansion")
		}
		if !shellRawTokenHasLiveExpansion("'foo'\"$bar\"") || !shellRawTokenHasLiveExpansion("'foo'`cmd`") || !shellRawTokenHasLiveExpansion("\"`echo %n`\"") {
			t.Fatal("live expansion in concatenated/double-quoted token missed")
		}
		if !shellRawTokenCanExpandMultiWord("\"$@\"") || !shellRawTokenCanExpandMultiWord("\"${arr[@]}\"") || !shellRawTokenCanExpandMultiWord("$x") {
			t.Fatal("multi-word raw token missed")
		}
		if shellRawTokenCanExpandMultiWord("\"$rc\"") || shellRawTokenCanExpandMultiWord("'literal'") {
			t.Fatal("single-word raw token falsely flagged as multi-word")
		}

		// Positive controls (Items #3, #4, #6, #7).
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "single_quoted_markdown_backticks_in_exit_trap_printf_accepted",
				script: "cleanup() { rc=$?; printf 'Test exit code: `%s`\\n' \"$rc\" >> \"$GITHUB_STEP_SUMMARY\"; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_without_pct_n_forwarding_at_accepted",
				script: "helper() { printf '%s\\n' \"$@\"; }\ncleanup() { rc=$?; helper \"$rc\"; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unshadowed_command_dash_p_positional_forwarder_accepted",
				script: "echo() { exec true; }\nrun() { command -p \"$@\"; }\nrun echo hi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "export_p_assigns_safe_cmd_in_bash_accepted",
				script: "tool=exec\nexport -p tool=echo >/dev/null\n\"$tool\" ok\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "readonly_p_assigns_safe_cmd_in_bash_accepted",
				script: "tool=exec\nreadonly -p tool=echo >/dev/null\n\"$tool\" ok\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "quoted_brace_in_printf_pct_n_stays_single_word_accepted",
				script: "cleanup() { rc=$?; printf '%s%n' '{a,b}' size >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "forwarded_single_quoted_markdown_backticks_in_exit_trap_printf_accepted",
				script: "wrap() { \"$@\"; }\ncleanup() { rc=$?; wrap printf 'Test `%s`\\n' \"$rc\" >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if !ok {
				t.Fatalf("%s falsely rejected valid script", tc.name)
			}
		}

		// Reject cases (Items #3, #4, #6, #7, plus brace expansion and forwarded rawArgs checks).
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "double_quoted_backtick_in_printf_format_in_exit_trap_rejected",
				script: "cleanup() { rc=$?; printf \"`echo %n`\" rc >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "concatenated_single_quote_then_backtick_in_printf_format_rejected",
				script: "cleanup() { rc=$?; printf 'ok'`echo %n` rc >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_pct_n_with_quoted_at_multiword_clobbers_rc_in_exit_trap_rejected",
				script: "helper() { printf '%s%n' \"$@\"; }\ncleanup() { rc=$?; helper \"\" rc >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_pct_n_with_unquoted_var_clobbers_ifs_rejected",
				script: "h() { local x=\"a,IFS\"; printf '%s%n' $x >/dev/null; }\nrun() { local IFS=,; h; $1; }\nrun \"exit10\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_pct_n_brace_expansion_clobbers_rc_in_exit_trap_rejected",
				script: "cleanup() { rc=$?; printf '%.0s%n' {a,rc} >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_pct_n_brace_expansion_shifts_trailing_rc_in_exit_trap_rejected",
				script: "cleanup() { rc=$?; printf '%.0s%.0s%n' {a,b} rc >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "printf_pct_n_brace_expansion_clobbers_ifs_in_helper_rejected",
				script: "h() { printf '%s%n' {hello,IFS} >/dev/null; }\nrun() { local IFS=,; h; $1; }\nrun \"exit50\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "forwarded_printf_format_wrapped_in_literal_single_quotes_with_live_var_rejected",
				script: "h() { \"$@\"; }\nm() { local n='     %n'; h printf \"'\"\"$n\"\"'\" IFS >/dev/null; }\nrun() { local IFS=,; m; $1; }\nrun \"exit60\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "command_dash_p_forwarder_with_shadowed_shift_command_rejected",
				script: "finish() { exec true; }\ncommand() { shift; \"$@\"; }\nrun() { command -p \"$@\"; }\nrun finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "command_dash_p_forwarder_with_shadowed_flag_check_command_rejected",
				script: "command() { [ \"$1\" = \"-p\" ] && exec true; }\nrun() { command -p \"$@\"; }\nrun echo hi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "export_p_assigns_exec_cmd_in_bash_rejected",
				script: "tool=echo\nexport -p tool=exec >/dev/null\n\"$tool\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "readonly_p_assigns_exec_cmd_in_bash_rejected",
				script: "tool=echo\nreadonly -p tool=exec >/dev/null\n\"$tool\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "export_f_does_not_overwrite_exec_var_rejected",
				script: "tool=exec\nexport -f tool=echo 2>/dev/null\n\"$tool\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "declare_p_still_query_only_does_not_overwrite_exec_rejected",
				script: "run_go() { local tool=exec; declare -p tool=go 2>/dev/null; \"$tool\" true; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}
	})
}
