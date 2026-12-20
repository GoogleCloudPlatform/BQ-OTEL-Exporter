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

func TestIssue262MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("make_paired_conditional_branches_dedupe_and_qmark_assign", func(t *testing.T) {
		// Item #1 (positive): branch 1 pairs `name=$(1)` with `target=docs-lint`
		// and branch 2 pairs `name=ci-$(1)` with `target=test`. Pairing env and
		// defs per branch never invents `test:`.
		mfPairedSafe := "define TPL\nifdef ALT\noverride name = ci-$(1)\noverride target = test\nelse\noverride name = $(1)\noverride target = docs-lint\nendif\n$(call name,$(target)):\n\t@echo AUX_RULE\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n"
		if got, ok := makefileTargetRecipeLines(mfPairedSafe, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("paired conditional branches falsely invented test override: ok=%v got=%v", ok, got)
		}
		mfPairedGoflagsSafe := "define TPL\nifdef ALT\noverride name = ci-$(1)\noverride target = test\nelse\noverride name = $(1)\noverride target = docs-lint\nendif\n$(call name,$(target)): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPairedGoflagsSafe, "test") {
			t.Fatal("paired conditional branches falsely flagged GOFLAGS on test")
		}

		// Item #1 (negative): when one real branch actually pairs `name=$(1)` with
		// `target=test`, `test:` IS overridden and MUST be rejected.
		mfPairedClobber := "define TPL\nifdef ALT\noverride name = $(1)\noverride target = test\nelse\noverride name = ci-$(1)\noverride target = docs-lint\nendif\n$(call name,$(target)):\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfPairedClobber, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("real branch clobbering test failed open: got=%v", got)
		}

		// Item #2a: 7 sequential conditional blocks declaring only auxiliary rules
		// must dedupe identical snapshots to 1 (no overflow) and keep helper
		// expansion active so `$(call check_target,fmt):` stays accepted.
		var auxBlocks strings.Builder
		auxBlocks.WriteString("override check_target = $(1)-check\ndefine TPL\n")
		for idx := 1; idx <= 7; idx++ {
			fmt.Fprintf(&auxBlocks, "ifdef AUX_%d\naux-%d:\n\t@echo aux-%d\nendif\n", idx, idx, idx)
		}
		auxBlocks.WriteString("$(call check_target,fmt):\n\t@echo FMT_CHECK\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n")
		if got, ok := makefileTargetRecipeLines(auxBlocks.String(), "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("7 auxiliary conditional blocks overflowed identical snapshots: ok=%v got=%v", ok, got)
		}

		// Item #2b: 70-arm identical/no-op `else ifeq` chain must dedupe during
		// accumulation and NOT overflow.
		btNoOp := newEvalBranchTracker([]makeVarEnv{{}}, map[string]makeTemplateDef{}, false)
		btNoOp.handleCondLine([]string{"ifeq ($(MODE),arm0)"})
		for idx := 1; idx < 70; idx++ {
			btNoOp.handleCondLine([]string{fmt.Sprintf("else ifeq ($(MODE),arm%d)", idx)})
			if got := len(btNoOp.condStack[0].completed); got > 1 {
				t.Fatalf("70-arm identical else-if chain accumulated %d completed snapshots, want <= 1", got)
			}
		}
		btNoOp.handleCondLine([]string{"endif"})
		if btNoOp.overflow || len(btNoOp.branches) != 1 {
			t.Fatalf("70-arm identical else-if chain overflow=%v branches=%d, want false / 1", btNoOp.overflow, len(btNoOp.branches))
		}

		// Item #2c: 70-arm DISTINCT `else ifeq` chain must enforce maxMakeCandidates (64)
		// DURING accumulation (never holding 70 pending snapshots) and mark overflow.
		btDistinct := newEvalBranchTracker([]makeVarEnv{{}}, map[string]makeTemplateDef{}, false)
		btDistinct.handleCondLine([]string{"ifeq ($(MODE),arm0)"})
		btDistinct.applyVarMutation([]string{"override K := v0"})
		for idx := 1; idx < 70; idx++ {
			btDistinct.handleCondLine([]string{fmt.Sprintf("else ifeq ($(MODE),arm%d)", idx)})
			if got := len(btDistinct.condStack[0].completed); got > maxMakeCandidates {
				t.Fatalf("70-arm distinct else-if chain held %d pending snapshots during accumulation (> maxMakeCandidates=%d)", got, maxMakeCandidates)
			}
			btDistinct.applyVarMutation([]string{fmt.Sprintf("override K := v%d", idx)})
		}
		btDistinct.handleCondLine([]string{"endif"})
		if !btDistinct.overflow || len(btDistinct.branches) > maxMakeCandidates {
			t.Fatalf("70-arm distinct else-if chain overflow=%v branches=%d, want true / <= %d", btDistinct.overflow, len(btDistinct.branches), maxMakeCandidates)
		}

		// Item #2d & #10: 7 independent conditionals with distinct branch assignments
		// produce 2^7 = 128 > maxMakeCandidates (64) distinct snapshots and overflow.
		bt7Distinct := newEvalBranchTracker([]makeVarEnv{{}}, map[string]makeTemplateDef{}, false)
		for idx := 1; idx <= 7; idx++ {
			bt7Distinct.handleCondLine([]string{fmt.Sprintf("ifdef F%d", idx)})
			bt7Distinct.applyVarMutation([]string{fmt.Sprintf("override V%d := 1", idx)})
			bt7Distinct.handleCondLine([]string{"endif"})
		}
		if !bt7Distinct.overflow || len(bt7Distinct.branches) > maxMakeCandidates {
			t.Fatalf("7 distinct conditionals overflow=%v branches=%d, want true / <= %d", bt7Distinct.overflow, len(bt7Distinct.branches), maxMakeCandidates)
		}

		// Item #3: `?=` with multi-candidate RHS preserves existing helper definition.
		mfQmarkKeepHelper := "override name = ci-$(1)\ndefine TPL\noverride name ?= $(if $(MODE),check,lint)\n$$(call name,test):\n\t@echo CI_TEST\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n"
		if got, ok := makefileTargetRecipeLines(mfQmarkKeepHelper, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("multi-candidate ?= dropped existing helper override name = ci-$(1): ok=%v got=%v", ok, got)
		}

		// Item #3 (negative): when `name` is defined in one branch (`ci-$(1)`) and
		// undefined in the other, `?=` applies on the undefined branch and catches `test`.
		mfQmarkBranchUndef := "define TPL\nifdef HAS_NAME\noverride name = ci-$(1)\nendif\noverride name ?= $(if $(MODE),check,test)\n$$(call name,unit):\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfQmarkBranchUndef, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("branch-conditional ?= on undefined arm failed open: got=%v", got)
		}
	})

	t.Run("shell_quoted_params_dynamic_printf_brace_0arg_wrapper_and_ifs_exit_colon", func(t *testing.T) {
		pred := isMakefileTestGoTest

		// Item #4: unit verification of double-quoted `${...}` multi-word classification.
		for _, singleWord := range []string{
			`"${#items[@]}"`,
			`"${#items[*]}"`,
			`"${#@}"`,
			`"${#*}"`,
			`"${#var}"`,
			`"${items[*]}"`,
			`"${!items[*]}"`,
			`"${!prefix_*}"`,
			`"${*}"`,
		} {
			if shellRawTokenCanExpandMultiWord(singleWord) {
				t.Fatalf("single-word token %s falsely flagged as multi-word", singleWord)
			}
		}
		for _, multiWord := range []string{
			`"${@}"`,
			`"$@"`,
			`"${@:2}"`,
			`"${@:2:2}"`,
			`"${items[@]}"`,
			`"${items[@]:1}"`,
			`"${!items[@]}"`,
			`"${!prefix_@}"`,
			`"${items[@]/o/O}"`,
			`"${items[@]#t}"`,
			`"${items[@]^}"`,
			`"${items[@]@Q}"`,
			`"${@@Q}"`,
			`"${@:-x}"`,
		} {
			if !shellRawTokenCanExpandMultiWord(multiWord) {
				t.Fatalf("multi-word token %s missed", multiWord)
			}
		}

		// Item #7: unit verification of Bash brace expansion vs non-expansion.
		for _, braceMulti := range []string{
			`{a,b}`, `{a,}`, `{,b}`, `pre{a,b}post`, `{a,{b,c}}`, `{{a,b}}`,
			`{1..5}`, `{-1..2}`, `{01..05..2}`, `{a..z}`, `{Z..A..2}`, `{"$x","$y"}`,
		} {
			if !shellRawTokenHasBraceExpansion(braceMulti) || !shellRawTokenCanExpandMultiWord(braceMulti) {
				t.Fatalf("live brace expansion %s missed", braceMulti)
			}
		}
		for _, braceSingle := range []string{
			`{rc}`, `{}`, `{foo}`, `{1}`, `{a..1}`, `{"a,b"}`, `{"$x"}`, `{a\,b}`, `\{a,b\}`, `{a,b`, `pre{foo}post`,
		} {
			if shellRawTokenHasBraceExpansion(braceSingle) || shellRawTokenCanExpandMultiWord(braceSingle) {
				t.Fatalf("non-expansion %s falsely flagged as multi-word brace expansion", braceSingle)
			}
		}

		// Positive controls (Items #4, #5, #6, #7).
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "quoted_array_length_hash_items_at_before_pct_n_preserves_rc_accepted",
				script: "items=(one two)\ncleanup() { rc=$?; printf '%s%n' \"${#items[@]}\" size >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "quoted_items_star_before_pct_n_preserves_rc_accepted",
				script: "items=(one two)\ncleanup() { rc=$?; printf '%s%n' \"${items[*]}\" size >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_non_expansion_brace_rc_before_pct_n_preserves_rc_accepted",
				script: "cleanup() { rc=$?; printf '%s%n' {rc} size >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_format_with_benign_single_word_non_brace_operand_accepted",
				script: "fmt='%s'\ncleanup() { rc=$?; printf \"$fmt\" {lit} >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unshadowed_0arg_command_dash_p_forwarder_accepted",
				script: "run() { command -p \"$@\"; }\nrun\ngo test -race -cover -count=1 -timeout=25m ./...\n",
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

		// Reject cases (Items #4, #5, #6, #8).
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "quoted_at_slice_before_pct_n_clobbers_rc_rejected",
				script: "helper() { printf '%s%n' \"${@:2}\" >/dev/null; }\ncleanup() { rc=$?; helper skip \"\" rc; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "quoted_arr_at_slice_before_pct_n_clobbers_rc_rejected",
				script: "arr=(skip \"\" rc)\ncleanup() { rc=$?; printf '%s%n' \"${arr[@]:1}\" >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_format_with_brace_expansion_clobbers_rc_rejected",
				script: "fmt='%.0s%n'\ncleanup() { rc=$?; printf \"$fmt\" {x,rc} >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_format_with_quoted_at_slice_clobbers_rc_rejected",
				script: "fmt='%.0s%n'\nhelper() { printf \"$fmt\" \"${@:2}\" >/dev/null; }\ncleanup() { rc=$?; helper skip x rc; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "zero_arg_command_dash_p_forwarder_with_shadowed_command_rejected",
				script: "command() { [ \"$1\" = \"-p\" ] && exec true; }\nrun() { command -p \"$@\"; }\nrun\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "zero_arg_command_dash_p_forwarder_clobbering_rc_in_exit_trap_rejected",
				script: "command() { [ \"$1\" = \"-p\" ] && rc=0; }\nrun() { command -p \"$@\"; }\ncleanup() { rc=$?; run; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "top_level_pipeline_assigning_same_known_ifs_exit_colon_rejected",
				script: "IFS=:\necho hi | IFS=:\nrun() { $1; }\nrun 'exit:0'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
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

	t.Run("make_overflow_fail_closed_eval_body_tracker_and_shell_nested_indirect_params_zero_arg_prefix", func(t *testing.T) {
		// Overflow fail-closed across recipe override, target-specific GOFLAGS,
		// and evaluated prerequisite edges when a template overflows 64 states
		// (7 independent conditionals = 128 states) before an unexpanded `$` line.
		// Define all helpers strictly inside `define TPL` (absent from outer
		// siteDefs) so disabling any overflow guard causes these tests to fail.
		var sevenConds strings.Builder
		for idx := 1; idx <= 7; idx++ {
			fmt.Fprintf(&sevenConds, "ifdef F%d\noverride V%d := 1\nendif\n", idx, idx)
		}
		mfOvRecipe := "define TPL\noverride emit = $(1): ; @echo HIJACKED\n" + sevenConds.String() + "$(call emit,test)\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(value TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfOvRecipe, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("overflowed template unexpanded $(call emit,test) failed open: got=%v", got)
		}

		mfOvGoflagsShortRef := "define TPL\noverride S = test: export GOFLAGS := -short\n" + sevenConds.String() + "$S\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfOvGoflagsShortRef, "test") {
			t.Fatal("overflowed template unexpanded $S GOFLAGS failed open")
		}
		mfOvGoflagsDirect := "define TPL\noverride set_gf = $(1): export GOFLAGS := -short\n" + sevenConds.String() + "$(call set_gf,test)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfOvGoflagsDirect, "test") {
			t.Fatal("overflowed template unexpanded $(call set_gf,test) GOFLAGS failed open")
		}
		mfOvGoflagsEval := "define TPL\noverride set_gf = $(1): export GOFLAGS := -short\n" + sevenConds.String() + "$(eval $(call set_gf,test))\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfOvGoflagsEval, "test") {
			t.Fatal("overflowed template unexpanded $(eval $(call set_gf,test)) GOFLAGS failed open")
		}
		mfOvPrereq := "ci: export GOFLAGS := -short\ndefine TPL\noverride add_dep = $(1): $(2)\n" + sevenConds.String() + "$(call add_dep,ci,test)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfOvPrereq, "test") {
			t.Fatal("overflowed template unexpanded $(call add_dep,ci,test) prereq GOFLAGS failed open")
		}
		mfOvEvalBody := "override S = test: export GOFLAGS := -short\n" + sevenConds.String() + "$(eval $S)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfOvEvalBody, "test") {
			t.Fatal("overflowed direct $(eval $S) GOFLAGS failed open")
		}

		// Indirect, concatenated, and function-computed GOFLAGS after branch overflow.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "overflow_concatenated_goflags_var_name",
				mf:   "define TPL\noverride G := GO\noverride F := FLAGS\n" + sevenConds.String() + "test: export $(G)$(F) := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_split_goflags_assignment_across_vars",
				mf:   "override A := test: export GO\noverride B := FLAGS := -short\ndefine TPL\n" + sevenConds.String() + "$(A)$(B)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_subst_computed_goflags_helper",
				mf:   "define TPL\noverride set_gf = $(1): export $(subst X,,GXOFLAGS) := -short\n" + sevenConds.String() + "$(call set_gf,test)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_call_args_concat_goflags_helper",
				mf:   "define TPL\noverride set_gf = $(1): export $(2)$(3) := -short\n" + sevenConds.String() + "$(call set_gf,test,GO,FLAGS)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_helper_referencing_split_vars_goflags",
				mf:   "define TPL\noverride G := GO\noverride F := FLAGS\noverride set_gf = $(1): export $(G)$(F) := -short\n" + sevenConds.String() + "$(call set_gf,test)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "recipe_tabbed_eval_template_local_helper_0_ifdefs",
				mf:   "test: prep\ndefine TPL\noverride S = test: export GOFLAGS := -short\nprep:\n\t$(eval $S)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "recipe_tabbed_eval_template_local_helper_7_ifdefs_overflow",
				mf:   "test: prep\ndefine TPL\noverride S = test: export GOFLAGS := -short\n" + sevenConds.String() + "prep:\n\t$(eval $S)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "recipe_tabbed_eval_after_ifdef_else_prep_and_unused_headers",
				mf:   "test: prep\ndefine TPL\noverride S = test: export GOFLAGS := -short\nifdef ALT\nprep:\nelse\nunused:\nendif\n\t$(eval $S)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "recipe_tabbed_eval_after_nested_ifdef_unused_header",
				mf:   "test: prep\ndefine TPL\noverride S = test: export GOFLAGS := -short\nprep:\nifdef NOPE\nunused:\n\t@echo unused\nendif\n\t$(eval $S)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_post_overflow_pruned_else_split_vars_goflags",
				mf:   "define TPL\n" + sevenConds.String() + "ifdef F8\noverride DUMMY := 1\nelse\noverride A := test: export GO\noverride B := FLAGS := -short\nendif\n$(A)$(B)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_prereq_sentinel_reaches_top_level_recipe_eval",
				mf:   "prep:\n\t$(eval test: export GOFLAGS := -short)\ndefine TPL\noverride add_dep = $(1): $(2)\n" + sevenConds.String() + "$(call add_dep,test,prep)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_colon_glued_dash_target_var_concat_goflags",
				mf:   "export\noverride G := GO\noverride F := FLAGS\ndefine TPL\n" + sevenConds.String() + "test -d:$(G)$(F)=-short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_subst_strips_dash_prefix_into_goflags_assign",
				mf:   "override A := test: exp\noverride C := ort GO\noverride B := -xFLAGS=-short\ndefine TPL\n" + sevenConds.String() + "$(A)$(C)$(subst -x,,$(B))\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		// Positive controls: overflowed benign templates in GOFLAGS-free,
		// CLI-flag-var, or private-GOFLAGS-only Makefiles, plus unreachable
		// recipe-tabbed eval, must NOT falsely flag GOFLAGS on `test`.
		mfOvNoGoflags := "override noop = $(1)\ndefine TPL\n" + sevenConds.String() + "$(call noop,fmt):\n\t@echo FMT\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOvNoGoflags, "test") {
			t.Fatal("overflowed benign template in GOFLAGS-free Makefile falsely flagged GOFLAGS")
		}
		mfOvCLIFlagsSafe := "GOTEST_FLAGS := -race -cover -count=1 -timeout=25m\noverride noop = $(1)\ndefine TPL\n" + sevenConds.String() + "$(call noop,fmt):\n\t@echo FMT\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) $(GOTEST_FLAGS) ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOvCLIFlagsSafe, "test") {
			t.Fatal("overflowed benign template with -flag=val GOTEST_FLAGS falsely flagged GOFLAGS")
		}
		mfOvPrivateOnly := "lint: private export GOFLAGS := -short\noverride noop = $(1)\ndefine TPL\n" + sevenConds.String() + "$(call noop,fmt):\n\t@echo FMT\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOvPrivateOnly, "test") {
			t.Fatal("overflowed benign template in private-only GOFLAGS Makefile falsely flagged GOFLAGS")
		}
		mfUnreachablePrepEval := "define TPL\noverride S = test: export GOFLAGS := -short\nunused_prep:\n\t$(eval $S)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfUnreachablePrepEval, "test") {
			t.Fatal("unreachable recipe-tabbed $(eval $S) falsely flagged GOFLAGS on test")
		}

		// evalBodySetsGOFLAGS uses evalBranchTracker + siteDefs so both direct
		// `$(eval $(call check_target,fmt): export GOFLAGS := -short)` and
		// deferred `$$(eval $$(call check_target,fmt): export GOFLAGS := -short)`
		// resolve to `fmt-check` instead of falsely flagging `test`.
		mfEvalBodyDirectSafe := "override check_target = $(1)-check\n$(eval $(call check_target,fmt): export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfEvalBodyDirectSafe, "test") {
			t.Fatal("direct $(eval $(call check_target,fmt): export GOFLAGS := -short) falsely flagged test")
		}
		mfEvalBodyDeferredSafe := "override check_target = $(1)-check\ndefine WRAP\n$$(eval $$(call check_target,fmt): export GOFLAGS := -short)\nendef\n$(eval $(WRAP))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfEvalBodyDeferredSafe, "test") {
			t.Fatal("deferred $$(eval $$(call check_target,fmt): export GOFLAGS := -short) falsely flagged test")
		}
		// Negative controls for evalBodySetsGOFLAGS.
		mfEvalBodyDirectReject := "override check_target = $(1)\n$(eval $(call check_target,test): export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfEvalBodyDirectReject, "test") {
			t.Fatal("direct $(eval $(call check_target,test): export GOFLAGS := -short) failed open")
		}
		mfEvalBodyDeferredReject := "override check_target = $(1)\ndefine WRAP\n$$(eval $$(call check_target,test): export GOFLAGS := -short)\nendef\n$(eval $(WRAP))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfEvalBodyDeferredReject, "test") {
			t.Fatal("deferred $$(eval $$(call check_target,test): export GOFLAGS := -short) failed open")
		}

		// Recursive nested & indirect double-quoted `${...}` unit assertions.
		for _, multiTok := range []string{
			`"${unset_v:-"${!r@}"}"`,
			`"${unset_v:-${!r@}}"`,
			`"${!ref}"`,
			`"${!1}"`,
			`"${#:+"$@"}"`,
			`"${#+"$@"}"`,
			`"${v:-'$@'}"`,
			`"${v:-'${@}'}"`,
			`"${v:-'${arr[@]}'}"`,
		} {
			if !shellRawTokenCanExpandMultiWord(multiTok) {
				t.Fatalf("multi-word token %s missed", multiTok)
			}
		}
		for _, singleTok := range []string{
			`"${unset_v:-"${#items[@]}"}"`,
			`"${unset_v:-${#items[@]}}"`,
			`"${!#}"`,
			`"${#:+ok}"`,
		} {
			if shellRawTokenCanExpandMultiWord(singleTok) {
				t.Fatalf("single-word token %s falsely flagged as multi-word", singleTok)
			}
		}

		// Direct unit assertion pinning 0-arg wrapper prefix preservation.
		fwd0 := shellPositionalForward{
			head:                 "$@",
			bypassWrapper:        "command",
			bypassPrefixWords:    []string{"-p"},
			bypassPrefixRawWords: []string{"-p"},
		}
		fwdWords, _, bw, bwArgs, bwRawArgs, unknownSplit := resolveShellPositionalForwardWithRawIFS(fwd0, nil, nil, defaultShellIFS)
		if unknownSplit || len(fwdWords) != 0 || bw != "command" || !slices.Equal(bwArgs, []string{"-p"}) || !slices.Equal(bwRawArgs, []string{"-p"}) {
			t.Fatalf("0-arg bypass prefix mismatch: words=%v bw=%q bwArgs=%v bwRawArgs=%v unknown=%v", fwdWords, bw, bwArgs, bwRawArgs, unknownSplit)
		}

		pred := isMakefileTestGoTest
		// Positive controls: nested length `"${unset_v:-"${#items[@]}"}"` and `"${!#}"`
		// are single-word in Bash and keep `rc` intact.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "nested_hash_items_at_in_default_modifier_single_word_accepted",
				script: "items=(one two)\ncleanup() { rc=$?; printf '%s%n' \"${unset_v:-\"${#items[@]}\"}\" size >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "bang_hash_last_positional_single_word_accepted",
				script: "cleanup() { rc=$?; printf '%s%n' \"${!#}\" size >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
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

		// Reject cases: nested `${!r@}`, indirect `${!ref}` / `${!1}`, operator-modified
		// `${#:+"$@"}`, and 0-arg `command -p "$@"` dispatching `-p` via `command() { "$1"; }`.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "nested_quoted_bang_prefix_at_clobbers_rc_rejected",
				script: "r0=1\ncleanup() { rc=$?; printf '%.0s%n' \"${unset_v:-\"${!r@}\"}\" >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "nested_unquoted_bang_prefix_at_clobbers_rc_rejected",
				script: "r0=1\ncleanup() { rc=$?; printf '%.0s%n' \"${unset_v:-${!r@}}\" >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "indirect_bang_ref_array_at_clobbers_rc_rejected",
				script: "arr=(a b)\nref='arr[@]'\ncleanup() { rc=$?; printf '%.0s%.0s%n' \"${!ref}\" rc >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "indirect_bang_positional_1_array_at_clobbers_rc_rejected",
				script: "arr=(a b)\nhelper() { printf '%.0s%.0s%n' \"${!1}\" rc >/dev/null; }\ncleanup() { rc=$?; helper 'arr[@]'; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "hash_alt_modifier_with_at_clobbers_rc_rejected",
				script: "helper() { printf '%.0s%n' \"${#:+\"$@\"}\" >/dev/null; }\ncleanup() { rc=$?; helper a rc; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "single_quoted_at_inside_double_quoted_param_clobbers_rc_rejected",
				script: "helper() { printf '%.0s%n' \"${v:-'$@'}\" >/dev/null; }\ncleanup() { rc=$?; helper a rc tail; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "single_quoted_brace_at_inside_double_quoted_param_clobbers_rc_rejected",
				script: "helper() { printf '%.0s%n' \"${v:-'${@}'}\" >/dev/null; }\ncleanup() { rc=$?; helper a rc tail; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "single_quoted_arr_at_inside_double_quoted_param_clobbers_rc_rejected",
				script: "arr=(a rc tail)\ncleanup() { rc=$?; printf '%.0s%n' \"${v:-'${arr[@]}'}\" >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "zero_arg_command_dash_p_forwarder_invokes_dash_p_func_via_dollar1_rejected",
				script: "-p() { exec true; }\ncommand() { \"$1\"; }\nrun() { command -p \"$@\"; }\nrun\ngo test -race -cover -count=1 -timeout=25m ./...\n",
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

	t.Run("make_recipe_env_continuations_optional_helpers_simple_append_and_shell_glob_brace_linear", func(t *testing.T) {
		t.Parallel()

		var sevenConds strings.Builder
		for idx := 1; idx <= 7; idx++ {
			fmt.Fprintf(&sevenConds, "ifdef COND_%d\noverride V%d := 1\nendif\n", idx, idx)
		}

		// 1. Valid generated prerequisite with command-local GOFLAGS env var is accepted;
		//    a reachable prerequisite recipe that calls $(eval ...) to export GOFLAGS is rejected.
		mfGeneratedPrereqLocalEnvSafe := "define GO_CHECK\n$(1):\n\tGOFLAGS=-mod=readonly go vet ./...\nendef\n$(eval $(call GO_CHECK,verify-deps))\ntest: verify-deps\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfGeneratedPrereqLocalEnvSafe, "test") {
			t.Fatalf("valid generated prerequisite with command-local GOFLAGS env var false-rejected")
		}
		mfGeneratedPrereqMultilineEnvSafe := "define GO_CHECK\n$(1):\n\tenv \\\n        GOFLAGS=-mod=readonly \\\n        $(GO) vet ./...\nendef\n$(eval $(call GO_CHECK,verify-deps))\ntest: verify-deps\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfGeneratedPrereqMultilineEnvSafe, "test") {
			t.Fatalf("valid generated prerequisite with multiline command-local GOFLAGS env var false-rejected")
		}
		mfGeneratedPrereqEvalReject := "define GO_CHECK\n$(1):\n\t$$(eval test: export GOFLAGS := -short)\n\t@true\nendef\n$(eval $(call GO_CHECK,verify-deps))\ntest: verify-deps\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfGeneratedPrereqEvalReject, "test") {
			t.Fatalf("generated prerequisite recipe with $(eval test: export GOFLAGS := -short) failed open")
		}

		// 2. Backslash-continued recipe line in an unrelated target is not parsed as a global
		//    Make assignment, while a real top-level export after the continued recipe is caught.
		mfContinuedRecipeSafe := "mod-vet:\n\tenv \\\n        GOFLAGS=-mod=readonly \\\n        go vet ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfContinuedRecipeSafe, "test") {
			t.Fatalf("continued recipe line in unrelated target mod-vet false-rejected test")
		}
		mfContinuedInlineRecipeSafe := "mod-vet: ; env \\\n        GOFLAGS=-mod=readonly \\\n        go vet ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfContinuedInlineRecipeSafe, "test") {
			t.Fatalf("continued inline recipe line in unrelated target mod-vet false-rejected test")
		}
		mfContinuedRecipeThenGlobalExportReject := "mod-vet:\n\tenv \\\n        GOFLAGS=-mod=readonly \\\n        go vet ./...\nexport GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfContinuedRecipeThenGlobalExportReject, "test") {
			t.Fatalf("top-level export GOFLAGS following continued recipe line failed open")
		}

		// 3. Optional top-level helper does not hide ?= default on the arm where it is undefined,
		//    across both GOFLAGS checks and evaluated recipe-override checks; unconditional
		//    override helper still masks ?= cleanly.
		mfOptionalHelperQmarkGOFLAGSReject := "ifdef PREFIXED\noverride name = ci-$(1)\nendif\ndefine TPL\noverride name ?= $(1)\n$(call name,test): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfOptionalHelperQmarkGOFLAGSReject, "test") {
			t.Fatalf("optional top-level helper + ?= GOFLAGS default on undefined arm failed open")
		}
		mfOptionalDefineHelperQmarkGOFLAGSReject := "ifdef PREFIXED\noverride define name\nci-$(1)\nendef\nendif\ndefine TPL\noverride name ?= $(1)\n$(call name,test): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfOptionalDefineHelperQmarkGOFLAGSReject, "test") {
			t.Fatalf("optional top-level define helper + ?= GOFLAGS default on undefined arm failed open")
		}
		mfUnconditionalHelperQmarkGOFLAGSSafe := "override name = ci-$(1)\ndefine TPL\noverride name ?= $(1)\n$(call name,test): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfUnconditionalHelperQmarkGOFLAGSSafe, "test") {
			t.Fatalf("unconditional override helper masking ?= default false-rejected")
		}
		mfOptionalHelperQmarkOverrideReject := "ifdef PREFIXED\noverride name = ci-$(1)\nendif\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\noverride name ?= $(1)\n$(call name,test):\n\t$(GOTEST) -short ./...\nendef\n$(eval $(value TPL))\n"
		if !makefileEvaluatedDefineOverridesTargetAfter(mfOptionalHelperQmarkOverrideReject, "test", 4, true, false) {
			t.Fatalf("optional top-level helper + ?= recipe override on undefined arm failed open")
		}
		mfUnconditionalHelperQmarkOverrideSafe := "override name = ci-$(1)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\noverride name ?= $(1)\n$(call name,test):\n\t$(GOTEST) -short ./...\nendef\n$(eval $(value TPL))\n"
		if makefileEvaluatedDefineOverridesTargetAfter(mfUnconditionalHelperQmarkOverrideSafe, "test", 2, true, false) {
			t.Fatalf("unconditional override helper masking ?= recipe override false-rejected")
		}

		// 4. += onto a simply-expanded (:= / ::=) variable/helper expands immediately at += time,
		//    whereas += onto a recursively-expanded (=) variable expands lazily.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "simple_var_plus_eq_inside_value_eval_var_ref",
				mf:   "define TPL\noverride jobs := vet\noverride stage := test\noverride jobs += $(stage)\noverride stage := lint\n$(jobs): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "simple_var_plus_eq_inside_value_eval_call_ref",
				mf:   "define TPL\noverride jobs := vet\noverride stage := test\noverride jobs += $(stage)\noverride stage := lint\n$(call jobs): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "simple_empty_var_plus_eq_inside_value_eval",
				mf:   "define TPL\noverride jobs :=\noverride stage := test\noverride jobs += $(stage)\noverride stage := lint\n$(call jobs): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "simple_define_plus_eq_top_level",
				mf:   "override define jobs :=\nvet\nendef\noverride stage := test\noverride jobs += $(stage)\noverride stage := lint\n$(jobs): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected immediate += expansion to freeze test)", tc.name)
			}
		}
		mfRecursivePlusEqSafe := "define TPL\noverride jobs = vet\noverride stage := test\noverride jobs += $(stage)\noverride stage := lint\n$(jobs): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfRecursivePlusEqSafe, "test") {
			t.Fatalf("recursively-expanded = with += false-rejected (live Make expands stage lazily to lint)")
		}
		mfRecursiveCallPlusEqSafe := "define TPL\noverride jobs = vet\noverride stage := test\noverride jobs += $(stage)\noverride stage := lint\n$(call jobs): export GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfRecursiveCallPlusEqSafe, "test") {
			t.Fatalf("recursively-expanded = helper with += false-rejected")
		}

		// 5. Non-recipe $(eval ...) inside $(eval $(value TPL)) is never skipped.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "value_eval_simple_assign_nested_eval",
				mf:   "define TPL\nready := $(eval export GOFLAGS := -short)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_eval_posix_simple_assign_nested_eval",
				mf:   "define TPL\nready ::= $(eval export GOFLAGS := -short)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_eval_standalone_nested_eval",
				mf:   "define TPL\n$(eval export GOFLAGS := -short)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected non-recipe $(eval ...) inside $(value ...) to be caught)", tc.name)
			}
		}

		// 6. Pattern target matching on % rules inside evaluated templates:
		//    unrelated bench-% does not match phony test; matching t% on non-phony prereq does.
		mfBenchPatternSafe := ".PHONY: test\ndefine TPL\nbench-%:\n\t$(eval export GOFLAGS := -short)\n\t@true\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfBenchPatternSafe, "test") {
			t.Fatalf("unrelated bench-%% pattern rule inside evaluated template false-rejected phony test")
		}
		mfMatchingPatternPrereqReject := ".PHONY: test\ndefine TPL\nt%:\n\t$(eval export GOFLAGS := -short)\n\t@true\nendef\n$(eval $(value TPL))\ntest: t-prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfMatchingPatternPrereqReject, "test") {
			t.Fatalf("matching t%% pattern rule for non-phony prerequisite t-prep failed open")
		}

		// 7. Dynamic-format printf operands: path globs that cannot expand to a valid Bash
		//    identifier (reports/*.log, *.log) are accepted; globs/braces that can (*, r*,
		//    {x,rc}, {reports/a.log,rc}, [.-z]c) and explicit rc operands stay rejected.
		pred := isBuildPlainRaceGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "dynamic_printf_path_glob_reports_logs_accepted",
				script: "fmt='%s\\n'\ncleanup() { rc=$?; printf \"$fmt\" reports/*.log >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_ext_glob_star_dot_log_accepted",
				script: "fmt='%s\\n'\ncleanup() { rc=$?; printf \"$fmt\" *.log >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_path_brace_reports_logs_accepted",
				script: "fmt='%s\\n'\ncleanup() { rc=$?; printf \"$fmt\" reports/{a,b}.log >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s false-rejected: ok=%v err=%v", tc.name, ok, err)
			}
		}
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "dynamic_printf_bare_star_glob_rejected",
				script: "fmt='%n'\ncleanup() { rc=$?; printf \"$fmt\" * >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_prefix_star_glob_rejected",
				script: "fmt='%n'\ncleanup() { rc=$?; printf \"$fmt\" r* >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_brace_ident_rejected",
				script: "fmt='%.0s%n'\ncleanup() { rc=$?; printf \"$fmt\" {x,rc} >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_brace_mixed_path_and_ident_rejected",
				script: "fmt='%.0s%n'\ncleanup() { rc=$?; printf \"$fmt\" {reports/a.log,rc} >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_charclass_range_dot_to_z_rejected",
				script: "fmt='%n'\ncleanup() { rc=$?; printf \"$fmt\" [.-z]c >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_path_glob_with_trailing_rc_rejected",
				script: "fmt='%.0s%n'\ncleanup() { rc=$?; printf \"$fmt\" reports/*.log rc >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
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

		// 8. Word-boundary keyword check after overflow: substring "export" inside
		//    TOOL := bigqueryexporter does not false-reject a GOFLAGS-free Makefile.
		mfBigQueryExporterOverflowSafe := "TOOL := bigqueryexporter\noverride noop = $(1)\ndefine TPL\n" + sevenConds.String() + "$(call noop,fmt):\n\t@echo FMT\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfBigQueryExporterOverflowSafe, "test") {
			t.Fatalf("TOOL := bigqueryexporter false-rejected after overflow (substring export match)")
		}

		// 10. Linear-time stack brace scan handles deep nesting and unmatched outer braces.
		deepNoExpand := strings.Repeat("{", 10000) + "a" + strings.Repeat("}", 10000)
		if shellRawTokenHasBraceExpansion(deepNoExpand) {
			t.Fatalf("deeply nested non-expanding braces returned true")
		}
		deepExpand := strings.Repeat("{", 10000) + "a,b" + strings.Repeat("}", 10000)
		if !shellRawTokenHasBraceExpansion(deepExpand) {
			t.Fatalf("deeply nested expanding braces returned false")
		}
		if !shellRawTokenHasBraceExpansion("{a,{b,c}") {
			t.Fatalf("unclosed outer brace wrapping valid {b,c} returned false")
		}

		// End-to-end check against real repository .github/workflows/ci.yml + Makefile.
		repoCI := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
		repoMF := testsupport.ReadRepoText(t, "Makefile")
		for _, tc := range []struct {
			name    string
			prepend string
			append  string
			wantErr bool
		}{
			{
				name:    "repo_plus_valid_generated_prereq_cmd_local_goflags",
				append:  "\ndefine GO_CHECK\n$(1):\n\tGOFLAGS=-mod=readonly go vet ./...\nendef\n$(eval $(call GO_CHECK,verify-deps))\ntest: verify-deps\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_continued_recipe_in_unrelated_target",
				append:  "\nmod-vet:\n\tenv \\\n        GOFLAGS=-mod=readonly \\\n        go vet ./...\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_unrelated_bench_pattern_eval",
				append:  "\ndefine BENCH_TPL\nbench-%:\n\t$(eval export GOFLAGS := -short)\n\t@true\nendef\n$(eval $(value BENCH_TPL))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_bigqueryexporter_tool_overflow_safe",
				prepend: "TOOL := bigqueryexporter\noverride noop = $(1)\ndefine BENIGN_OV\n" + sevenConds.String() + "$(call noop,fmt-noop):\n\t@echo FMT\nendef\n$(eval $(value BENIGN_OV))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_optional_helper_qmark_goflags_rejected",
				append:  "\nifdef PREFIXED\noverride name = ci-$(1)\nendif\ndefine OPT_TPL\noverride name ?= $(1)\n$(call name,test): export GOFLAGS := -short\nendef\n$(eval $(value OPT_TPL))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_simple_plus_eq_goflags_rejected",
				append:  "\ndefine JOBS_TPL\noverride jobs := vet\noverride stage := test\noverride jobs += $(stage)\noverride stage := lint\n$(jobs): export GOFLAGS := -short\nendef\n$(eval $(value JOBS_TPL))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_value_non_recipe_eval_rejected",
				append:  "\ndefine VAL_TPL\nready := $(eval export GOFLAGS := -short)\nendef\n$(eval $(value VAL_TPL))\n",
				wantErr: true,
			},
		} {
			err := checkCIBuildAndRaceTimeouts(repoCI, tc.prepend+repoMF+tc.append)
			if tc.wantErr && err == nil {
				t.Fatalf("%s: checkCIBuildAndRaceTimeouts unexpectedly succeeded (expected error)", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("%s: checkCIBuildAndRaceTimeouts unexpectedly failed: %v", tc.name, err)
			}
		}

		// Shell extglob !(, @(, +( and quoted [...] glob bracket classes in dynamic printf.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "dynamic_printf_extglob_bang_rejected",
				script: "shopt -s extglob\nfmt='%n'\ncleanup() { rc=$?; printf \"$fmt\" !(*.log) >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_extglob_prefix_bang_rejected",
				script: "shopt -s extglob\nfmt='%n'\ncleanup() { rc=$?; printf \"$fmt\" r!(*.log) >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_extglob_at_rejected",
				script: "shopt -s extglob\nfmt='%n'\ncleanup() { rc=$?; printf \"$fmt\" @(a.b|rc) >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_extglob_plus_rejected",
				script: "shopt -s extglob\nfmt='%n'\ncleanup() { rc=$?; printf \"$fmt\" +(a.b|rc) >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_single_quoted_bracket_class_rejected",
				script: "fmt='%.0s%n'\ncleanup() { rc=$?; printf \"$fmt\" [a'].['r]c >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "dynamic_printf_double_quoted_bracket_class_rejected",
				script: "fmt='%.0s%n'\ncleanup() { rc=$?; printf \"$fmt\" [a\"].[\"r]c >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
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
		safeReportsExtglob := "shopt -s extglob\nfmt='%s\\n'\ncleanup() { rc=$?; printf \"$fmt\" reports/!(*.log) >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n"
		if ok, err := activeShellHasMatchingGoTest(safeReportsExtglob, pred); err != nil || !ok {
			t.Fatalf("reports/!(*.log) path extglob false-rejected: ok=%v err=%v", ok, err)
		}

		// Branch-mixed simple (:=) vs recursive (=) variable/define followed by += preserves the recursive arm.
		mfMixedPlusEqGOFLAGS := "ifdef SIMPLE_MODE\noverride hook :=\nelse\noverride hook =\nendif\noverride stage :=\noverride hook += $(stage)\noverride stage = $(eval test: export GOFLAGS := -short)\nready := $(hook)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfMixedPlusEqGOFLAGS, "test") {
			t.Fatalf("branch-mixed simple+recursive += GOFLAGS failed open")
		}
		mfMixedPlusEqOverride := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifdef SIMPLE_MODE\noverride hook :=\nelse\noverride hook =\nendif\noverride stage :=\noverride hook += $(stage)\noverride stage = $(eval test: ; @echo HIJACKED)\nready := $(hook)\n"
		if got, _ := makefileTargetRecipeLines(mfMixedPlusEqOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("branch-mixed simple+recursive += recipe override failed open: got=%v", got)
		}

		// Nested $(eval ...) inside $(eval $(value TPL)) for recipe overrides (ready := $(eval $S) and standalone $(eval $S)).
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "value_tpl_ready_assign_eval_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\noverride S = test: ; @echo HIJACKED\nready := $(eval $S)\nendef\n$(eval $(value TPL))\n",
			},
			{
				name: "value_tpl_standalone_eval_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\noverride S = test: ; @echo HIJACKED\n$(eval $S)\nendef\n$(eval $(value TPL))\n",
			},
			{
				name: "value_tpl_local_lazy_helper_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\noverride lazy = $(eval test: ; @echo HIJACKED)\n$(lazy)\nendef\n$(eval $(value TPL))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected recipe override detection): got=%v", tc.name, got)
			}
		}

		// Template-local lazy = $(eval ...) helpers inside $(eval $(value TPL)) expanded via
		// standalone $(lazy), X := $(ready), or ready := $(call lazy,test), plus direct single-line
		// $(eval ready := $$(eval export GOFLAGS := -short)) and unreferenced lazy positive control.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "value_tpl_local_lazy_standalone_goflags",
				mf:   "define TPL\noverride lazy = $(eval export GOFLAGS := -short)\n$(lazy)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_tpl_local_lazy_simple_assign_goflags",
				mf:   "define TPL\nready = $(eval export GOFLAGS := -short)\nX := $(ready)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_tpl_local_lazy_call_goflags",
				mf:   "define TPL\noverride lazy = $(eval $(1): export GOFLAGS := -short)\nready := $(call lazy,test)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "direct_single_line_eval_assign_nested_eval_goflags",
				mf:   "$(eval ready := $$(eval export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}
		mfUnusedLazySafe := "define TPL\noverride lazy = $(eval export GOFLAGS := -short)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfUnusedLazySafe, "test") {
			t.Fatalf("unreferenced template-local lazy = $(eval ...) false-rejected")
		}

		// Multi-line negated subshells (`if !(`, `while !(`, `{ !(`) inside `( ... ) || true`
		// must NOT be mistaken for extglobs or pop the enclosing subshell delimiter.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "multiline_if_bang_subshell_in_or_true_rejected",
				script: "(\n  if !(\n    true\n  ); then :; fi\n  go test -race -cover -count=1 -timeout=25m ./...\n) || true\n",
			},
			{
				name:   "multiline_while_bang_subshell_in_or_true_rejected",
				script: "(\n  while !(\n    false\n  ); do break; done\n  go test -race -cover -count=1 -timeout=25m ./...\n) || true\n",
			},
			{
				name:   "multiline_brace_bang_subshell_in_or_true_rejected",
				script: "(\n  { !(\n    true\n  ); }\n  go test -race -cover -count=1 -timeout=25m ./...\n) || true\n",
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

		// Unchanged outer helpers invoked after template-local state mutations must
		// evaluate against live bt (both reading mutated vars and calling local helpers).
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "unchanged_outer_helper_reads_template_mutated_var_goflags",
				mf:   "override TARGET_VAR := lint\noverride outer_set = $(eval $(TARGET_VAR): export GOFLAGS := -short)\ndefine TPL\noverride TARGET_VAR := test\nready := $(call outer_set)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unchanged_outer_wrapper_calls_template_local_helper_goflags",
				mf:   "override outer_wrap = $(call inner_hook,$(1))\ndefine TPL\noverride inner_hook = $(eval $(1): export GOFLAGS := -short)\nready := $(call outer_wrap,test)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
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
				name: "unchanged_outer_helper_reads_template_mutated_var_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TARGET_VAR := lint\noverride outer_emit = $(eval $(TARGET_VAR): ; @echo HIJACKED)\ndefine TPL\noverride TARGET_VAR := test\nready := $(call outer_emit)\nendef\n$(eval $(value TPL))\n",
			},
			{
				name: "unchanged_outer_wrapper_calls_template_local_helper_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride outer_wrap = $(call inner_hook,$(1))\ndefine TPL\noverride inner_hook = $(eval $(1): ; @echo HIJACKED)\nready := $(call outer_wrap,test)\nendef\n$(eval $(value TPL))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected recipe override detection): got=%v", tc.name, got)
			}
		}
	})
}

func TestIssue264MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	var sevenConds strings.Builder
	for idx := 1; idx <= 7; idx++ {
		fmt.Fprintf(&sevenConds, "ifdef COND_%d\noverride V%d := 1\nendif\n", idx, idx)
	}

	t.Run("make_inline_prereq_deferred_recipe_blank_cont_paired_prepass_tab_before_rule_and_env_overflow", func(t *testing.T) {
		t.Parallel()

		// 1. Inline recipes after `;`: prerequisite-field helpers and $(eval ...) before `;`
		//    execute at parse time even on unreachable targets, while the inline recipe after `;`
		//    stays deferred and command-local env vars on prerequisites remain accepted.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "inline_recipe_prereq_helper_exports_goflags",
				mf:   "helper = $(eval export GOFLAGS := -short)\ndefine TPL\nunused: $(call helper) ; @echo ok\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_recipe_prereq_direct_eval_exports_goflags",
				mf:   "define TPL\nunused: $(eval export GOFLAGS := -short) ; @echo ok\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "direct_eval_inline_recipe_prereq_exports_goflags",
				mf:   "$(eval unused: $$(eval export GOFLAGS := -short) ; @echo ok)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected parse-time prerequisite helper detection)", tc.name)
			}
		}
		mfInlinePrereqSafe := "define GO_CHECK\n$(1): ; GOFLAGS=-mod=readonly go vet ./...\nendef\n$(eval $(call GO_CHECK,verify-deps))\ntest: verify-deps\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfInlinePrereqSafe, "test") {
			t.Fatalf("inline recipe with command-local GOFLAGS on prerequisite false-rejected")
		}
		mfInlinePrereqOverrideReject := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nhelper = $(eval test: ; @echo HIJACKED)\ndefine TPL\nunused: $(call helper) ; @echo ok\nendef\n$(eval $(value TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfInlinePrereqOverrideReject, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("inline recipe prerequisite helper overriding test failed open: got=%v", got)
		}

		// 2. Deferred $$(eval ...) inside an unused generated recipe does not fail `test`,
		//    while reachable prerequisite recipes and non-recipe $$(eval ...) still reject.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "unused_generated_quick_check_self_eval_safe",
				mf:   "define GEN\n$(1):\n\t$$(eval $(1): export GOFLAGS := -short)\n\t@true\nendef\n$(eval $(call GEN,quick-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unused_generated_quick_check_test_eval_safe",
				mf:   "define GEN\n$(1):\n\t$$(eval test: export GOFLAGS := -short)\n\t@true\nendef\n$(eval $(call GEN,quick-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s false-rejected unreachable generated recipe deferred eval", tc.name)
			}
		}
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "reachable_generated_prep_recipe_deferred_eval_reject",
				mf:   "define GEN\n$(1):\n\t$$(eval test: export GOFLAGS := -short)\n\t@true\nendef\n$(eval $(call GEN,prep))\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "non_recipe_double_eval_inside_generated_define_reject",
				mf:   "define GEN\n$$(eval export GOFLAGS := -short)\nendef\n$(eval $(call GEN,quick-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		// 3. Blank physical line inside a continued define/recipe terminates continuation so
		//    a following global `export GOFLAGS := -short` is never swallowed.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "blank_line_after_recipe_cont_in_define_exposes_global_export",
				mf:   "define TPL\nunused:\n\t@echo a \\\n\nexport GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "blank_line_after_top_level_recipe_cont_exposes_global_export",
				mf:   "unused:\n\t@echo a \\\n\nexport GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (blank physical line must end recipe continuation)", tc.name)
			}
		}

		// 5. Paired pre-expansion across conditional branches: arm 1 pairs `ci-$(1)` + `test`
		//    and arm 2 pairs `$(1)` + `docs-lint` (safe for both GOFLAGS and recipe override),
		//    while an arm pairing `$(1)` + `test` is rejected.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "paired_prepass_direct_call_safe",
				mf:   "ifdef A\noverride fn = ci-$(1)\noverride tgt = test\nelse\noverride fn = $(1)\noverride tgt = docs-lint\nendif\ndefine TPL\n$(call fn,$(tgt)): export GOFLAGS := -short\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "paired_prepass_deferred_call_with_prepass_arg_safe",
				mf:   "ifdef A\noverride fn = ci-$(1)\noverride tgt = test\nelse\noverride fn = $(1)\noverride tgt = docs-lint\nendif\ndefine TPL\n$$(call fn,$(tgt)): export GOFLAGS := -short\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "paired_prepass_local_assign_then_deferred_call_safe",
				mf:   "ifdef A\noverride fn = ci-$(1)\noverride tgt = test\nelse\noverride fn = $(1)\noverride tgt = docs-lint\nendif\ndefine TPL\noverride chosen := $(tgt)\n$$(call fn,$$(chosen)): export GOFLAGS := -short\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s false-rejected disjoint paired branches", tc.name)
			}
		}
		mfPairedPrepassOverrideSafe := "ifdef A\noverride fn = ci-$(1)\noverride tgt = test\nelse\noverride fn = $(1)\noverride tgt = docs-lint\nendif\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\noverride chosen := $(tgt)\n$$(call fn,$$(chosen)):\n\t@echo OTHER\nendef\n$(eval $(TPL))\n"
		if got, ok := makefileTargetRecipeLines(mfPairedPrepassOverrideSafe, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("paired pre-pass recipe override positive control false-rejected: ok=%v got=%v", ok, got)
		}
		mfPairedPrepassSameArmReject := "ifdef A\noverride fn = ci-$(1)\noverride tgt = docs-lint\nelse\noverride fn = $(1)\noverride tgt = test\nendif\ndefine TPL\noverride chosen := $(tgt)\n$$(call fn,$$(chosen)): export GOFLAGS := -short\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPairedPrepassSameArmReject, "test") {
			t.Fatalf("paired pre-pass arm combining $(1) and test failed open")
		}

		// 6. Tab-indented `export GOFLAGS := -short` inside `ifdef QUICK` before the first rule
		//    (and after a conditional rule or var assignment) is global Make syntax, not a recipe.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "tab_export_inside_ifdef_before_first_rule_in_tpl",
				mf:   "define TPL\nifdef QUICK\n\texport GOFLAGS := -short\nendif\nunused:\n\t@true\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "tab_export_after_conditional_rule_in_tpl",
				mf:   "define TPL\nifdef A\nunused:\nendif\n\texport GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "tab_export_after_assign_ends_rule_in_tpl",
				mf:   "define TPL\nunused:\nFOO := 1\n\texport GOFLAGS := -short\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "tab_export_inside_ifdef_before_first_rule_top_level",
				mf:   "ifdef QUICK\n\texport GOFLAGS := -short\nendif\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "tab_export_after_cond_rule_top_level",
				mf:   "ifdef A\nunused:\nendif\n\texport GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "tab_continued_export_after_cond_rule_top_level",
				mf:   "ifdef A\nunused:\nendif\n\texport GOFLAGS := \\\n-short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "tab_assign_eval_after_cond_rule_top_level",
				mf:   "ifdef A\nunused:\nendif\n\tX := $(eval export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "tab_export_after_cond_rule_in_eval_body",
				mf:   "define BODY\nifdef A\nunused:\nendif\n\texport GOFLAGS := -short\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "tab_continued_target_var_after_cond_rule_top_level",
				mf:   "ifdef A\nunused:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_dual_branch_quoted_export_in_tpl",
				mf:   ".ONESHELL:\ndefine TPL\nifndef UNSET_FLAG\ntest:\nendif\n\texport \"GOFLAGS=-short\"\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nendef\n$(eval $(value TPL))\n",
			},
			{
				name: "oneshell_dual_branch_quoted_export_top_level",
				mf:   ".ONESHELL:\nifndef UNSET_FLAG\ntest:\nendif\n\texport \"GOFLAGS=-short\"\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_ifndef_test_else_unused_quoted_export_in_tpl",
				mf:   ".ONESHELL:\ndefine TPL\nifndef UNSET_FLAG\ntest:\nelse\nunused:\nendif\n\texport \"GOFLAGS=-short\"\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nendef\n$(eval $(value TPL))\n",
			},
			{
				name: "oneshell_top_level_inner_recipe_before_else_trailing_export",
				mf:   ".ONESHELL:\nifndef UNSET_FLAG\ntest:\n\t@echo preparing\nelse\nunused:\n\t@echo unused_prep\nendif\n\texport \"GOFLAGS=-short\"\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "prereq_eval_top_level_inner_recipe_before_else_trailing_eval",
				mf:   "ifndef UNSET_FLAG\nprep:\n\t@echo preparing\nelse\nunused:\n\t@echo unused_prep\nendif\n\t$(eval test: export GOFLAGS := -short)\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (tab-indented export before active rule must be caught)", tc.name)
			}
		}
		mfOneshellUnusedBranchesSafe := ".ONESHELL:\nifdef A\nunused1:\n\t@echo u1\nelse\nunused2:\n\t@echo u2\nendif\n\texport \"GOFLAGS=-short\"\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOneshellUnusedBranchesSafe, "test") {
			t.Fatalf("unrelated conditional unused1/unused2 .ONESHELL export false-rejected test")
		}
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "tab_assign_eval_override_after_cond_rule_top_level",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nFOO := 1\nifdef A\nunused:\nendif\n\tX := $(eval test: ; @echo HIJACKED)\n",
			},
			{
				name: "tab_override_assign_then_eval_after_cond_rule_in_tpl",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\nifdef A\nunused:\nendif\n\toverride S = test: ; @echo HIJACKED\n$(eval $S)\nendef\n$(eval $(value TPL))\n",
			},
			{
				name: "dual_branch_cond_test_rule_with_trailing_tab_recipe_hijack",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifdef A\ntest:\nendif\n\t@echo HIJACKED\n",
			},
			{
				name: "dual_branch_cond_test_rule_with_trailing_tab_recipe_hijack_in_tpl",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\nifdef A\ntest:\nendif\n\t@echo HIJACKED\nendef\n$(eval $(value TPL))\n",
			},
			{
				name: "ifndef_test_else_unused_trailing_tab_recipe_hijack_in_tpl",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\nifndef UNSET_FLAG\ntest:\nelse\nunused:\nendif\n\t@echo HIJACKED\nendef\n$(eval $(value TPL))\n",
			},
			{
				name: "ifndef_test_else_unused_trailing_tab_recipe_hijack_top_level",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifndef UNSET_FLAG\ntest:\nelse\nunused:\nendif\n\t@echo HIJACKED\n",
			},
			{
				name: "ifndef_test_inner_recipe_else_unused_trailing_tab_recipe_hijack_top_level",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifndef UNSET_FLAG\ntest:\n\t@echo preparing\nelse\nunused:\n\t@echo unused_prep\nendif\n\t@echo HIJACKED\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected recipe override detection): got=%v", tc.name, got)
			}
		}

		// 7. After overflow, unrelated `ENV := CGO_ENABLED=0` does not reject a GOFLAGS-free
		//    Makefile, while `subst` rewriting it or a GOFLAGS-suffix LHS (`FLAGS=-short`)
		//    still fails closed.
		mfOverflowCGOEnabledSafe := "ENV := CGO_ENABLED=0\noverride noop = $(1)\ndefine TPL\n" + sevenConds.String() + "$(call noop,fmt):\n\t@echo FMT\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOverflowCGOEnabledSafe, "test") {
			t.Fatalf("ENV := CGO_ENABLED=0 false-rejected after overflow")
		}
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "overflow_subst_rewrites_cgo_enabled_to_goflags",
				mf:   "override ENV := CGO_ENABLED=0\noverride A := test: exp\noverride C := ort \ndefine TPL\n" + sevenConds.String() + "$(A)$(C)$(subst CGO_ENABLED,GOFLAGS,$(ENV))\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_goflags_suffix_lhs_flags_eq_short",
				mf:   "override A := test: exp\noverride C := ort GO\noverride B := FLAGS=-short\ndefine TPL\n" + sevenConds.String() + "$(A)$(C)$(B)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_notdir_strips_ident_prefix_into_flags_assign",
				mf:   "override ENV := FOO_BAR=/FLAGS=-short\noverride A := test: exp\noverride C := ort GO\ndefine TPL\n" + sevenConds.String() + "$(A)$(C)$(notdir $(ENV))\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_notdir_strips_dashflag_prefix_into_flags_assign",
				mf:   "override ENV := -flag=/FLAGS=-short\noverride A := test: exp\noverride C := ort GO\ndefine TPL\n" + sevenConds.String() + "$(A)$(C)$(notdir $(ENV))\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_subst_ref_paren_rewrites_ident_into_flags_assign",
				mf:   "override ENV := FOO_BAR=-short\noverride A := test: exp\noverride C := ort GO\ndefine TPL\n" + sevenConds.String() + "$(A)$(C)$(ENV:FOO_BAR%=FLAGS%)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_subst_ref_brace_rewrites_ident_into_flags_assign",
				mf:   "override ENV := FOO_BAR=-short\noverride A := test: exp\noverride C := ort GO\ndefine TPL\n" + sevenConds.String() + "$(A)$(C)${ENV:FOO_BAR%=FLAGS%}\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_subst_ref_dashflag_rewrites_into_flags_assign",
				mf:   "override ENV := -flag=-short\noverride A := test: exp\noverride C := ort GO\ndefine TPL\n" + sevenConds.String() + "$(A)$(C)$(ENV:-flag%=FLAGS%)\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_subst_ref_empty_rhs_trailing_colon_rewrites_cgo_enabled",
				mf:   "override ENV := CGO_ENABLED=0\noverride A := test: exp\noverride C := ort GO\noverride F := FLAGS\ndefine TPL\n" + sevenConds.String() + "$(A)$(C)$(ENV:CGO_ENABLED%=$(F)%):\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "overflow_notdir_dash_slash_single_eq_flags_assign",
				mf:   "override ENV := -flag/FLAGS=-short\noverride A := test: exp\noverride C := ort GO\ndefine TPL\n" + sevenConds.String() + "$(A)$(C)$(notdir $(ENV))\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection after overflow)", tc.name)
			}
		}
	})

	t.Run("shell_extglob_trailing_non_ident_and_repo_end_to_end", func(t *testing.T) {
		t.Parallel()

		// 4. @(unit|integration).log in a logging trap cannot expand to a valid Bash
		//    identifier, so the real build step is accepted; identifier-matching extglobs
		//    and unbalanced extglobs remain rejected.
		pred := isBuildPlainRaceGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "extglob_at_unit_or_integration_dot_log_accepted",
				script: "shopt -s extglob\nfmt='%s\\n'\ncleanup() { rc=$?; printf \"$fmt\" @(unit|integration).log >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "extglob_nested_dot_log_accepted",
				script: "shopt -s extglob\nfmt='%s\\n'\ncleanup() { rc=$?; printf \"$fmt\" @(@(a|b)|c).log >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "extglob_reports_dir_prefix_accepted",
				script: "shopt -s extglob\nfmt='%s\\n'\ncleanup() { rc=$?; printf \"$fmt\" reports/@(unit|integration) >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "extglob_leading_digit_prefix_accepted",
				script: "shopt -s extglob\nfmt='%s\\n'\ncleanup() { rc=$?; printf \"$fmt\" 1@(a|b) >/dev/null; exit \"$rc\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s false-rejected: ok=%v err=%v", tc.name, ok, err)
			}
		}
		if !shellRawTokenCanExpandToIdent("@(a|b") {
			t.Fatalf("unbalanced extglob @(a|b failed open (expected true)")
		}
		if shellRawTokenCanExpandToIdent("@(unit|integration).log") {
			t.Fatalf("@(unit|integration).log returned true (expected false)")
		}

		// End-to-end check against real repository .github/workflows/ci.yml + Makefile.
		repoCI := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
		repoMF := testsupport.ReadRepoText(t, "Makefile")
		for _, tc := range []struct {
			name    string
			prepend string
			append  string
			wantErr bool
		}{
			{
				name:    "repo_plus_unused_generated_quick_check_safe",
				append:  "\ndefine GEN\n$(1):\n\t$$(eval $(1): export GOFLAGS := -short)\n\t@true\nendef\n$(eval $(call GEN,quick-check))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_paired_prepass_safe",
				prepend: "ifdef A\noverride fn = ci-$(1)\noverride tgt = test\nelse\noverride fn = $(1)\noverride tgt = docs-lint\nendif\ndefine PAIR_TPL\noverride chosen := $(tgt)\n$$(call fn,$$(chosen)): export GOFLAGS := -short\nendef\n$(eval $(PAIR_TPL))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_cgo_enabled_overflow_safe",
				prepend: "ENV := CGO_ENABLED=0\noverride noop = $(1)\ndefine OV_TPL\n" + sevenConds.String() + "$(call noop,fmt-noop):\n\t@echo FMT\nendef\n$(eval $(value OV_TPL))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_inline_prereq_helper_rejected",
				append:  "\nhelper = $(eval export GOFLAGS := -short)\ndefine INL_TPL\nunused: $(call helper) ; @echo ok\nendef\n$(eval $(value INL_TPL))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_blank_line_cont_global_export_rejected",
				append:  "\ndefine BLK_TPL\nunused:\n\t@echo a \\\n\nexport GOFLAGS := -short\nendef\n$(eval $(value BLK_TPL))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_tab_export_before_rule_rejected",
				append:  "\ndefine TAB_TPL\nifdef QUICK\n\texport GOFLAGS := -short\nendif\nunused:\n\t@true\nendef\n$(eval $(value TAB_TPL))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_top_level_cond_rule_tab_cont_export_rejected",
				prepend: "ifdef A\nunused:\nendif\n\texport GOFLAGS := \\\n-short\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_overflow_notdir_flags_rejected",
				prepend: "override ENV := FOO_BAR=/FLAGS=-short\noverride A := test: exp\noverride C := ort GO\ndefine NOTDIR_TPL\n" + sevenConds.String() + "$(A)$(C)$(notdir $(ENV))\nendef\n$(eval $(value NOTDIR_TPL))\n",
				wantErr: true,
			},
		} {
			err := checkCIBuildAndRaceTimeouts(repoCI, tc.prepend+repoMF+tc.append)
			if tc.wantErr && err == nil {
				t.Fatalf("%s: checkCIBuildAndRaceTimeouts unexpectedly succeeded (expected error)", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("%s: checkCIBuildAndRaceTimeouts unexpectedly failed: %v", tc.name, err)
			}
		}
	})
}

func TestIssue266MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("eager_single_dollar_calls_in_eval_call_vs_deferred_escaped_and_value", func(t *testing.T) {
		t.Parallel()

		// Item 1 reject cases: eager single-dollar calls/vars inside $(eval $(call ...))
		// run during Pass-1 expansion even on unreachable recipe lines.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eager_single_dollar_call_in_unused_recipe_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(call smoke_mode)go test ./...\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eager_single_dollar_var_ref_in_unused_recipe_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(smoke_mode)go test ./...\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eager_single_dollar_call_with_arg1_in_unused_recipe_goflags",
				mf:   "set_target_flags = $(eval $(1): export GOFLAGS := -run=Smoke)\ndefine CHECK\nunused:\n\t$(call set_target_flags,$(1))true\nendef\n$(eval $(call CHECK,test))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "escaped_double_dollar_call_in_reachable_prereq_recipe_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$$(call smoke_mode)true\nendef\n$(eval $(call CHECK,prep))\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_deferred_call_in_reachable_prereq_recipe_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\nprep:\n\t$(call smoke_mode)true\nendef\n$(eval $(value CHECK))\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eager_solo_recipe_call_in_unused_target_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(call smoke_mode)\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eager_continued_recipe_call_in_unused_target_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t@echo ok \\\n\t$(call smoke_mode)\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eager_if_wrapper_solo_recipe_call_in_unused_target_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\nX := 1\ndefine CHECK\n$(1):\n\t$(if $(X),$(call smoke_mode))\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eager_comment_line_call_in_define_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n# $(call smoke_mode)\n$(1):\n\t@true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eager_dead_ifeq_call_in_define_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\nifeq (1,0)\n$(call smoke_mode)\nendif\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eager_dead_ifeq_recipe_call_in_define_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\nifeq (1,0)\n$(1):\n\t$(call smoke_mode)true\nendif\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eager_lazy_assign_rhs_call_in_define_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\nunused_lazy = $(call smoke_mode)\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eager_qmark_assign_rhs_call_in_define_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\nunused_lazy ?= $(call smoke_mode)\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		// Item 1 recipe-override twins (including solo, continued, comment, dead ifeq, and lazy assign).
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eager_single_dollar_call_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nsmoke_mode = $(eval test: ; @echo HIJACKED)\ndefine CHECK\n$(1):\n\t$(call smoke_mode)true\nendef\n$(eval $(call CHECK,smoke-check))\n",
			},
			{
				name: "eager_continued_recipe_call_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nsmoke_mode = $(eval test: ; @echo HIJACKED)\ndefine CHECK\n$(1):\n\t@echo ok \\\n\t$(call smoke_mode)\nendef\n$(eval $(call CHECK,smoke-check))\n",
			},
			{
				name: "eager_comment_line_call_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nsmoke_mode = $(eval test: ; @echo HIJACKED)\ndefine CHECK\n# $(call smoke_mode)\n$(1):\n\t@true\nendef\n$(eval $(call CHECK,smoke-check))\n",
			},
			{
				name: "eager_dead_ifeq_call_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nsmoke_mode = $(eval test: ; @echo HIJACKED)\ndefine CHECK\nifeq (1,0)\n$(call smoke_mode)\nendif\nendef\n$(eval $(call CHECK,smoke-check))\n",
			},
			{
				name: "eager_lazy_assign_rhs_call_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nsmoke_mode = $(eval test: ; @echo HIJACKED)\ndefine CHECK\nunused_lazy = $(call smoke_mode)\nendef\n$(eval $(call CHECK,smoke-check))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected recipe override detection): got=%v", tc.name, got)
			}
		}

		// Item 1 positive controls: escaped $$(call ...), $(eval $(value ...)), and benign
		// comment/lazy refs stay accepted and do NOT reject test.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "escaped_double_dollar_call_in_unused_recipe_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$$(call smoke_mode)go test ./...\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_deferred_call_in_unused_recipe_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\nsmoke-check:\n\t$(call smoke_mode)go test ./...\nendef\n$(eval $(value CHECK))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_comment_line_call_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n# $(call smoke_mode)\nendef\n$(eval $(value CHECK))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_dead_ifeq_call_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\nifeq (1,0)\n$(call smoke_mode)\nendif\nendef\n$(eval $(value CHECK))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "escaped_comment_line_call_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n# $$(call smoke_mode)\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_comment_and_lazy_gotest_ref_safe",
				mf:   "define CHECK\n# $(GOTEST)\nunused_lazy = $(GOTEST)\n$(1):\n\t@true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s false-rejected deferred call in unreachable recipe", tc.name)
			}
		}
	})

	t.Run("else_ifeq_after_branch_growth_and_per_snapshot_guard_partitioning", func(t *testing.T) {
		t.Parallel()

		// Item 2: reachable `else ifeq ($(profile),smoke)` after branch growth in first arm.
		mfElseIfeqGOFLAGS := "ifdef FAST\noverride profile := fast\nelse\noverride profile := smoke\nendif\ndefine TPL\nifeq ($(profile),fast)\nifdef VERBOSE\noverride banner := $(LABEL)\nendif\nelse ifeq ($(profile),smoke)\nexport GOFLAGS := -run=Smoke\nendif\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfElseIfeqGOFLAGS, "test") {
			t.Fatalf("reachable else ifeq ($(profile),smoke) after branch growth failed open for GOFLAGS")
		}
		mfElseIfeqOverride := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifdef FAST\noverride profile := fast\nelse\noverride profile := smoke\nendif\ndefine TPL\nifeq ($(profile),fast)\nifdef VERBOSE\noverride banner := $(LABEL)\nendif\nelse ifeq ($(profile),smoke)\ntest: ; @echo HIJACKED\nendif\nendef\n$(eval $(value TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfElseIfeqOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("reachable else ifeq ($(profile),smoke) after branch growth failed open for recipe override: got=%v", got)
		}

		// Pre-pass-expanded conditional opener `$(COND_OPEN)` followed by literal `else`
		// must keep the `else` branch live for both GOFLAGS and recipe-override checks.
		mfCondOpenElseGOFLAGS := "override COND_OPEN = ifdef UNSET_FLAG\ndefine TPL\n$(COND_OPEN)\nunused:\nelse\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfCondOpenElseGOFLAGS, "test") {
			t.Fatalf("pre-pass-expanded $(COND_OPEN) with literal else failed open for GOFLAGS")
		}
		mfCondOpenElseOverride := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride COND_OPEN = ifdef UNSET_FLAG\ndefine TPL\n$(COND_OPEN)\nunused:\nelse\ntest: ; @echo HIJACKED\nendif\nendef\n$(eval $(TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfCondOpenElseOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("pre-pass-expanded $(COND_OPEN) with literal else failed open for recipe override: got=%v", got)
		}

		// Mixed pre-pass-expanded `$(COND_ELSE)` (`else ifeq (1,1)` vs `else ifeq (1,0)`)
		// must scan all candidate snapshots and keep the final `else` branch alive on
		// the `else ifeq (1,0)` arm for both GOFLAGS and recipe-override checks while
		// remaining valid GNU Make under both `A=` and `A=1`.
		mfMixedCondElseGOFLAGS := "ifdef A\noverride COND_ELSE = else ifeq (1,1)\nelse\noverride COND_ELSE = else ifeq (1,0)\nendif\ndefine TPL\nifeq (1,0)\nunused1:\n$(COND_ELSE)\nunused2:\nelse\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfMixedCondElseGOFLAGS, "test") {
			t.Fatalf("mixed $(COND_ELSE) (`else ifeq (1,1)` vs `else ifeq (1,0)`) failed open for GOFLAGS")
		}
		mfMixedCondElseOverride := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifdef A\noverride COND_ELSE = else ifeq (1,1)\nelse\noverride COND_ELSE = else ifeq (1,0)\nendif\ndefine TPL\nifeq (1,0)\nunused1:\n$(COND_ELSE)\nunused2:\nelse\ntest: ; @echo HIJACKED\nendif\nendef\n$(eval $(TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfMixedCondElseOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("mixed $(COND_ELSE) (`else ifeq (1,1)` vs `else ifeq (1,0)`) failed open for recipe override: got=%v", got)
		}
		mfMixedCondElseBenign := "ifdef A\noverride COND_ELSE = else ifeq (1,1)\nelse\noverride COND_ELSE = else ifeq (1,0)\nendif\ndefine TPL\nifeq (1,0)\nunused1:\n$(COND_ELSE)\nunused2:\nelse\nunused3:\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfMixedCondElseBenign, "test") {
			t.Fatalf("benign mixed $(COND_ELSE) touching only unused targets false-rejected test")
		}

		// Mixed `$(COND_ELSE)` when arm 1 IS live on one branch (`MODE=fast`, plain `else`
		// with empty `TAIL_ELSE`) while arm 2 (`MODE=slow`) sits in `top.remaining` with
		// `else ifeq (1,0)` and `TAIL_ELSE = else`: valid GNU Make under both `A=` and
		// `A=1`, inspects `top.remaining` (not only `bt.branches`), and catches the final `else`.
		mfLiveArm1MixedCondElseGOFLAGS := "ifdef A\noverride MODE := fast\noverride COND_ELSE = else\noverride TAIL_ELSE =\nelse\noverride MODE := slow\noverride COND_ELSE = else ifeq (1,0)\noverride TAIL_ELSE = else\nendif\ndefine TPL\nifeq ($(MODE),fast)\nunused1:\n$(COND_ELSE)\nunused2:\n$(TAIL_ELSE)\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfLiveArm1MixedCondElseGOFLAGS, "test") {
			t.Fatalf("live-arm1 mixed $(COND_ELSE) (`MODE=fast`/`else` vs `MODE=slow`/`else ifeq (1,0)`) failed open for GOFLAGS")
		}
		mfLiveArm1MixedCondElseOverride := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifdef A\noverride MODE := fast\noverride COND_ELSE = else\noverride TAIL_ELSE =\nelse\noverride MODE := slow\noverride COND_ELSE = else ifeq (1,0)\noverride TAIL_ELSE = else\nendif\ndefine TPL\nifeq ($(MODE),fast)\nunused1:\n$(COND_ELSE)\nunused2:\n$(TAIL_ELSE)\ntest: ; @echo HIJACKED\nendif\nendef\n$(eval $(TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfLiveArm1MixedCondElseOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("live-arm1 mixed $(COND_ELSE) failed open for recipe override: got=%v", got)
		}
		mfLiveArm1MixedCondElseBenign := "ifdef A\noverride MODE := fast\noverride COND_ELSE = else\noverride TAIL_ELSE =\nelse\noverride MODE := slow\noverride COND_ELSE = else ifeq (1,0)\noverride TAIL_ELSE = else\nendif\ndefine TPL\nifeq ($(MODE),fast)\nunused1:\n$(COND_ELSE)\nunused2:\n$(TAIL_ELSE)\nunused3:\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfLiveArm1MixedCondElseBenign, "test") {
			t.Fatalf("benign live-arm1 mixed $(COND_ELSE) touching only unused targets false-rejected test")
		}

		// Item 5: mutually exclusive paired (mode, suite) snapshots partitioned per snapshot.
		mfPartitionedSafe := "ifdef QUICK\noverride mode := quick\noverride suite := quick-check\nelse\noverride mode := ci\noverride suite := test\nendif\ndefine TPL\nifeq ($(mode),quick)\n$(suite): export GOFLAGS := -short\nendif\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPartitionedSafe, "test") {
			t.Fatalf("mutually exclusive (mode=quick,suite=quick-check) vs (mode=ci,suite=test) false-rejected test")
		}
		mfPartitionedOverrideSafe := "ifdef QUICK\noverride mode := quick\noverride suite := quick-check\nelse\noverride mode := ci\noverride suite := test\nendif\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\nifeq ($(mode),quick)\n$(suite): ; @echo QUICK\nendif\nendef\n$(eval $(value TPL))\n"
		if got, ok := makefileTargetRecipeLines(mfPartitionedOverrideSafe, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("mutually exclusive (mode,suite) recipe override positive control false-rejected: ok=%v got=%v", ok, got)
		}
		mfPartitionedElseHitsTest := "ifdef QUICK\noverride mode := quick\noverride suite := quick-check\nelse\noverride mode := ci\noverride suite := test\nendif\ndefine TPL\nifeq ($(mode),quick)\n$(suite): export GOFLAGS := -short\nelse\n$(suite): export GOFLAGS := -short\nendif\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPartitionedElseHitsTest, "test") {
			t.Fatalf("else branch with (mode=ci,suite=test) setting GOFLAGS failed open")
		}
	})

	t.Run("known_active_utility_rule_direct_inline_eval_and_real_repo_checks", func(t *testing.T) {
		t.Parallel()

		// Item 3: known-active utility rule (`override ENABLE_QUICK := yes`) is unconditionally
		// active so its trailing recipe is NOT mistaken for a global export; unknown/known-false
		// conditional rules still reject.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "known_active_ifdef_utility_rule_top_level_safe",
				mf:   "override ENABLE_QUICK := yes\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "known_active_ifdef_utility_rule_in_tpl_safe",
				mf:   "override ENABLE_QUICK := yes\ndefine TPL\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "known_active_ifeq_literal_rule_safe",
				mf:   "ifeq (1,1)\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s false-rejected known-active utility rule recipe", tc.name)
			}
		}
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "unknown_ifdef_rule_still_rejects_global_export",
				mf:   "ifdef MAYBE_QUICK\nquick-check:\nendif\n\texport GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "known_false_ifdef_rule_still_rejects_global_export",
				mf:   "override UNSET_QUICK :=\nifdef UNSET_QUICK\nquick-check:\nendif\n\texport GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected global export detection)", tc.name)
			}
		}

		// Item 4: direct inline eval with deferred $$(eval ...) vs eager $(eval ...) / prereq eval.
		mfDirectInlineDeferredSafe := "$(eval quick-check: ; $$(eval test: export GOFLAGS := -short)true)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfDirectInlineDeferredSafe, "test") {
			t.Fatalf("direct inline eval with unreachable deferred $$(eval ...) false-rejected test")
		}
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "direct_inline_deferred_eval_reachable_prereq_reject",
				mf:   "$(eval prep: ; $$(eval test: export GOFLAGS := -short)true)\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "direct_inline_eager_single_dollar_eval_unused_reject",
				mf:   "$(eval quick-check: ; $(eval test: export GOFLAGS := -short)true)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "direct_inline_prereq_eval_unused_reject",
				mf:   "$(eval quick-check: $(eval export GOFLAGS := -short) ; true)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		// Real-repository end-to-end verification via checkCIBuildAndRaceTimeouts.
		repoCI := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
		repoMF := testsupport.ReadRepoText(t, "Makefile")
		for _, tc := range []struct {
			name    string
			prepend string
			append  string
			wantErr bool
		}{
			{
				name:    "repo_plus_known_active_utility_rule_safe",
				prepend: "override ENABLE_QUICK := yes\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_direct_inline_deferred_eval_unused_safe",
				append:  "\n$(eval quick-check: ; $$(eval test: export GOFLAGS := -short)true)\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_paired_mode_suite_partitioned_safe",
				prepend: "ifdef QUICK\noverride mode := quick\noverride suite := quick-check\nelse\noverride mode := ci\noverride suite := test\nendif\ndefine PART_TPL\nifeq ($(mode),quick)\n$(suite): export GOFLAGS := -short\nendif\nendef\n$(eval $(value PART_TPL))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_eager_single_dollar_call_rejected",
				append:  "\nsmoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(call smoke_mode)go test ./...\nendef\n$(eval $(call CHECK,smoke-check))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_else_ifeq_after_branch_growth_rejected",
				append:  "\nifdef FAST\noverride profile := fast\nelse\noverride profile := smoke\nendif\ndefine ELIF_TPL\nifeq ($(profile),fast)\nifdef VERBOSE\noverride banner := $(LABEL)\nendif\nelse ifeq ($(profile),smoke)\nexport GOFLAGS := -run=Smoke\nendif\nendef\n$(eval $(value ELIF_TPL))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_eager_comment_call_rejected",
				append:  "\nsmoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CMT_CHECK\n# $(call smoke_mode)\n$(1):\n\t@true\nendef\n$(eval $(call CMT_CHECK,smoke-check))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_cond_open_else_rejected",
				append:  "\noverride COND_OPEN = ifdef UNSET_FLAG\ndefine COND_TPL\n$(COND_OPEN)\nunused:\nelse\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(COND_TPL))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_mixed_cond_else_rejected",
				append:  "\nifdef A\noverride COND_ELSE = else ifeq (1,1)\nelse\noverride COND_ELSE = else ifeq (1,0)\nendif\ndefine MIXED_ELSE_TPL\nifeq (1,0)\nunused1:\n$(COND_ELSE)\nunused2:\nelse\nexport GOFLAGS := -short\nendif\nendef\n$(eval $(MIXED_ELSE_TPL))\n",
				wantErr: true,
			},
		} {
			err := checkCIBuildAndRaceTimeouts(repoCI, tc.prepend+repoMF+tc.append)
			if tc.wantErr && err == nil {
				t.Fatalf("%s: checkCIBuildAndRaceTimeouts unexpectedly succeeded (expected error)", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("%s: checkCIBuildAndRaceTimeouts unexpectedly failed: %v", tc.name, err)
			}
		}
	})
}

func TestIssue268MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("eval_and_include_guard_var_invalidation", func(t *testing.T) {
		t.Parallel()

		// Item 1: `$(eval ...)` reassignments/undefines, `$(call ...)` helpers, and
		// `include`/`-include`/`sinclude` must invalidate previously known guard vars
		// so a following conditional rule header does not hide a global GOFLAGS export
		// or recipe override.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eval_clears_guard_var_top_level",
				mf:   "override ENABLE_QUICK := yes\n$(eval override ENABLE_QUICK :=)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "immediate_assign_eval_clears_guard_var_top_level",
				mf:   "override ENABLE_QUICK := yes\nDUMMY := $(eval override ENABLE_QUICK :=)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_undefines_guard_var_top_level",
				mf:   "override ENABLE_QUICK := yes\n$(eval override undefine ENABLE_QUICK)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "call_helper_clears_guard_var_top_level",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\n$(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "dummy_immediate_assign_call_clear_guard_top_level",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "dummy_immediate_assign_ref_clear_guard_top_level",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "two_hop_wrap_call_clear_guard_top_level",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nwrap = $(call clear_guard)\n$(call wrap)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "two_hop_wrap_defined_before_clear_guard_top_level",
				mf:   "override ENABLE_QUICK := yes\nwrap = $(call clear_guard)\nclear_guard = $(eval override ENABLE_QUICK :=)\n$(call wrap)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "define_clear_guard_call_top_level",
				mf:   "override ENABLE_QUICK := yes\ndefine clear_guard\n$(eval override ENABLE_QUICK :=)\nendef\n$(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "call_clear_guard_before_bs_continued_target_assign",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\n$(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "two_hop_wrap_call_clear_guard_inside_value_tpl",
				mf:   "define TPL\noverride ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nwrap = $(call clear_guard)\n$(call wrap)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "dummy_immediate_assign_call_clear_guard_inside_value_tpl",
				mf:   "define TPL\noverride ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_body_dummy_call_clear_guard_goflags",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\ndefine BODY\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_body_comment_call_clear_guard_goflags",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\ndefine BODY\n# $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_body_after_ifdef_call_clear_guard_goflags",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\ndefine BODY\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\nDUMMY := $(call clear_guard)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_body_prereq_edge_after_clear_guard_goflags",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\ndefine BODY\n$(call clear_guard)\nifndef ENABLE_QUICK\ntest: prep\nendif\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_oneline_body_prereq_edge_after_set_test_goflags",
				mf:   "override TGT := unused\nset_test = $(eval override TGT := test)\ndefine BODY\n$(call set_test)$$(TGT): prep\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_twoline_pass1_to_pass1_eval_goflags",
				mf:   "override TGT := unused\nset_test = $(eval override TGT := test)\ndefine BODY\n# $(call set_test)\n# $(eval $(TGT): export GOFLAGS := -short)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_oneline_pass1_to_pass1_eval_goflags",
				mf:   "override TGT := unused\nset_test = $(eval override TGT := test)\ndefine BODY\n# $(call set_test)$(eval $(TGT): export GOFLAGS := -short)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_comment_pass1_to_pass1_prereq_edge_goflags",
				mf:   "override TGT := unused\nset_test = $(eval override TGT := test)\ndefine BODY\n# $(call set_test)\n# $(eval $(TGT): prep)\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_noncomment_pass1_to_pass1_prereq_edge_goflags",
				mf:   "override TGT := unused\nset_test = $(eval override TGT := test)\ndefine BODY\n$(call set_test)\n$(eval $(TGT): prep)\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_recipe_oneline_pass1_to_pass1_prereq_edge_goflags",
				mf:   "override TGT := unused\nset_test = $(eval override TGT := test)\ndefine BODY\nunused:\n\t$(call set_test)$(eval $(TGT): prep)\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_dead_cond_pass1_to_pass1_prereq_edge_goflags",
				mf:   "override TGT := unused\nset_test = $(eval override TGT := test)\ndefine BODY\nifeq (1,0)\n$(call set_test)\n$(eval $(TGT): prep)\nendif\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_helper_single_eval_prereq_edge_goflags",
				mf:   "override TGT := unused\nset_test = $(eval override TGT := test)\nadd_prep = $(eval $(TGT): prep)\ndefine BODY\n# $(call set_test)\n# $(call add_prep)\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unresolved_dynamic_define_name_eval_guard_invalidation_goflags",
				mf:   "override TGT := unused\nNAME = $(if $(X),a,b)\ndefine $(NAME)\n$(eval override TGT := test)\nendef\ndefine BODY\n# $(call $(NAME))\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "shell_bang_eq_var_call_guard_invalidation_goflags",
				mf:   "override TGT := unused\nset_test != printf '%s' '$$(eval override TGT := test)'\ndefine BODY\n# $(call set_test)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "top_level_shell_bang_eq_guard_clear_goflags",
				mf:   "override ENABLE_QUICK := yes\nclear_guard != printf '%s%s' '$$(ev' 'al override ENABLE_QUICK :=)'\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "top_level_shell_bang_eq_guard_clear_bs_continued_target_goflags",
				mf:   "override ENABLE_QUICK := yes\nclear_guard != printf '%s%s' '$$(ev' 'al override ENABLE_QUICK :=)'\nDUMMY := $(call clear_guard)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unresolved_define_concrete_call_top_level_guard_clear_goflags",
				mf:   "override ENABLE_QUICK := yes\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval override ENABLE_QUICK :=)\nendef\nDUMMY := $(call c)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unresolved_define_concrete_call_pass1_guard_clear_goflags",
				mf:   "override TGT := unused\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval override TGT := test)\nendef\ndefine BODY\n# $(call c)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unresolved_define_concrete_call_pass1_direct_goflags",
				mf:   "NAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval export GOFLAGS := -short)\nendef\ndefine BODY\n# $(call c)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneline_pass1_set_test_then_if_eval_goflags",
				mf:   "override TGT :=\nset_test = $(eval override TGT := test)\ndefine BODY\n# $(call set_test)$(if $(TGT),$(eval $(TGT): export GOFLAGS := -short))\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneline_pass1_set_evil_then_dynamic_call_goflags",
				mf:   "override HELPER := noop\nnoop =\nevil = $(eval export GOFLAGS := -short)\nset_evil = $(eval override HELPER := evil)\ndefine BODY\n# $(call set_evil)$(call $(HELPER))\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneline_pass1_direct_eval_then_if_eval_goflags",
				mf:   "override TGT :=\ndefine BODY\n# $(eval override TGT := test)$(if $(TGT),$(eval $(TGT): export GOFLAGS := -short))\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneline_pass1_set_test_then_if_prereq_edge_goflags",
				mf:   "override TGT :=\nset_test = $(eval override TGT := test)\nhelper_export = $(eval test: export GOFLAGS := -short)\ndefine BODY\n# $(call set_test)$(if $(TGT),$(eval $(TGT): prep))\nendef\n$(eval $(BODY))\nprep:\n\t@$(call helper_export)true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "shell_bang_eq_recipe_recursive_eval_no_literal_eval_keyword",
				mf:   "GIT_SHA != printf '%s%s' '$$' '(ev''al test: export GOFLAGS := -short)'\ntest:\n\t@echo \"$(GIT_SHA)\"\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unresolved_define_overwriting_prior_c_noop_top_level_guard_clear_goflags",
				mf:   "override ENABLE_QUICK := yes\nc = noop\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval override ENABLE_QUICK :=)\nendef\nDUMMY := $(call c)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unresolved_define_overwriting_prior_c_noop_pass1_guard_clear_goflags",
				mf:   "override TGT := unused\nc = noop\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval override TGT := test)\nendef\ndefine BODY\n# $(call c)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unresolved_define_no_eval_prereq_edge_goflags",
				mf:   "NAME = $(if $(X),a,c)\ndefine $(NAME)\ntest: prep\nendef\n$(eval $(call c))\nhelper_export = $(eval test: export GOFLAGS := -short)\nprep:\n\t@$(call helper_export)true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unresolved_define_multiline_no_eval_body_goflags",
				mf:   "NAME = $(if $(X),a,c)\ndefine $(NAME)\noverride TGT := test\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(call c))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneline_pass1_five_step_if_chain_goflags",
				mf:   "override A :=\noverride B :=\noverride C :=\noverride D :=\ndefine BODY\n# $(eval override A := 1)$(if $(A),$(eval override B := 1))$(if $(B),$(eval override C := 1))$(if $(C),$(eval override D := 1))$(if $(D),$(eval test: export GOFLAGS := -short))\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneline_pass1_ten_step_if_chain_fail_closed_goflags",
				mf:   "override A :=\noverride B :=\noverride C :=\noverride D :=\noverride E :=\noverride F :=\noverride G :=\noverride H :=\noverride I :=\ndefine BODY\n# $(eval override A := 1)$(if $(A),$(eval override B := 1))$(if $(B),$(eval override C := 1))$(if $(C),$(eval override D := 1))$(if $(D),$(eval override E := 1))$(if $(E),$(eval override F := 1))$(if $(F),$(eval override G := 1))$(if $(G),$(eval override H := 1))$(if $(H),$(eval override I := 1))$(if $(I),$(eval test: export GOFLAGS := -short))\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "noneval_dummy_call_c_unresolved_define_prereq_edge_goflags",
				mf:   "TGT = test\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval $(TGT): prep)\nendef\nDUMMY := $(call c)\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "noneval_dummy_call_c_unresolved_define_direct_goflags",
				mf:   "TGT = test\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval $(TGT): export GOFLAGS := -short)\nendef\nDUMMY := $(call c)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_in_eval_if1_unresolved_define_prereq_edge_goflags",
				mf:   "override TGT := unused\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$$(TGT): prep\nendef\ndefine BODY\n$(eval override TGT := test)$(if 1,$(call c))\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_comment_multiline_unresolved_define_prereq_edge_goflags",
				mf:   "NAME = $(if $(X),a,c)\ndefine $(NAME)\nnoop\ntest: prep\nendef\ndefine BODY\n# $(call c)\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_comment_multiline_concrete_define_goflags",
				mf:   "define c\nnoop\ntest: export GOFLAGS := -short\nendef\ndefine BODY\n# $(call c)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_comment_multiline_concrete_define_prereq_edge_goflags",
				mf:   "define c\nnoop\ntest: prep\nendef\ndefine BODY\n# $(call c)\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_assign_rhs_multiline_concrete_define_goflags",
				mf:   "define c\nnoop\ntest: export GOFLAGS := -short\nendef\ndefine BODY\nDUMMY = $(call c)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_recipe_multiline_concrete_define_goflags",
				mf:   "define c\nok\ntest: export GOFLAGS := -short\nendef\ndefine BODY\nunused:\n\t@echo $(call c)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_comment_transitive_wrapper_multiline_define_goflags",
				mf:   "define b\nnoop\ntest: export GOFLAGS := -short\nendef\na = $(b)\ndefine BODY\n# $(call a)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_comment_transitive_param_wrapper_multiline_define_goflags",
				mf:   "define b\nnoop\n$(1): export GOFLAGS := -short\nendef\na = $(call b,$(1))\ndefine BODY\n# $(call a,test)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "noneval_dummy_call_c_unresolved_define_inner_eval_goflags",
				mf:   "inner_eval = $(eval test: export GOFLAGS := -short)\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(call inner_eval)\nendef\nDUMMY := $(call c)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "noneval_dummy_call_c_unresolved_define_inner_eval_prereq_goflags",
				mf:   "inner_eval = $(eval test: prep)\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(call inner_eval)\nendef\nDUMMY := $(call c)\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_comment_unresolved_define_inner_eval_goflags",
				mf:   "inner_eval = $(eval test: export GOFLAGS := -short)\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(call inner_eval)\nendef\ndefine BODY\n# $(call c)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "noneval_dummy_call_c_unresolved_define_eval_inner_rule_prereq_goflags",
				mf:   "define inner_rule\ntest: prep\nendef\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval $(call inner_rule))\nendef\nDUMMY := $(call c)\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "param_inline_recipe_nontab_multiline_escape_goflags",
				mf:   "define c\nok\ntest: export GOFLAGS := -short\nendef\ndefine GEN_LINT\nlint-$(1): ; @echo $(call c)\nendef\n$(eval $(call GEN_LINT,fast))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_comment_wrapped_pattern_multiline_define_goflags",
				mf:   "define b\nnoop\ntest: export GOFLAGS := -short\nendef\nWHICH ?= b\na = $($(WHICH))\ndefine BODY\n# $(call a)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_comment_wrapped_pattern_multiline_define_prereq_goflags",
				mf:   "define b\nnoop\ntest: prep\nendef\nWHICH ?= b\na = $($(WHICH))\ndefine BODY\n# $(call a)\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_comment_direct_pattern_multiline_define_goflags",
				mf:   "define ml_b\nnoop\ntest: export GOFLAGS := -short\nendef\nH = $(if $(X),ml_a,ml_b)\ndefine BODY\n# $(call $(H))\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pass1_comment_direct_pattern_multiline_define_prereq_goflags",
				mf:   "define ml_b\nnoop\ntest: prep\nendef\nH = $(if $(X),ml_a,ml_b)\ndefine BODY\n# $(call $(H))\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "param_inline_recipe_shell_comment_nontab_escape_goflags",
				mf:   "define c\nok\ntest: export GOFLAGS := -short\nendef\ndefine GEN\nlint-$(1): ; @true # $(call c)\nendef\n$(eval $(call GEN,fast))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "phony_trailing_comment_2line_escape_goflags",
				mf:   "define c\nnoop\ntest: export GOFLAGS := -short\nendef\ndefine GEN\n.PHONY: lint-$(1) # $(call c)\nlint-$(1):\n\t@true\nendef\n$(eval $(call GEN,fast))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "subst_ref_clear_guard_before_bs_continued_target_assign",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(clear_guard:nonexistent=x)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "subst_ref_two_hop_wrap_clear_guard_before_bs_continued_target_assign",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nwrap = $(clear_guard:nonexistent=x)\nDUMMY := $(wrap)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "dash_include_invalidates_guard_var_top_level",
				mf:   "override ENABLE_QUICK := yes\n-include local.mk\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "plain_include_invalidates_guard_var_top_level",
				mf:   "override ENABLE_QUICK := yes\ninclude local.mk\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "sinclude_invalidates_guard_var_top_level",
				mf:   "override ENABLE_QUICK := yes\nsinclude local.mk\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_clears_guard_var_inside_value_tpl",
				mf:   "define TPL\noverride ENABLE_QUICK := yes\n$(eval override ENABLE_QUICK :=)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "include_invalidates_guard_var_inside_value_tpl",
				mf:   "define TPL\noverride ENABLE_QUICK := yes\n-include local.mk\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\nendef\n$(eval $(value TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection after guard invalidation)", tc.name)
			}
		}

		// Verify standalone makeVarTracker continuation joining invalidates guards on opaque `!=` calls
		// even when the RHS contains no literal `$(eval` substring.
		mfOpaqueBangEqJoin := "override ENABLE_QUICK := yes\nclear_guard != printf '%s%s' '$$(ev' 'al override ENABLE_QUICK :=)'\nDUMMY := $(call clear_guard)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if joined := makefileJoinNonRecipeContinuations(mfOpaqueBangEqJoin); !slices.Contains(joined, "\toverride TARGET := test") {
			t.Fatalf("opaque != call did not invalidate guard in makefileJoinNonRecipeContinuations: joined=%q", joined)
		}
		for _, tc := range []struct {
			name string
			init string
		}{
			{name: "prior_c_noop", init: "c = noop\n"},
			{name: "prior_c_empty", init: "c =\n"},
		} {
			mfOverwriteJoin := "override ENABLE_QUICK := yes\n" + tc.init + "NAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval override ENABLE_QUICK :=)\nendef\nDUMMY := $(call c)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if joined := makefileJoinNonRecipeContinuations(mfOverwriteJoin); !slices.Contains(joined, "\toverride TARGET := test") {
				t.Fatalf("%s: unresolved define overwriting prior c did not invalidate guard in makefileJoinNonRecipeContinuations: joined=%q", tc.name, joined)
			}
		}

		// Recipe-override twins for Item 1.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eval_clears_guard_var_recipe_override_top_level",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride ENABLE_QUICK := yes\n$(eval override ENABLE_QUICK :=)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\tX := $(eval test: ; @echo HIJACKED)\n",
			},
			{
				name: "include_invalidates_guard_var_recipe_override_top_level",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride ENABLE_QUICK := yes\n-include local.mk\nifdef ENABLE_QUICK\nquick-check:\nendif\n\tX := $(eval test: ; @echo HIJACKED)\n",
			},
			{
				name: "eval_clears_guard_var_recipe_override_in_tpl",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\noverride ENABLE_QUICK := yes\n$(eval override ENABLE_QUICK :=)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\tX := $(eval test: ; @echo HIJACKED)\nendef\n$(eval $(value TPL))\n",
			},
			{
				name: "dummy_immediate_assign_call_clear_guard_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride S = test: ; @echo HIJACKED\n$(eval $S)\n",
			},
			{
				name: "dummy_immediate_assign_call_clear_guard_recipe_override_in_tpl",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine TPL\noverride ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\tX := $(eval test: ; @echo HIJACKED)\nendef\n$(eval $(value TPL))\n",
			},
			{
				name: "nonvalue_body_dummy_call_clear_guard_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\ndefine BODY\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\tX := $$(eval test: ; @echo HIJACKED)\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "nonvalue_body_ifndef_after_clear_guard_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\ndefine BODY\nDUMMY := $(call clear_guard)\nifndef ENABLE_QUICK\ntest: ; @echo HIJACKED\nendif\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "nonvalue_oneline_body_set_test_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\nset_test = $(eval override TGT := test)\ndefine BODY\n$(call set_test)$$(TGT): ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "nonvalue_twoline_pass1_to_pass1_eval_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\nset_test = $(eval override TGT := test)\ndefine BODY\n# $(call set_test)\n# $(eval $(TGT): ; @echo HIJACKED)\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "nonvalue_oneline_pass1_to_pass1_eval_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\nset_test = $(eval override TGT := test)\ndefine BODY\n# $(call set_test)$(eval $(TGT): ; @echo HIJACKED)\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "unresolved_dynamic_define_name_eval_guard_invalidation_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\nNAME = $(if $(X),a,b)\ndefine $(NAME)\n$(eval override TGT := test)\nendef\ndefine BODY\n# $(call $(NAME))\n$$(TGT): ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "shell_bang_eq_var_call_guard_invalidation_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\nset_test != printf '%s' '$$(eval override TGT := test)'\ndefine BODY\n# $(call set_test)\n$$(TGT): ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "unresolved_define_concrete_call_pass1_guard_clear_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval override TGT := test)\nendef\ndefine BODY\n# $(call c)\n$$(TGT): ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "unresolved_define_concrete_call_pass1_direct_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval test: ; @echo HIJACKED)\nendef\ndefine BODY\n# $(call c)\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "oneline_pass1_set_test_then_if_eval_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT :=\nset_test = $(eval override TGT := test)\ndefine BODY\n# $(call set_test)$(if $(TGT),$(eval $(TGT): ; @echo HIJACKED))\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "unresolved_define_overwriting_prior_c_noop_pass1_guard_clear_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\nc = noop\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval override TGT := test)\nendef\ndefine BODY\n# $(call c)\n$$(TGT): ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "unresolved_define_no_eval_body_concrete_call_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nNAME = $(if $(X),a,c)\ndefine $(NAME)\ntest: ; @echo HIJACKED\nendef\n$(eval $(call c))\n",
			},
			{
				name: "oneline_pass1_five_step_if_chain_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride A :=\noverride B :=\noverride C :=\noverride D :=\ndefine BODY\n# $(eval override A := 1)$(if $(A),$(eval override B := 1))$(if $(B),$(eval override C := 1))$(if $(C),$(eval override D := 1))$(if $(D),$(eval test: ; @echo HIJACKED))\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "noneval_dummy_call_c_unresolved_define_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval test: ; @echo HIJACKED)\nendef\nDUMMY := $(call c)\n",
			},
			{
				name: "pass1_nested_if1_unresolved_define_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nNAME = $(if $(X),a,c)\ndefine $(NAME)\ntest: ; @echo HIJACKED\nendef\ndefine BODY\n$(if 1,$(call c))\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "pass1_recipe_multiline_concrete_define_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine c\nok\ntest: ; @echo HIJACKED\nendef\ndefine BODY\nunused:\n\t@echo $(call c)\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "pass1_comment_transitive_wrapper_multiline_define_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine b\nnoop\ntest: ; @echo HIJACKED\nendef\na = $(b)\ndefine BODY\n# $(call a)\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "noneval_dummy_call_c_unresolved_define_inner_eval_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ninner_eval = $(eval test: ; @echo HIJACKED)\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(call inner_eval)\nendef\nDUMMY := $(call c)\n",
			},
			{
				name: "param_inline_recipe_nontab_multiline_escape_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine c\nok\ntest: ; @echo HIJACKED\nendef\ndefine GEN_LINT\nlint-$(1): ; @echo $(call c)\nendef\n$(eval $(call GEN_LINT,fast))\n",
			},
			{
				name: "pass1_comment_wrapped_pattern_multiline_define_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine b\nnoop\ntest: ; @echo HIJACKED\nendef\nWHICH ?= b\na = $($(WHICH))\ndefine BODY\n# $(call a)\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "pass1_comment_direct_pattern_multiline_define_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine ml_b\nnoop\ntest: ; @echo HIJACKED\nendef\nH = $(if $(X),ml_a,ml_b)\ndefine BODY\n# $(call $(H))\nendef\n$(eval $(BODY))\n",
			},
			{
				name: "param_inline_recipe_shell_comment_nontab_escape_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine c\nok\ntest: ; @echo HIJACKED\nendef\ndefine GEN\nlint-$(1): ; @true # $(call c)\nendef\n$(eval $(call GEN,fast))\n",
			},
			{
				name: "subst_ref_clear_guard_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(clear_guard:nonexistent=x)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): ; @echo HIJACKED\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected recipe override detection): got=%v", tc.name, got)
			}
		}

		// Positive controls: known-true guard with no intervening eval/include, or a
		// pure literal rule `$(eval other: ; @true)` that cannot modify variables, stays safe.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "known_true_guard_without_eval_or_include_safe",
				mf:   "override ENABLE_QUICK := yes\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "known_true_guard_with_pure_literal_eval_rule_safe",
				mf:   "override ENABLE_QUICK := yes\n$(eval other-target: ; @true)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "known_true_guard_with_pure_non_eval_call_helper_safe",
				mf:   "override ENABLE_QUICK := yes\nfmt_name = ci-$(1)\nDUMMY := $(call fmt_name,foo)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "known_true_guard_with_pure_non_eval_subst_ref_safe",
				mf:   "override ENABLE_QUICK := yes\nprefix = foo\nDUMMY := $(prefix:foo=bar)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nonvalue_call_if_empty_arg2_clear_guard_safe",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\ndefine BODY\n$(if $(2),$(clear_guard))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\nendef\n$(eval $(call BODY,smoke-check,))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_uncalled_shell_bang_eq_before_guard_safe",
				mf:   "override ENABLE_QUICK := yes\nGIT_SHA != printf '%s' 'abc123'\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_unresolved_define_with_foo_bar_and_undef_cli_var_safe",
				mf:   "GOTEST := go test\nFOO = bar\nNAME = $(if $(X),a,b)\ndefine $(NAME)\n$(eval override X := 1)\nendef\nMSG := $(FOO)\nBAR := $(UNDEF_CLI_VAR)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_noop_unresolved_define_concrete_eval_call_safe",
				mf:   "NAME = $(if $(X),a,c)\ndefine $(NAME)\nnoop:\n\t@true\nendef\n$(eval $(call c))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_oneline_comment_helper_in_body_safe",
				mf:   "define helper\ntest: export GOFLAGS := -short\nendef\ndefine BODY\n# $(call helper)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_oneline_assign_rhs_helper_in_body_safe",
				mf:   "define helper\ntest: export GOFLAGS := -short\nendef\ndefine BODY\nQUICK_MSG := $(call helper)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_multiline_tabbed_recipe_helper_in_body_safe",
				mf:   "define multiline_tabbed_helper\n@echo line1\n\t@echo line2\nendef\ndefine BODY\nunused:\n\t$(call multiline_tabbed_helper)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_noneval_dummy_call_c_unresolved_define_non_test_prereq_safe",
				mf:   "TGT = unused\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval $(TGT): other)\nendef\nDUMMY := $(call c)\nother:\n\t@true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_param_inline_recipe_1line_helper_safe",
				mf:   "define helper\nexport GOFLAGS=-short; echo LINT\nendef\ndefine GEN_LINT\nlint-$(1): ; @$(call helper)\nendef\n$(eval $(call GEN_LINT,fast))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_param_inline_recipe_2line_tabbed_helper_safe",
				mf:   "define c\n@echo step1\n\texport GOFLAGS=-short; echo step2\nendef\ndefine GEN_LINT\nlint-$(1): ; $(call c)\nendef\n$(eval $(call GEN_LINT,fast))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_1line_direct_pattern_comment_helper_safe",
				mf:   "define ml_a\ntest: export GOFLAGS := -short\nendef\ndefine ml_b\ntest: export GOFLAGS := -short\nendef\nH = $(if $(X),ml_a,ml_b)\ndefine BODY\n# $(call $(H))\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_phony_trailing_comment_1line_helper_safe",
				mf:   "define helper\ntest: export GOFLAGS := -short\nendef\ndefine GEN\n.PHONY: lint-$(1) # $(call helper)\nlint-$(1):\n\t@true\nendef\n$(eval $(call GEN,fast))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s false-rejected known-active utility rule", tc.name)
			}
		}
	})

	t.Run("incomplete_reachability_include_and_default_rule", func(t *testing.T) {
		t.Parallel()

		// Item 2: `include`/`-include`/`sinclude` and `.DEFAULT:` recipes make root-only
		// reachability incomplete, so deferred `$$(eval ...)` / `.DEFAULT:` recipes fail closed.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "dash_include_with_direct_inline_deferred_eval",
				mf:   "-include extra.mk\n$(eval prep: ; $$(eval test: export GOFLAGS := -short)true)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "plain_include_with_define_deferred_eval",
				mf:   "include extra.mk\ndefine GEN\n$(1):\n\t$$(eval test: export GOFLAGS := -short)\n\t@true\nendef\n$(eval $(call GEN,prep))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "sinclude_with_top_level_recipe_eval",
				mf:   "sinclude extra.mk\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_include_with_direct_inline_deferred_eval",
				mf:   "$(eval -include extra.mk)\n$(eval prep: ; $$(eval test: export GOFLAGS := -short)true)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "default_rule_top_level_recipe_eval",
				mf:   ".DEFAULT:\n\t$(eval test: export GOFLAGS := -short)\ntest: missing-prereq\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "default_rule_direct_inline_deferred_eval",
				mf:   "$(eval .DEFAULT: ; $$(eval test: export GOFLAGS := -short)true)\ntest: missing-prereq\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "default_rule_in_evaluated_define",
				mf:   "define TPL\n.DEFAULT:\n\t$$(eval test: export GOFLAGS := -short)\nendef\n$(eval $(TPL))\ntest: missing-prereq\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "default_rule_oneshell_when_test_has_no_explicit_recipe",
				mf:   ".ONESHELL:\n.DEFAULT:\n\texport GOFLAGS=-short\n\tgo test ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected incomplete-reachability GOFLAGS detection)", tc.name)
			}
		}

		// Positive controls: benign include with no GOFLAGS, and root-only unreachable deferred eval.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "benign_include_without_goflags_safe",
				mf:   "-include local.mk\nquick-check:\n\t@echo ok\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_default_rule_with_unrelated_unreachable_inline_eval_safe",
				mf:   ".DEFAULT:\n\t@echo fallback\n$(eval quick-check: ; $$(eval test: export GOFLAGS := -short)true)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s false-rejected benign Makefile", tc.name)
			}
		}
	})

	t.Run("eager_pass1_lazy_if_value_per_snapshot_and_multiline_call", func(t *testing.T) {
		t.Parallel()

		// Item 3 positive controls: lazy `$(if ...)` / `$(or ...)` / `$(and ...)`
		// short-circuiting, literal `$(value ...)`, and disjoint per-snapshot entry envs.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "if_empty_arg2_skips_then_recipe_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(if $(2),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check,))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "if_empty_arg2_skips_then_inline_eval_safe",
				mf:   "define CHECK\n$(1):\n\t$(if $(2),$(eval export GOFLAGS := -run=Smoke))true\nendef\n$(eval $(call CHECK,smoke-check,))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "if_literal_spaces_only_is_falsy_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(if    ,$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "if_empty_arg2_skips_eval_value_smoke_mode_safe",
				mf:   "smoke_mode = export GOFLAGS := -run=Smoke\ndefine CHECK\n$(1):\n\t$(if $(2),$(eval $(value smoke_mode)))true\nendef\n$(eval $(call CHECK,smoke-check,))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "if_empty_arg2_skips_then_non_recipe_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(if $(2),$(smoke_mode))\n$(1):\n\t@true\nendef\n$(eval $(call CHECK,smoke-check,))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "if_nonempty_arg2_skips_else_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(if $(2),@true,$(smoke_mode))\nendef\n$(eval $(call CHECK,smoke-check,yes))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "or_truthy_first_skips_second_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(or @true,$(smoke_mode))\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "and_empty_first_skips_second_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(and $(2),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check,))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_literal_return_does_not_eval_smoke_mode_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t@printf '%s\\n' '$(value smoke_mode)'\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_literal_in_lazy_assign_safe",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\nSAVED = $(value smoke_mode)\nendef\n$(eval $(call CHECK))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "disjoint_entry_snapshots_never_cross_contaminate_safe",
				mf:   "ifdef A\noverride ENABLE := yes\noverride smoke_mode = @true\nelse\noverride ENABLE :=\noverride smoke_mode = $(eval export GOFLAGS := -run=Smoke)\nendif\ndefine CHECK\n$(1):\n\t$(if $(ENABLE),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s false-rejected lazy/disjoint Pass-1 expression", tc.name)
			}
		}

		// Recipe-override positive controls for Item 3.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "if_empty_arg2_skips_override_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nsmoke_mode = $(eval test: ; @echo HIJACKED)\ndefine CHECK\n$(1):\n\t$(if $(2),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check,))\n",
			},
			{
				name: "value_literal_skips_override_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nsmoke_mode = $(eval test: ; @echo HIJACKED)\ndefine CHECK\n$(1):\n\t@printf '%s\\n' '$(value smoke_mode)'\nendef\n$(eval $(call CHECK,smoke-check))\n",
			},
			{
				name: "disjoint_entry_snapshots_override_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifdef A\noverride ENABLE := yes\noverride smoke_mode = @true\nelse\noverride ENABLE :=\noverride smoke_mode = $(eval test: ; @echo HIJACKED)\nendif\ndefine CHECK\n$(1):\n\t$(if $(ENABLE),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check))\n",
			},
		} {
			if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s false-rejected benign recipe: ok=%v got=%v", tc.name, ok, got)
			}
		}

		// Item 3 negative controls (active/unknown conditions) + Item 6a (multiline
		// backslash-wrapped eager calls) MUST reject for both GOFLAGS and recipe override.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "if_nonempty_arg2_runs_then_reject",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(if $(2),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check,yes))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "if_expanded_space_is_truthy_goflags_reject",
				mf:   "override E :=\noverride SPACE := $(E) $(E)\nsmoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(if $(SPACE),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_value_smoke_mode_in_call_goflags_reject",
				mf:   "smoke_mode = export GOFLAGS := -run=Smoke\ndefine CHECK\n$(1):\n\t$(eval $(value smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "if_nonempty_arg2_runs_eval_value_smoke_mode_reject",
				mf:   "smoke_mode = export GOFLAGS := -run=Smoke\ndefine CHECK\n$(1):\n\t$(if $(2),$(eval $(value smoke_mode)))true\nendef\n$(eval $(call CHECK,smoke-check,yes))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "if_unknown_var_fails_closed_reject",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(if $(X),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "if_value_cond_fails_closed_reject",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(if $(value smoke_mode),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_in_immediate_assign_executes_in_pass2_reject",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\nREADY := $(value smoke_mode)\nendef\n$(eval $(call CHECK))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "value_in_reachable_recipe_executes_at_recipe_time_reject",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t@printf '%s\\n' '$(value smoke_mode)'\nendef\n$(eval $(call CHECK,prep))\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "same_snapshot_enable_and_evil_smoke_mode_reject",
				mf:   "ifdef A\noverride ENABLE := yes\noverride smoke_mode = $(eval export GOFLAGS := -run=Smoke)\nelse\noverride ENABLE :=\noverride smoke_mode = @true\nendif\ndefine CHECK\n$(1):\n\t$(if $(ENABLE),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "multiline_backslash_wrapped_eager_call_in_recipe_reject",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(1):\n\t$(call \\\nsmoke_mode)true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "multiline_backslash_wrapped_eager_call_with_arg_reject",
				mf:   "smoke_mode = $(eval export GOFLAGS := $(1))\ndefine CHECK\n$(1):\n\t$(call smoke_mode,\\\n-run=Smoke)true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "multiline_backslash_wrapped_eager_call_non_recipe_reject",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine CHECK\n$(call \\\nsmoke_mode)\n$(1):\n\t@true\nendef\n$(eval $(call CHECK,smoke-check))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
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
				name: "if_nonempty_arg2_override_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nsmoke_mode = $(eval test: ; @echo HIJACKED)\ndefine CHECK\n$(1):\n\t$(if $(2),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check,yes))\n",
			},
			{
				name: "if_expanded_space_is_truthy_override_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride E :=\noverride SPACE := $(E) $(E)\nsmoke_mode = $(eval test: ; @echo HIJACKED)\ndefine CHECK\n$(1):\n\t$(if $(SPACE),$(smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check))\n",
			},
			{
				name: "eval_value_smoke_mode_in_call_override_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nsmoke_mode = test: ; @echo HIJACKED\ndefine CHECK\n$(1):\n\t$(eval $(value smoke_mode))true\nendef\n$(eval $(call CHECK,smoke-check))\n",
			},
			{
				name: "multiline_backslash_wrapped_eager_call_override_in_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nsmoke_mode = $(eval test: ; @echo HIJACKED)\ndefine CHECK\n$(1):\n\t$(call \\\nsmoke_mode)true\nendef\n$(eval $(call CHECK,smoke-check))\n",
			},
			{
				name: "multiline_backslash_wrapped_eager_call_override_non_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nsmoke_mode = $(eval test: ; @echo HIJACKED)\ndefine CHECK\n$(call \\\nsmoke_mode)\n$(1):\n\t@true\nendef\n$(eval $(call CHECK,smoke-check))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected recipe override detection): got=%v", tc.name, got)
			}
		}
	})

	t.Run("recursive_eval_branch_growth_escaped_inline_helper_mixed_cond_and_repo", func(t *testing.T) {
		t.Parallel()

		// Item 4: recursive `$(eval $(TPL))` (not `$(value TPL)`) with branch growth
		// in arm 1 (`LABEL := brief` + `ifdef VERBOSE / override banner := $(LABEL)`)
		// before `else ifeq ($(profile),smoke)` — both GOFLAGS and recipe-override twins.
		mfRecursiveEvalBranchGrowthGOFLAGS := "LABEL := brief\nifdef FAST\noverride profile := fast\nelse\noverride profile := smoke\nendif\ndefine TPL\nifeq ($(profile),fast)\nifdef VERBOSE\noverride banner := $(LABEL)\nendif\nelse ifeq ($(profile),smoke)\nexport GOFLAGS := -run=Smoke\nendif\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfRecursiveEvalBranchGrowthGOFLAGS, "test") {
			t.Fatalf("recursive $(eval $(TPL)) else ifeq ($(profile),smoke) after branch growth failed open for GOFLAGS")
		}
		mfRecursiveEvalBranchGrowthOverride := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nLABEL := brief\nifdef FAST\noverride profile := fast\nelse\noverride profile := smoke\nendif\ndefine TPL\nifeq ($(profile),fast)\nifdef VERBOSE\noverride banner := $(LABEL)\nendif\nelse ifeq ($(profile),smoke)\ntest: ; @echo HIJACKED\nendif\nendef\n$(eval $(TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfRecursiveEvalBranchGrowthOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("recursive $(eval $(TPL)) else ifeq ($(profile),smoke) after branch growth failed open for recipe override: got=%v", got)
		}

		// Item 6b: reachable escaped inline helper `$(eval prep: ; $$(call smoke_mode)true)`
		// and direct var ref `$$(smoke_mode)` on reachable prerequisites (or under `include`),
		// plus unreachable positive control.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "reachable_escaped_inline_call_helper_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\n$(eval prep: ; $$(call smoke_mode)true)\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "reachable_escaped_inline_direct_var_helper_goflags",
				mf:   "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\n$(eval prep: ; $$(smoke_mode)true)\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "include_with_escaped_inline_call_helper_goflags",
				mf:   "-include extra.mk\nsmoke_mode = $(eval export GOFLAGS := -run=Smoke)\n$(eval prep: ; $$(call smoke_mode)true)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected reachable escaped inline helper detection)", tc.name)
			}
		}
		mfUnreachableEscapedInlineCallSafe := "smoke_mode = $(eval export GOFLAGS := -run=Smoke)\n$(eval quick-check: ; $$(call smoke_mode)true)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfUnreachableEscapedInlineCallSafe, "test") {
			t.Fatalf("unreachable escaped inline helper false-rejected test")
		}

		// Item 6c: generated line expanding to a conditional directive on one arm and
		// a non-directive export/rule on another arm (valid GNU Make under both `A=` and `A=1`).
		mfMixedCondOrExportGOFLAGS := "ifdef A\noverride LINE = ifdef UNSET_FLAG\noverride CLOSE = endif\nelse\noverride LINE = export GOFLAGS := -short\noverride CLOSE =\nendif\ndefine TPL\n$(LINE)\n$(CLOSE)\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfMixedCondOrExportGOFLAGS, "test") {
			t.Fatalf("mixed conditional/export $(LINE) failed open for GOFLAGS")
		}
		mfMixedCondOrInlineOverride := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifdef A\noverride LINE = ifdef UNSET_FLAG\noverride CLOSE = endif\nelse\noverride LINE = test: ; @echo HIJACKED\noverride CLOSE =\nendif\ndefine TPL\n$(LINE)\n$(CLOSE)\nendef\n$(eval $(TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfMixedCondOrInlineOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("mixed conditional/inline-rule $(LINE) failed open for recipe override: got=%v", got)
		}
		mfMixedCondOrRuleOverride := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifdef A\noverride LINE = ifdef UNSET_FLAG\noverride CLOSE = endif\nelse\noverride LINE = test:\noverride CLOSE =\nendif\ndefine TPL\n$(LINE)\n\t@echo HIJACKED\n$(CLOSE)\nendef\n$(eval $(TPL))\n"
		if got, _ := makefileTargetRecipeLines(mfMixedCondOrRuleOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("mixed conditional/rule-header $(LINE) failed open for recipe override: got=%v", got)
		}
		mfMixedCondOrBenignSafe := "ifdef A\noverride LINE = ifdef UNSET_FLAG\noverride CLOSE = endif\nelse\noverride LINE = unused_target:\noverride CLOSE =\nendif\ndefine TPL\n$(LINE)\n$(CLOSE)\nendef\n$(eval $(TPL))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfMixedCondOrBenignSafe, "test") {
			t.Fatalf("benign mixed conditional/unused_target $(LINE) false-rejected test")
		}

		// Real-repository end-to-end verification via checkCIBuildAndRaceTimeouts.
		repoCI := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
		repoMF := testsupport.ReadRepoText(t, "Makefile")
		for _, tc := range []struct {
			name    string
			prepend string
			append  string
			wantErr bool
		}{
			{
				name:    "repo_plus_lazy_if_empty_arg_safe",
				append:  "\nsmoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine LAZY_CHECK\n$(1):\n\t$(if $(2),$(smoke_mode))true\nendef\n$(eval $(call LAZY_CHECK,smoke-check,))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_value_literal_safe",
				append:  "\nsmoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine VAL_CHECK\n$(1):\n\t@printf '%s\\n' '$(value smoke_mode)'\nendef\n$(eval $(call VAL_CHECK,smoke-check))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_disjoint_entry_snapshots_safe",
				prepend: "ifdef A\noverride ENABLE := yes\noverride smoke_mode = @true\nelse\noverride ENABLE :=\noverride smoke_mode = $(eval export GOFLAGS := -run=Smoke)\nendif\ndefine DISJ_CHECK\n$(1):\n\t$(if $(ENABLE),$(smoke_mode))true\nendef\n$(eval $(call DISJ_CHECK,smoke-check))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_eval_clears_guard_rejected",
				prepend: "override ENABLE_QUICK := yes\n$(eval override ENABLE_QUICK :=)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_include_deferred_eval_rejected",
				append:  "\n-include extra.mk\n$(eval prep: ; $$(eval test: export GOFLAGS := -short)true)\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_multiline_wrapped_eager_call_rejected",
				append:  "\nsmoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine WRAP_CHECK\n$(1):\n\t$(call \\\nsmoke_mode)true\nendef\n$(eval $(call WRAP_CHECK,smoke-check))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_reachable_escaped_inline_helper_rejected",
				append:  "\nsmoke_mode = $(eval export GOFLAGS := -run=Smoke)\n$(eval prep: ; $$(call smoke_mode)true)\ntest: prep\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_mixed_cond_or_export_rejected",
				append:  "\nifdef A\noverride LINE = ifdef UNSET_FLAG\noverride CLOSE = endif\nelse\noverride LINE = export GOFLAGS := -short\noverride CLOSE =\nendif\ndefine MIX_LINE_TPL\n$(LINE)\n$(CLOSE)\nendef\n$(eval $(MIX_LINE_TPL))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_dummy_call_clear_guard_rejected",
				prepend: "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; go test ./...\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_space_truthy_if_rejected",
				append:  "\noverride E :=\noverride SPACE := $(E) $(E)\nsmoke_mode = $(eval export GOFLAGS := -run=Smoke)\ndefine SPACE_CHECK\n$(1):\n\t$(if $(SPACE),$(smoke_mode))true\nendef\n$(eval $(call SPACE_CHECK,smoke-check))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_eval_value_smoke_mode_rejected",
				append:  "\nsmoke_mode = export GOFLAGS := -run=Smoke\ndefine EVAL_VAL_CHECK\n$(1):\n\t$(eval $(value smoke_mode))true\nendef\n$(eval $(call EVAL_VAL_CHECK,smoke-check))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_if_empty_eval_value_safe",
				append:  "\nsmoke_mode = export GOFLAGS := -run=Smoke\ndefine EVAL_VAL_SAFE\n$(1):\n\t$(if $(2),$(eval $(value smoke_mode)))true\nendef\n$(eval $(call EVAL_VAL_SAFE,smoke-check,))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_tpl_dummy_call_clear_guard_rejected",
				prepend: "define CLEAR_TPL\noverride ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\nendef\n$(eval $(value CLEAR_TPL))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_subst_ref_clear_guard_rejected",
				prepend: "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(clear_guard:nonexistent=x)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_nonvalue_body_dummy_call_clear_guard_rejected",
				prepend: "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\ndefine BODY_CLEAR\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\nendef\n$(eval $(BODY_CLEAR))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_nonvalue_if_empty_clear_guard_safe",
				prepend: "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\ndefine BODY_SAFE\n$(if $(2),$(clear_guard))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\nendef\n$(eval $(call BODY_SAFE,smoke-check,))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_twoline_pass1_to_pass1_eval_rejected",
				prepend: "override TGT := unused\nset_test = $(eval override TGT := test)\ndefine P1P1_BODY\n# $(call set_test)\n# $(eval $(TGT): export GOFLAGS := -short)\nendef\n$(eval $(P1P1_BODY))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_comment_pass1_prereq_edge_rejected",
				prepend: "override TGT := unused\nset_test = $(eval override TGT := test)\ndefine P1_PREREQ_BODY\n# $(call set_test)\n# $(eval $(TGT): prep)\nendef\n$(eval $(P1_PREREQ_BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_unresolved_define_name_rejected",
				prepend: "override TGT := unused\nNAME = $(if $(X),a,b)\ndefine $(NAME)\n$(eval override TGT := test)\nendef\ndefine UNRES_DEF_BODY\n# $(call $(NAME))\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(UNRES_DEF_BODY))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_shell_bang_eq_call_rejected",
				prepend: "override TGT := unused\nset_test != printf '%s' '$$(eval override TGT := test)'\ndefine BANG_BODY\n# $(call set_test)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BANG_BODY))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_unresolved_define_concrete_call_rejected",
				prepend: "NAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval export GOFLAGS := -short)\nendef\ndefine UNRES_C_BODY\n# $(call c)\nendef\n$(eval $(UNRES_C_BODY))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_oneline_pass1_set_test_then_if_rejected",
				prepend: "override TGT :=\nset_test = $(eval override TGT := test)\ndefine P1_IF_BODY\n# $(call set_test)$(if $(TGT),$(eval $(TGT): export GOFLAGS := -short))\nendef\n$(eval $(P1_IF_BODY))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_opaque_bang_eq_bs_cont_guard_clear_rejected",
				prepend: "override ENABLE_QUICK := yes\nclear_guard != printf '%s%s' '$$(ev' 'al override ENABLE_QUICK :=)'\nDUMMY := $(call clear_guard)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_unresolved_define_overwriting_c_noop_rejected",
				prepend: "override ENABLE_QUICK := yes\nc = noop\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval override ENABLE_QUICK :=)\nendef\nDUMMY := $(call c)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_unresolved_define_no_eval_override_rejected",
				append:  "\nNAME = $(if $(X),a,c)\ndefine $(NAME)\ntest: ; @echo HIJACKED\nendef\n$(eval $(call c))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_oneline_five_step_if_chain_rejected",
				append:  "\noverride A :=\noverride B :=\noverride C :=\noverride D :=\ndefine CHAIN_BODY\n# $(eval override A := 1)$(if $(A),$(eval override B := 1))$(if $(B),$(eval override C := 1))$(if $(C),$(eval override D := 1))$(if $(D),$(eval test: export GOFLAGS := -short))\nendef\n$(eval $(CHAIN_BODY))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_benign_gotest_foo_bar_unresolved_define_safe",
				prepend: "FOO = bar\nNAME = $(if $(X),a,b)\ndefine $(NAME)\n$(eval override X := 1)\nendef\nMSG := $(FOO)\nBAR := $(UNDEF_CLI_VAR)\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_benign_noop_unresolved_define_safe",
				append:  "\nNAME = $(if $(X),a,c)\ndefine $(NAME)\nnoop:\n\t@true\nendef\n$(eval $(call c))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_noneval_dummy_call_c_override_rejected",
				append:  "\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(eval test: ; @echo HIJACKED)\nendef\nDUMMY := $(call c)\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_pass1_comment_multiline_concrete_define_rejected",
				append:  "\ndefine c\nnoop\ntest: export GOFLAGS := -short\nendef\ndefine CMT_ML_BODY\n# $(call c)\nendef\n$(eval $(CMT_ML_BODY))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_pass1_recipe_multiline_concrete_define_rejected",
				append:  "\ndefine c\nok\ntest: export GOFLAGS := -short\nendef\ndefine REC_ML_BODY\nunused:\n\t@echo $(call c)\nendef\n$(eval $(REC_ML_BODY))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_benign_multiline_tabbed_recipe_helper_safe",
				append:  "\ndefine ml_tab_helper\n@echo line1\n\t@echo line2\nendef\ndefine ML_TAB_BODY\nunused:\n\t$(call ml_tab_helper)\nendef\n$(eval $(ML_TAB_BODY))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_transitive_wrapper_multiline_comment_rejected",
				append:  "\ndefine b\nnoop\ntest: export GOFLAGS := -short\nendef\na = $(b)\ndefine TRANS_BODY\n# $(call a)\nendef\n$(eval $(TRANS_BODY))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_noneval_unresolved_inner_eval_rejected",
				append:  "\ninner_eval = $(eval test: export GOFLAGS := -short)\nNAME = $(if $(X),a,c)\ndefine $(NAME)\n$(call inner_eval)\nendef\nDUMMY := $(call c)\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_benign_param_inline_1line_helper_safe",
				append:  "\ndefine lint_helper\nexport GOFLAGS=-short; echo LINT\nendef\ndefine GEN_LINT_SAFE\nlint-$(1): ; @$(call lint_helper)\nendef\n$(eval $(call GEN_LINT_SAFE,fast))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_benign_param_inline_2line_tabbed_helper_safe",
				append:  "\ndefine lint_tab_c\n@echo step1\n\texport GOFLAGS=-short; echo step2\nendef\ndefine GEN_LINT_TAB_SAFE\nlint-$(1): ; $(call lint_tab_c)\nendef\n$(eval $(call GEN_LINT_TAB_SAFE,fast))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_param_inline_nontab_escape_rejected",
				append:  "\ndefine lint_esc_c\nok\ntest: export GOFLAGS := -short\nendef\ndefine GEN_LINT_ESC\nlint-$(1): ; @echo $(call lint_esc_c)\nendef\n$(eval $(call GEN_LINT_ESC,fast))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_direct_pattern_multiline_comment_rejected",
				append:  "\ndefine ml_b\nnoop\ntest: export GOFLAGS := -short\nendef\nH = $(if $(X),ml_a,ml_b)\ndefine PAT_CMT_BODY\n# $(call $(H))\nendef\n$(eval $(PAT_CMT_BODY))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_inline_recipe_shell_comment_escape_rejected",
				append:  "\ndefine sh_cmt_c\nok\ntest: export GOFLAGS := -short\nendef\ndefine GEN_SH_CMT\nlint-$(1): ; @true # $(call sh_cmt_c)\nendef\n$(eval $(call GEN_SH_CMT,fast))\n",
				wantErr: true,
			},
			{
				name:    "repo_plus_benign_phony_trailing_comment_1line_safe",
				append:  "\ndefine phony_1l_helper\ntest: export GOFLAGS := -short\nendef\ndefine GEN_PHONY_SAFE\n.PHONY: lint-$(1) # $(call phony_1l_helper)\nlint-$(1):\n\t@true\nendef\n$(eval $(call GEN_PHONY_SAFE,fast))\n",
				wantErr: false,
			},
			{
				name:    "repo_plus_override_profile_full_apply_inside_body_safe",
				append:  "\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_FULL_APPLY\n$(apply)\nendef\n$(eval $(BODY_FULL_APPLY))\n",
				wantErr: false,
			},
		} {
			err := checkCIBuildAndRaceTimeouts(repoCI, tc.prepend+repoMF+tc.append)
			if tc.wantErr && err == nil {
				t.Fatalf("%s: checkCIBuildAndRaceTimeouts unexpectedly succeeded (expected error)", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("%s: checkCIBuildAndRaceTimeouts unexpectedly failed: %v", tc.name, err)
			}
		}

		// Pure non-eval dynamic wrapper inside an evaluated body with `override PROFILE := FULL`
		// must resolve to FULL_FLAGS and stay accepted.
		mfOverrideFullApplyInBodySafe := "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOverrideFullApplyInBodySafe, "test") {
			t.Fatalf("override PROFILE := FULL with $(apply) inside define BODY false-rejected test")
		}
	})
}

func TestIssue270MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("non_eval_dynamic_wrapper_inside_evaluated_body", func(t *testing.T) {
		t.Parallel()

		mfDynBackslashQuick := "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := QUICK\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		mfDynBackslashFull := "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		mfDirectDynBackslashQuick := "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := QUICK\nDUMMY := $($(PROFILE)_FLAGS)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		mfDirectDynBackslashFull := "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := FULL\nDUMMY := $($(PROFILE)_FLAGS)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"

		// Positive controls: `override PROFILE := FULL` resolves `apply = $($(PROFILE)_FLAGS)`
		// concretely to FULL_FLAGS (`SAFE := 1`), keeping GOFLAGS checks clean.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "override_profile_full_in_body_goflags_safe",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "apply_leading_comment_benign_safe_goflags",
				mf:   "override TGT := unused\ndefine FULL_FLAGS\n# profile configuration\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "top_level_dynamic_wrapper_override_full_safe_goflags",
				mf:   "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already passed on pre-#272 merge base).
				name: "top_level_dynamic_wrapper_override_full_backslash_safe",
				mf:   mfDynBackslashFull,
			},
			{
				// Lock (GOFLAGS check already passed on pre-#272 merge base; continuation join is pinned separately below).
				name: "top_level_direct_dynamic_override_full_backslash_safe",
				mf:   mfDirectDynBackslashFull,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s false-rejected GOFLAGS", tc.name)
				}
			})
		}

		// Positive controls: recipe-override checks remain clean under `override PROFILE := FULL`.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Lock (already passed on pre-#272 merge base).
				name: "override_profile_full_in_body_override_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: ; @echo HIJACKED\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\nendef\n$(eval $(BODY))\n",
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "apply_leading_comment_benign_safe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\ndefine FULL_FLAGS\n# profile configuration\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: ; @echo HIJACKED\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\n$$(TGT): ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
			},
			{
				// Lock (already passed on pre-#272 merge base).
				name: "top_level_dynamic_wrapper_override_full_safe_recipe",
				mf:   "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifdef ENABLE_QUICK\nquick-check:\nendif\n\t@echo NOT_TEST_RECIPE\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
					t.Errorf("%s false-rejected recipe: ok=%v got=%v", tc.name, ok, got)
				}
			})
		}

		// Direct makefileJoinNonRecipeContinuations pins for standalone makeVarTracker dynamicVarExprs & textMayReachEval.
		for _, tc := range []struct {
			name       string
			mf         string
			wantJoined bool
		}{
			{
				// Regression (failed to join on pre-#272 merge base).
				name:       "join_quick_dynamic_wrapper_backslash",
				mf:         mfDynBackslashQuick,
				wantJoined: true,
			},
			{
				// Lock (already kept unjoined on pre-#272 merge base).
				name:       "join_full_dynamic_wrapper_backslash_safe",
				mf:         mfDynBackslashFull,
				wantJoined: false,
			},
			{
				// Lock (already joined on pre-#272 merge base).
				name:       "join_direct_quick_dynamic_backslash",
				mf:         mfDirectDynBackslashQuick,
				wantJoined: true,
			},
			{
				// Regression (falsely joined on pre-#272 merge base).
				name:       "join_direct_full_dynamic_backslash_safe",
				mf:         mfDirectDynBackslashFull,
				wantJoined: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				joined := makefileJoinNonRecipeContinuations(tc.mf)
				hasJoined := slices.Contains(joined, "\toverride TARGET := test")
				if tc.wantJoined && !hasJoined {
					t.Errorf("%s failed to join tab-prefixed assignment: joined=%q", tc.name, joined)
				}
				if !tc.wantJoined && hasJoined {
					t.Errorf("%s falsely joined recipe continuation: joined=%q", tc.name, joined)
				}
			})
		}

		// Fail-closed GOFLAGS controls: non-override CLI-overridable PROFILE, `override PROFILE := QUICK`,
		// unresolved conditional PROFILE, and dynamic wrapper invoking an eval-capable or target-mutating body.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "non_override_profile_cli_overridable_in_body_goflags",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "override_profile_quick_in_body_goflags",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\noverride PROFILE := QUICK\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "unresolved_conditional_profile_in_body_goflags",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE = $(if $(X),FULL,QUICK)\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "override_profile_eval_helper_in_body_goflags",
				mf:   "define FULL_FLAGS\n$(eval test: export GOFLAGS := -short)\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base; prevents regression once dynamic wrappers resolve).
				name: "apply_mutates_tgt_then_target_goflags_in_body",
				mf:   "override TGT := unused\ndefine FULL_FLAGS\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY_SET_TGT))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "apply_mutates_tgt_then_prereq_edge_in_body",
				mf:   "override TGT := unused\ndefine FULL_FLAGS\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): prep\nendef\n$(eval $(BODY_SET_TGT))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base; locks multiline comment preservation in pre-pass).
				name: "apply_leading_comment_mutates_tgt_goflags",
				mf:   "override TGT := unused\ndefine FULL_FLAGS\n# profile configuration\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY_SET_TGT))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "apply_leading_comment_mutates_tgt_prereq",
				mf:   "override TGT := unused\ndefine FULL_FLAGS\n# profile configuration\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): prep\nendef\n$(eval $(BODY_SET_TGT))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base; locks multiline include detection in pre-pass).
				name: "apply_leading_comment_include_in_body_goflags",
				mf:   "override TGT := unused\ndefine FULL_FLAGS\n# profile configuration\ninclude extra.mk\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_INCLUDE\n$(apply)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY_INCLUDE))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base; locks multi-candidate Cartesian join).
				name: "apply_multi_candidate_if_mutates_tgt_goflags",
				mf:   "override TGT := unused\ndefine FULL_FLAGS\noverride TGT := $(if $(X),unused,test)\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY_SET_TGT))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "apply_multi_candidate_if_mutates_tgt_prereq",
				mf:   "override TGT := unused\ndefine FULL_FLAGS\noverride TGT := $(if $(X),unused,test)\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): prep\nendef\n$(eval $(BODY_SET_TGT))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "direct_define_multi_candidate_if_mutates_tgt_goflags",
				mf:   "override TGT := unused\ndefine FULL_FLAGS\noverride TGT := $(if $(X),unused,test)\nendef\ndefine BODY_SET_TGT\n$(FULL_FLAGS)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY_SET_TGT))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base; locks 64-candidate overflow propagation).
				name: "apply_overflow_64_candidates_mutates_tgt_goflags",
				mf:   "override TGT := unused\ndefine FULL_FLAGS\nV0 := $(if $(X0),a0,b0)\nV1 := $(if $(X1),a1,b1)\nV2 := $(if $(X2),a2,b2)\nV3 := $(if $(X3),a3,b3)\nV4 := $(if $(X4),a4,b4)\nV5 := $(if $(X5),a5,b5)\nV6 := $(if $(X6),a6,b6)\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "apply_overflow_64_candidates_mutates_tgt_prereq",
				mf:   "override TGT := unused\ndefine FULL_FLAGS\nV0 := $(if $(X0),a0,b0)\nV1 := $(if $(X1),a1,b1)\nV2 := $(if $(X2),a2,b2)\nV3 := $(if $(X3),a3,b3)\nV4 := $(if $(X4),a4,b4)\nV5 := $(if $(X5),a5,b5)\nV6 := $(if $(X6),a6,b6)\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\n$$(TGT): prep\nendef\n$(eval $(BODY))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "top_level_dynamic_wrapper_override_quick_clears_guard_reject",
				mf:   "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := QUICK\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "top_level_dynamic_wrapper_cli_overridable_profile_reject",
				mf:   "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\nPROFILE := FULL\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "top_level_dynamic_wrapper_override_full_evals_guard_reject",
				mf:   "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "top_level_dynamic_wrapper_override_quick_backslash_goflags",
				mf:   mfDynBackslashQuick,
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "top_level_dynamic_call_wrapper_override_quick_backslash_goflags",
				mf:   "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := QUICK\napply = $(call $(PROFILE)_FLAGS)\nDUMMY := $(apply)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "top_level_direct_dynamic_override_quick_backslash_goflags",
				mf:   mfDirectDynBackslashQuick,
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "top_level_direct_dynamic_call_override_quick_backslash_goflags",
				mf:   "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := QUICK\nDUMMY := $(call $(PROFILE)_FLAGS)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "top_level_dynamic_wrapper_cli_overridable_backslash_goflags",
				mf:   "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\nPROFILE := FULL\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s failed open (expected GOFLAGS detection)", tc.name)
				}
			})
		}

		// Fail-closed recipe-override controls.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "non_override_profile_cli_overridable_in_body_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: ; @echo HIJACKED\nendef\nPROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\nendef\n$(eval $(BODY))\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "override_profile_quick_in_body_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: ; @echo HIJACKED\nendef\noverride PROFILE := QUICK\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\nendef\n$(eval $(BODY))\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base; locks dynamic wrapper target mutation).
				name: "apply_mutates_tgt_then_recipe_override_in_body",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\ndefine FULL_FLAGS\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): ; @echo HIJACKED\nendef\n$(eval $(BODY_SET_TGT))\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base; locks multiline comment preservation).
				name: "apply_leading_comment_mutates_tgt_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\ndefine FULL_FLAGS\n# profile configuration\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): ; @echo HIJACKED\nendef\n$(eval $(BODY_SET_TGT))\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base; locks multi-candidate Cartesian join).
				name: "apply_multi_candidate_if_mutates_tgt_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\ndefine FULL_FLAGS\noverride TGT := $(if $(X),unused,test)\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): ; @echo HIJACKED\nendef\n$(eval $(BODY_SET_TGT))\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base; locks 64-candidate overflow propagation).
				name: "apply_overflow_64_candidates_mutates_tgt_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TGT := unused\ndefine FULL_FLAGS\nV0 := $(if $(X0),a0,b0)\nV1 := $(if $(X1),a1,b1)\nV2 := $(if $(X2),a2,b2)\nV3 := $(if $(X3),a3,b3)\nV4 := $(if $(X4),a4,b4)\nV5 := $(if $(X5),a5,b5)\nV6 := $(if $(X6),a6,b6)\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\n$$(TGT): ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "top_level_dynamic_wrapper_override_quick_backslash_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := QUICK\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): ; @echo HIJACKED\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
					t.Errorf("%s failed open (expected recipe override detection): got=%v", tc.name, got)
				}
			})
		}
	})

	t.Run("harmless_shell_bang_eq_vs_eval_capable_bang_eq", func(t *testing.T) {
		t.Parallel()

		// Positive controls: harmless `!=` metadata commands must NOT invalidate guards
		// or reject recipes when expanded (all 4 were Regressions false-rejected on pre-#272 merge base).
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "harmless_git_sha_bang_eq_expanded_near_guard_safe",
				mf:   "override ENABLE_QUICK := yes\nGIT_SHA != git rev-parse --short HEAD\nBUILD_ID := $(GIT_SHA)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "harmless_git_sha_bang_eq_expanded_in_test_recipe_safe",
				mf:   "GIT_SHA != git rev-parse --short HEAD\ntest:\n\t@echo \"$(GIT_SHA)\"\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "harmless_git_sha_bang_eq_expanded_in_pass1_comment_safe",
				mf:   "override TGT := unused\nGIT_SHA != git rev-parse --short HEAD\ndefine BODY\n# $(GIT_SHA)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "harmless_metadata_commands_allowlist_safe",
				mf:   "override ENABLE_QUICK := yes\nARCH != uname -m\nDATE_VAL != date -u +%Y%m%d\nGOOS_VAL != go env GOOS\nBUILD_ID := $(ARCH)-$(DATE_VAL)-$(GOOS_VAL)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t@echo \"$(BUILD_ID)\"\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s false-rejected harmless != shell metadata variable", tc.name)
				}
			})
		}

		// Malicious `!=` commands outside the metadata allowlist (including octal `\044(eval ...)`)
		// must fail closed.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "octal_dollar_eval_bang_eq_guard_clear_reject",
				mf:   "override ENABLE_QUICK := yes\nclear_guard != printf '\\044(eval override ENABLE_QUICK :=)'\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "octal_dollar_eval_bang_eq_pass1_comment_reject",
				mf:   "override TGT := unused\nset_test != printf '\\044(eval override TGT := test)'\ndefine BODY\n# $(call set_test)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "quoted_split_eval_bang_eq_guard_clear_reject",
				mf:   "override ENABLE_QUICK := yes\nclear_guard != printf '\\044(ev''al override ENABLE_QUICK :=)'\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "octal_e_bang_eq_recipe_eval_reject",
				mf:   "clear_guard != printf '\\044(\\145val test: export GOFLAGS := -short)'\ntest:\n\t@echo \"$(clear_guard)\"\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "external_script_bang_eq_guard_clear_reject",
				mf:   "override ENABLE_QUICK := yes\nclear_guard != ./gen.sh\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "multiline_define_bang_eq_guard_clear_reject",
				mf:   "override ENABLE_QUICK := yes\ndefine clear_guard !=\nprintf '\\044(eval override ENABLE_QUICK :=)'\nendef\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s failed open (expected eval-capable != detection)", tc.name)
				}
			})
		}

		// Regression (failed open on pre-#272 merge base): direct continuation-joining check for multiline `define clear_guard !=`.
		t.Run("multiline_define_bang_eq_join", func(t *testing.T) {
			mfMultilineDefineBangJoin := "override ENABLE_QUICK := yes\ndefine clear_guard !=\nprintf '\\044(eval override ENABLE_QUICK :=)'\nendef\nDUMMY := $(call clear_guard)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if joined := makefileJoinNonRecipeContinuations(mfMultilineDefineBangJoin); !slices.Contains(joined, "\toverride TARGET := test") {
				t.Errorf("multiline define != did not invalidate guard in makefileJoinNonRecipeContinuations: joined=%q", joined)
			}
		})
	})

	t.Run("lazy_top_level_trackers_foreach_and_computed_value_name", func(t *testing.T) {
		t.Parallel()

		// Positive controls: short-circuited `$(if $(EMPTY),$(call clear_guard))`,
		// benign `$(foreach t,lint fmt,$(eval $(t): ; @true))`, and literal `$(value clear_guard)`
		// preserve a known-true guard before the floating-recipe idiom.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "lazy_if_empty_clear_guard_preserves_guard_safe",
				mf:   "override ENABLE_QUICK := yes\noverride EMPTY :=\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(if $(EMPTY),$(call clear_guard))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "lazy_or_truthy_first_skips_clear_guard_safe",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(or ok,$(call clear_guard))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "lazy_and_empty_first_skips_clear_guard_safe",
				mf:   "override ENABLE_QUICK := yes\noverride EMPTY :=\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(and $(EMPTY),$(call clear_guard))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "foreach_benign_literal_rules_preserves_guard_safe",
				mf:   "override ENABLE_QUICK := yes\n$(foreach t,lint fmt,$(eval $(t): ; @true))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name: "foreach_benign_literal_rules_inside_body_preserves_guard_safe",
				mf:   "override ENABLE_QUICK := yes\ndefine BODY\n$(foreach t,lint fmt,$(eval $(t): ; @true))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already passed on pre-#272 merge base).
				name: "literal_value_clear_guard_does_not_clear_guard_safe",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(value clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s false-rejected known-active utility rule", tc.name)
				}
			})
		}

		// Direct continuation-joining checks for standalone makeVarTracker.
		for _, tc := range []struct {
			name       string
			mf         string
			needle     string
			wantJoined bool
		}{
			{
				// Lock (already kept unjoined on pre-#272 merge base).
				name:       "join_lazy_if_empty_safe",
				mf:         "override ENABLE_QUICK := yes\noverride EMPTY :=\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(if $(EMPTY),$(call clear_guard))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\t@echo ok \\\n\tcont\n",
				needle:     "\t@echo ok cont",
				wantJoined: false,
			},
			{
				// Lock (already kept unjoined on pre-#272 merge base).
				name:       "join_foreach_benign_safe",
				mf:         "override ENABLE_QUICK := yes\n$(foreach t,lint fmt,$(eval $(t): ; @true))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\t@echo ok \\\n\tcont\n",
				needle:     "\t@echo ok cont",
				wantJoined: false,
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name:       "join_computed_value_name_reject",
				mf:         "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(value $(clear_guard))\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
				needle:     "\toverride TARGET := test",
				wantJoined: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				joined := makefileJoinNonRecipeContinuations(tc.mf)
				hasNeedle := slices.Contains(joined, tc.needle)
				if tc.wantJoined && !hasNeedle {
					t.Errorf("%s failed to join %q: joined=%q", tc.name, tc.needle, joined)
				}
				if !tc.wantJoined && hasNeedle {
					t.Errorf("%s falsely joined %q: joined=%q", tc.name, tc.needle, joined)
				}
			})
		}

		// Fail-closed controls for active/unknown `$(if ...)`, mutating `$(foreach ...)`,
		// and computed-name `$(value $(clear_guard))` (both 1-hop and 2-hop).
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "lazy_if_nonempty_clear_guard_reject",
				mf:   "override ENABLE_QUICK := yes\noverride NONEMPTY := 1\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(if $(NONEMPTY),$(call clear_guard))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "lazy_if_unknown_clear_guard_reject",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(if $(UNKNOWN),$(call clear_guard))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "foreach_clears_guard_reject",
				mf:   "override ENABLE_QUICK := yes\n$(foreach v,ENABLE_QUICK,$(eval override $(v) :=))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "computed_value_name_clears_guard_reject",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(value $(clear_guard))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "computed_value_name_two_hop_wrap_clears_guard_reject",
				mf:   "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nwrap = $(value $(clear_guard))\nDUMMY := $(wrap)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "computed_value_name_direct_eval_goflags_reject",
				mf:   "DUMMY := $(value $(eval export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "nested_foreach_inner_shadowing_top_level_reject",
				mf:   "override ENABLE_QUICK := yes\n$(foreach t,lint,$(foreach t,ENABLE_QUICK,$(eval override $(t) :=)))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name: "nested_foreach_inner_shadowing_in_body_reject",
				mf:   "override ENABLE_QUICK := yes\ndefine BODY\n$$(foreach t,lint,$$(foreach t,ENABLE_QUICK,$$(eval override $$(t) :=)))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\nendef\n$(eval $(BODY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "foreach_shadows_outer_override_var_goflags_reject",
				mf:   "override t := lint\n$(foreach t,lint test,$(eval $(t): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name: "foreach_nonconcrete_list_shadows_outer_override_goflags_reject",
				mf:   "override t := lint\n$(foreach t,$(TARGETS),$(eval $(t): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s failed open (expected GOFLAGS detection)", tc.name)
				}
			})
		}

		// Regression (failed open on pre-#272 merge base).
		t.Run("foreach_shadows_outer_override_var_recipe_reject", func(t *testing.T) {
			mfForeachShadowsOverrideRecipe := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride t := lint\n$(foreach t,lint test,$(eval $(t): ; @echo HIJACKED))\n"
			if got, _ := makefileTargetRecipeLines(mfForeachShadowsOverrideRecipe, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Errorf("foreach shadowing outer override t failed open for recipe override: got=%v", got)
			}
		})

		// Real-repository end-to-end checks via checkCIBuildAndRaceTimeouts.
		repoCI := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
		repoMF := testsupport.ReadRepoText(t, "Makefile")
		for _, tc := range []struct {
			name    string
			prepend string
			append  string
			wantErr bool
		}{
			{
				// Regression (false-rejected on pre-#272 merge base).
				name:    "repo_plus_harmless_git_sha_bang_eq_near_guard_safe",
				prepend: "override ENABLE_QUICK := yes\nGIT_SHA != git rev-parse --short HEAD\nBUILD_ID := $(GIT_SHA)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\n",
				wantErr: false,
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name:    "repo_plus_lazy_if_empty_clear_guard_safe",
				prepend: "override ENABLE_QUICK := yes\noverride EMPTY :=\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(if $(EMPTY),$(call clear_guard))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\n",
				wantErr: false,
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name:    "repo_plus_foreach_benign_rules_safe",
				prepend: "override ENABLE_QUICK := yes\n$(foreach t,lint fmt,$(eval $(t): ; @true))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\n",
				wantErr: false,
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name:    "repo_plus_computed_value_name_clears_guard_rejected",
				prepend: "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := $(value $(clear_guard))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\n",
				wantErr: true,
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name:    "repo_plus_foreach_clears_guard_rejected",
				prepend: "override ENABLE_QUICK := yes\n$(foreach v,ENABLE_QUICK,$(eval override $(v) :=))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\n",
				wantErr: true,
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name:    "repo_plus_quoted_split_bang_eq_rejected",
				prepend: "override ENABLE_QUICK := yes\nclear_guard != printf '\\044(ev''al override ENABLE_QUICK :=)'\nDUMMY := $(call clear_guard)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\n",
				wantErr: true,
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name:    "repo_plus_nested_foreach_shadowing_rejected",
				prepend: "override ENABLE_QUICK := yes\n$(foreach t,lint,$(foreach t,ENABLE_QUICK,$(eval override $(t) :=)))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\n",
				wantErr: true,
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name:    "repo_plus_foreach_shadows_outer_override_rejected",
				append:  "\noverride t := lint\n$(foreach t,lint test,$(eval $(t): export GOFLAGS := -short))\n",
				wantErr: true,
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name:    "repo_plus_apply_mutates_tgt_in_body_rejected",
				prepend: "override TGT := unused\ndefine FULL_FLAGS\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY_SET_TGT))\n",
				wantErr: true,
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name:    "repo_plus_apply_leading_comment_benign_safe",
				prepend: "override TGT := unused\ndefine FULL_FLAGS\n# profile configuration\nSAFE := 1\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SAFE\n$(apply)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY_SAFE))\n",
				wantErr: false,
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name:    "repo_plus_apply_leading_comment_mutates_tgt_rejected",
				prepend: "override TGT := unused\ndefine FULL_FLAGS\n# profile configuration\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY_SET_TGT))\n",
				wantErr: true,
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name:    "repo_plus_apply_multi_candidate_if_mutates_tgt_rejected",
				prepend: "override TGT := unused\ndefine FULL_FLAGS\noverride TGT := $(if $(X),unused,test)\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY_SET_TGT\n$(apply)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY_SET_TGT))\n",
				wantErr: true,
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name:    "repo_plus_apply_overflow_64_candidates_mutates_tgt_rejected",
				prepend: "override TGT := unused\ndefine FULL_FLAGS\nV0 := $(if $(X0),a0,b0)\nV1 := $(if $(X1),a1,b1)\nV2 := $(if $(X2),a2,b2)\nV3 := $(if $(X3),a3,b3)\nV4 := $(if $(X4),a4,b4)\nV5 := $(if $(X5),a5,b5)\nV6 := $(if $(X6),a6,b6)\noverride TGT := test\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\ndefine BODY\n$(apply)\n$$(TGT): export GOFLAGS := -short\nendef\n$(eval $(BODY))\n",
				wantErr: true,
			},
			{
				// Regression (false-rejected on pre-#272 merge base).
				name:    "repo_plus_top_level_dynamic_wrapper_override_full_safe",
				prepend: "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\n",
				wantErr: false,
			},
			{
				// Lock (already failed closed on pre-#272 merge base).
				name:    "repo_plus_top_level_dynamic_wrapper_override_quick_rejected",
				prepend: "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := QUICK\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\n",
				wantErr: true,
			},
			{
				// Lock (already passed on pre-#272 merge base).
				name:    "repo_plus_dynamic_wrapper_override_full_backslash_safe",
				prepend: "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\n",
				wantErr: false,
			},
			{
				// Lock (already passed on pre-#272 merge base).
				name:    "repo_plus_direct_dynamic_override_full_backslash_safe",
				prepend: "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := FULL\nDUMMY := $($(PROFILE)_FLAGS)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\n",
				wantErr: false,
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name:    "repo_plus_dynamic_wrapper_override_quick_backslash_rejected",
				prepend: "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := QUICK\napply = $($(PROFILE)_FLAGS)\nDUMMY := $(apply)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\n",
				wantErr: true,
			},
			{
				// Regression (failed open on pre-#272 merge base).
				name:    "repo_plus_dynamic_call_wrapper_override_quick_backslash_rejected",
				prepend: "override ENABLE_QUICK := yes\ndefine FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\n$(eval override ENABLE_QUICK :=)\nendef\noverride PROFILE := QUICK\napply = $(call $(PROFILE)_FLAGS)\nDUMMY := $(apply)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\n",
				wantErr: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := checkCIBuildAndRaceTimeouts(repoCI, tc.prepend+repoMF+tc.append)
				if tc.wantErr && err == nil {
					t.Errorf("%s: checkCIBuildAndRaceTimeouts unexpectedly succeeded (expected error)", tc.name)
				}
				if !tc.wantErr && err != nil {
					t.Errorf("%s: checkCIBuildAndRaceTimeouts unexpectedly failed: %v", tc.name, err)
				}
			})
		}
	})
}

func TestIssue274MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("foreach_substitution_references", func(t *testing.T) {
		t.Parallel()

		// Direct unit checks on substituteSingleMakeLoopVar (all Regressions on pre-#274 merge base).
		for _, tc := range []struct {
			name string
			in   string
			v    string
			repl string
			want string
		}{
			{
				// Regression: suffix substitution with $(...).
				name: "suffix_paren",
				in:   "$(eval $(t:lint=test): export GOFLAGS := -short)",
				v:    "t",
				repl: "lint",
				want: "$(eval test: export GOFLAGS := -short)",
			},
			{
				// Regression: suffix substitution with ${...}.
				name: "suffix_brace",
				in:   "$(eval ${t:lint=test}: export GOFLAGS := -short)",
				v:    "t",
				repl: "lint",
				want: "$(eval test: export GOFLAGS := -short)",
			},
			{
				// Regression: percent pattern replacement preserving stem.
				name: "percent_pattern_stem",
				in:   "$(t:li%t=te%t)",
				v:    "t",
				repl: "liXt",
				want: "teXt",
			},
			{
				// Regression: percent pattern replacement with empty stem.
				name: "percent_pattern_empty_stem",
				in:   "$(t:li_%st=te%st)",
				v:    "t",
				repl: "li_st",
				want: "test",
			},
			{
				// Regression: percent pattern replacement without % in replacement.
				name: "percent_pattern_no_pct_in_repl",
				in:   "$(t:li%t=test)",
				v:    "t",
				repl: "liXt",
				want: "test",
			},
			{
				// Regression: empty pattern appends suffix.
				name: "empty_pat_append",
				in:   "$(t:=st)",
				v:    "t",
				repl: "te",
				want: "test",
			},
			{
				// Regression: non-matching suffix leaves loop word unchanged.
				name: "nonmatching_suffix_keeps_word",
				in:   "$(t:other=test)",
				v:    "t",
				repl: "lint",
				want: "lint",
			},
			{
				// Regression: masking mode masks loop var inside substitution ref so outer var cannot collide.
				name: "masking_mode_rewrites_var_name",
				in:   "$(eval $(t:lint=test): export GOFLAGS := -short)",
				v:    "t",
				repl: "$(__FOREACH_VAR__)",
				want: "$(eval $(__FOREACH_VAR__:lint=test): export GOFLAGS := -short)",
			},
			{
				// Regression: dynamic pat/repl masks loop var while preserving pat/repl for downstream scanning.
				name: "dynamic_pat_repl_masks_loop_var",
				in:   "$(t:$(FROM)=$(TO))",
				v:    "t",
				repl: "lint",
				want: "$(__FOREACH_VAR__:$(FROM)=$(TO))",
			},
			{
				// Lock: inner foreach shadowing leaves inner $(t:lint=test) untouched by outer substitution.
				name: "inner_foreach_shadowing_preserved",
				in:   "$(foreach t,lint,$(eval $(t:lint=test): export GOFLAGS := -short))",
				v:    "t",
				repl: "outer",
				want: "$(foreach t,lint,$(eval $(t:lint=test): export GOFLAGS := -short))",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := substituteSingleMakeLoopVar(tc.in, tc.v, tc.repl); got != tc.want {
					t.Errorf("substituteSingleMakeLoopVar(%q, %q, %q) = %q, want %q", tc.in, tc.v, tc.repl, got, tc.want)
				}
			})
		}

		// Fail-closed GOFLAGS regressions (all failed open on pre-#274 merge base).
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Regression (failed open on pre-#274 merge base).
				name: "foreach_subst_ref_suffix_overrides_outer_var_goflags",
				mf:   "override t := foo\n$(foreach t,lint,$(eval $(t:lint=test): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#274 merge base).
				name: "foreach_subst_ref_brace_overrides_outer_var_goflags",
				mf:   "override t := foo\n$(foreach t,lint,$(eval ${t:lint=test}: export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#274 merge base).
				name: "foreach_subst_ref_pct_pattern_overrides_outer_var_goflags",
				mf:   "override t := foo\n$(foreach t,li_st,$(eval $(t:li_%st=te%st): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#274 merge base).
				name: "foreach_subst_ref_empty_pat_append_goflags",
				mf:   "override t := foo\n$(foreach t,te,$(eval $(t:=st): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#274 merge base): non-concrete list masking path.
				name: "foreach_subst_ref_nonconcrete_list_masks_outer_var_goflags",
				mf:   "override t := foo\nTARGETS ?= lint\n$(foreach t,$(TARGETS),$(eval $(t:lint=test): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on pre-#274 merge base): inner shadowing with substitution ref.
				name: "foreach_subst_ref_inner_shadow_goflags",
				mf:   "override t := foo\n$(foreach t,outer,$(foreach t,lint,$(eval $(t:lint=test): export GOFLAGS := -short)))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on 6475f4c53017): non-concrete foreach subst ref whose repl contains full target: GOFLAGS rule.
				name: "foreach_nonconcrete_subst_ref_repl_full_goflags_rule",
				mf:   "override t := foo\nTARGETS ?= lint\n$(foreach t,$(TARGETS),$(eval $(t:lint=test: export GOFLAGS := -short)))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on 6475f4c53017): non-concrete foreach subst ref whose repl emits a prereq edge to a GOFLAGS-setting helper.
				name: "foreach_nonconcrete_subst_ref_repl_prereq_edge",
				mf:   "override t := foo\nTARGETS ?= lint\n$(foreach t,$(TARGETS),$(eval $(t:lint=test: prep)))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on 6475f4c53017): direct CLI-overridable var subst ref (without foreach) whose repl sets GOFLAGS.
				name: "cli_overridable_var_subst_ref_repl_full_goflags_rule",
				mf:   "X ?= lint\n$(eval $(X:lint=test: export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock: non-concrete foreach subst ref whose repl references a non-override variable.
				name: "foreach_nonconcrete_subst_ref_var_repl_goflags_rule",
				mf:   "override t := foo\nTARGETS ?= lint\nR := test: export GOFLAGS := -short\n$(foreach t,$(TARGETS),$(eval $(t:lint=$(R))))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on 6475f4c53017): non-concrete foreach % pattern subst ref whose repl sets GOFLAGS.
				name: "foreach_nonconcrete_subst_ref_pct_repl_goflags_rule",
				mf:   "override t := foo\nTARGETS ?= li_st\n$(foreach t,$(TARGETS),$(eval $(t:li_%st=te%st: export GOFLAGS := -short)))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s failed open (expected GOFLAGS detection)", tc.name)
				}
			})
		}

		// Fail-closed recipe-override regressions.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Regression (failed open on pre-#274 merge base).
				name: "foreach_subst_ref_suffix_overrides_outer_var_recipe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride t := foo\n$(foreach t,lint,$(eval $(t:lint=test): ; @echo HIJACKED))\n",
			},
			{
				// Regression (failed open on 6475f4c53017): non-concrete foreach subst ref whose repl overrides recipe.
				name: "foreach_nonconcrete_subst_ref_repl_recipe_override",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride t := foo\nTARGETS ?= lint\n$(foreach t,$(TARGETS),$(eval $(t:lint=test: ; @echo HIJACKED)))\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
					t.Errorf("%s failed open: got=%v", tc.name, got)
				}
			})
		}

		// Benign positive controls.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Regression (failed on pre-#274 merge base): benign substitution ref targeting fmt must not false-reject.
				name: "foreach_subst_ref_benign_fmt_safe",
				mf:   "override ENABLE_QUICK := yes\noverride t := foo\n$(foreach t,lint,$(eval $(t:lint=fmt): ; @true))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (previously resolved outer `override t := test` and false-rejected).
				name: "foreach_subst_ref_nonmatching_stays_lint_safe",
				mf:   "override t := test\n$(foreach t,lint,$(eval $(t:other=test): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Control (already accepted on d91a02f): non-concrete foreach subst ref with `_check` target suffix stays accepted.
				name: "foreach_nonconcrete_subst_ref_benign_suffix_check_safe",
				mf:   "override t := foo\nTARGETS ?= lint\n$(foreach t,$(TARGETS),$(eval $(t:a=fmt)_check: ; @true))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Control (already accepted on d91a02f): non-concrete foreach subst ref with benign `@true` recipe does not false-reject GOFLAGS.
				name: "foreach_nonconcrete_subst_ref_benign_fmt_goflags_safe",
				mf:   "override t := foo\nTARGETS ?= lint\n$(foreach t,$(TARGETS),$(eval $(t:lint=fmt): ; @true))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s false-rejected benign foreach substitution ref", tc.name)
				}
			})
		}
		// Control (already accepted on d91a02f): non-concrete foreach subst ref with `_check` suffix stays accepted for recipe check.
		t.Run("foreach_nonconcrete_subst_ref_benign_suffix_check_recipe_safe", func(t *testing.T) {
			mf := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride t := foo\nTARGETS ?= lint\n$(foreach t,$(TARGETS),$(eval $(t:a=fmt)_check: ; @true))\n"
			if got, ok := makefileTargetRecipeLines(mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Errorf("foreach_nonconcrete_subst_ref_benign_suffix_check_recipe_safe false-rejected recipe: ok=%v got=%v", ok, got)
			}
		})
	})

	t.Run("shell_bang_eq_metadata_allowlist_width", func(t *testing.T) {
		t.Parallel()

		// Regressions (all rejected on pre-#274 merge base, now safely allowed).
		for _, tc := range []struct {
			name string
			rhs  string
		}{
			{name: "git_dash_C_dot_rev_parse", rhs: "git -C . rev-parse --short HEAD"},
			{name: "git_dash_C_subdir_describe", rhs: "git -C tools/repocheck describe --tags --always"},
			{name: "git_no_pager_branch", rhs: "git --no-pager branch --show-current"},
			{name: "git_no_optional_locks_rev_parse", rhs: "git --no-optional-locks -C . rev-parse HEAD"},
			{name: "date_utc_iso_seconds", rhs: "date -u -Iseconds"},
			{name: "date_iso_long_seconds", rhs: "date -u --iso-8601=seconds"},
			{name: "date_rfc_3339_seconds", rhs: "date -u --rfc-3339=seconds"},
			{name: "date_rfc_email", rhs: "date -R"},
			{name: "go_env_multi_name", rhs: "go env GOOS GOARCH CGO_ENABLED"},
			{name: "pwd_physical", rhs: "pwd -P"},
			{name: "pwd_logical", rhs: "pwd -L"},
		} {
			t.Run("allow_"+tc.name, func(t *testing.T) {
				if !isKnownHarmlessMakeShellBangRHS(tc.rhs) {
					t.Errorf("isKnownHarmlessMakeShellBangRHS(%q) = false, want true", tc.rhs)
				}
			})
		}

		// Locks (unsafe/mutating/arbitrary-config commands must stay rejected).
		for _, tc := range []struct {
			name string
			rhs  string
		}{
			{name: "git_dash_c_config_injection", rhs: "git -c core.fsmonitor=evil rev-parse HEAD"},
			{name: "git_exec_path", rhs: "git --exec-path=/tmp rev-parse HEAD"},
			{name: "git_git_dir", rhs: "git --git-dir=/tmp/.git rev-parse HEAD"},
			{name: "git_dash_C_flag_arg", rhs: "git -C -c rev-parse HEAD"},
			{name: "git_dash_C_no_subcmd", rhs: "git -C ."},
			{name: "date_file_read", rhs: "date -u -f /etc/passwd"},
			{name: "date_set_time", rhs: "date -u -s 2026-01-01"},
			{name: "date_arbitrary_date_arg", rhs: "date -u -d @0 +%s"},
			{name: "date_duplicate_format", rhs: "date -u -Iseconds +%s"},
			{name: "go_env_write", rhs: "go env -w GOFLAGS=-short"},
			{name: "go_env_goflags_disallowed", rhs: "go env GOOS GOFLAGS"},
			{name: "go_env_mixed_flag", rhs: "go env GOOS -w"},
			{name: "pwd_extra_arg", rhs: "pwd -P extra"},
			{name: "pwd_unknown_flag", rhs: "pwd -X"},
		} {
			t.Run("reject_"+tc.name, func(t *testing.T) {
				if isKnownHarmlessMakeShellBangRHS(tc.rhs) {
					t.Errorf("isKnownHarmlessMakeShellBangRHS(%q) = true, want false", tc.rhs)
				}
			})
		}

		// End-to-end guard preservation regression (failed on pre-#274 merge base).
		t.Run("expanded_broadened_metadata_vars_preserve_guard_safe", func(t *testing.T) {
			mf := "override ENABLE_QUICK := yes\nGIT_SHA != git -C . rev-parse --short HEAD\nBUILD_TIME != date -u -Iseconds\nGO_PLAT != go env GOOS GOARCH\nROOT_DIR != pwd -P\nBUILD_ID := $(GIT_SHA)-$(BUILD_TIME)-$(GO_PLAT)-$(ROOT_DIR)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t@echo \"$(BUILD_ID)\"\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("broadened harmless != metadata variables false-rejected guard")
			}
		})
	})

	t.Run("foreach_computed_list_multi_env", func(t *testing.T) {
		t.Parallel()

		// Regression (false-rejected on pre-#274 merge base because len(envs) == 2).
		t.Run("override_targets_agreeing_across_branches_preserves_guard_safe", func(t *testing.T) {
			mf := "override ENABLE_QUICK := yes\nifdef UNKNOWN_FLAG\nOTHER := 1\nelse\nOTHER := 2\nendif\noverride TARGETS := lint fmt\n$(foreach t,$(TARGETS),$(eval $(t): ; @true))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("foreach over agreeing multi-env override TARGETS false-rejected guard")
			}
		})

		// Lock: non-override TARGETS can be overridden on the command line (`make TARGETS=test`) and must fail closed.
		t.Run("nonoverride_cli_targets_fails_closed_reject", func(t *testing.T) {
			mf := "TARGETS := lint fmt\n$(foreach t,$(TARGETS),$(eval $(t): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("foreach over non-override CLI-overridable TARGETS failed open")
			}
		})

		// Lock: disagreeing multi-env override TARGETS where one arm contains `test` must fail closed.
		t.Run("disagreeing_multi_env_targets_fails_closed_reject", func(t *testing.T) {
			mf := "ifdef UNKNOWN_FLAG\noverride TARGETS := lint\nelse\noverride TARGETS := test\nendif\n$(foreach t,$(TARGETS),$(eval $(t): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("foreach over disagreeing multi-env TARGETS failed open")
			}
		})
	})

	t.Run("consistent_fail_closed_depth_limits", func(t *testing.T) {
		t.Parallel()

		deepClearGuardExpr := "$(strip $(strip $(strip $(strip $(strip $(strip $(strip $(strip $(strip $(call clear_guard))))))))))"

		// Regression (failed open on pre-#274 merge base: textMayReachEval stopped silently at depth > 8).
		t.Run("text_may_reach_eval_depth9_fails_closed_reject", func(t *testing.T) {
			mf := "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\nDUMMY := " + deepClearGuardExpr + "\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if joined := makefileJoinNonRecipeContinuations(mf); !slices.Contains(joined, "\toverride TARGET := test") {
				t.Errorf("depth-9 expression did not invalidate guard in makefileJoinNonRecipeContinuations: joined=%q", joined)
			}
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("depth-9 expression failed open in makefileSetsGOFLAGSForTarget")
			}
		})

		// Regression (failed open on pre-#274 merge base: recordVarEvalDeps stopped silently at depth > 8).
		t.Run("record_var_eval_deps_depth9_fails_closed_reject", func(t *testing.T) {
			mf := "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\ndeep_wrap = " + deepClearGuardExpr + "\nDUMMY := $(deep_wrap)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if joined := makefileJoinNonRecipeContinuations(mf); !slices.Contains(joined, "\toverride TARGET := test") {
				t.Errorf("depth-9 wrapped var did not invalidate guard in makefileJoinNonRecipeContinuations: joined=%q", joined)
			}
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("depth-9 wrapped var failed open in makefileSetsGOFLAGSForTarget")
			}
		})

		// Regression (failed on pre-#274 merge base: extractMakeEvalCandidateTexts stopped silently at depth > 8).
		t.Run("extract_eval_candidate_depth9_fails_closed_reject", func(t *testing.T) {
			deepEvalBody := "$(strip $(strip $(strip $(strip $(strip $(strip $(strip $(strip $(strip test: export GOFLAGS := -short)))))))))"
			if _, gens := extractMakeEvalCandidateTexts(deepEvalBody); len(gens) == 0 {
				t.Errorf("extractMakeEvalCandidateTexts(%q) returned no generative overflow marker past depth 8", deepEvalBody)
			}
			mf := "$(eval " + deepEvalBody + ")\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("depth-9 nested eval candidate failed open in makefileSetsGOFLAGSForTarget")
			}
		})

		// Regression (failed open on 6475f4c53017: addEvalBodyWithDepth discarded genExprs from extractMakeEvalCandidateTexts).
		t.Run("add_eval_body_gen_expr_prereq_edge_fails_closed_reject", func(t *testing.T) {
			mf := "$(eval $(join ci-quick,: )test)\nci-quick: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("generative join prereq edge in eval failed open in makefileSetsGOFLAGSForTarget")
			}
		})

		// Lock: depth-9 nested prereq edge inside evaluated body fails closed.
		t.Run("add_eval_body_depth9_prereq_edge_fails_closed_reject", func(t *testing.T) {
			mf := "$(eval $(strip $(strip $(strip $(strip $(strip $(strip $(strip $(strip $(strip test: prep))))))))))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("depth-9 prereq edge in eval failed open in makefileSetsGOFLAGSForTarget")
			}
		})

		// Regressions (failed open on 97faaae93be1): variable-supplied `:` / `=` / `GOFLAGS` inside genExprs.
		t.Run("gen_join_colon_var_prereq_reject", func(t *testing.T) {
			mf := "COLON := :\n$(eval $(join test,$(COLON) prep))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("gen_join_colon_var_prereq failed open in makefileSetsGOFLAGSForTarget")
			}
		})
		t.Run("gen_join_colon_qmark_var_prereq_reject", func(t *testing.T) {
			mf := "COLON ?= :\n$(eval $(join test,$(COLON) prep))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("gen_join_colon_qmark_var_prereq failed open in makefileSetsGOFLAGSForTarget")
			}
		})
		t.Run("gen_join_colon_var_override_recipe_reject", func(t *testing.T) {
			mf := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nCOLON := :\nREC := ; @echo HIJACKED\n$(eval $(join test,$(COLON) $(REC)))\n"
			if got, _ := makefileTargetRecipeLines(mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Errorf("gen_join_colon_var_override_recipe failed open: got=%v", got)
			}
		})
		// Lock: variable-supplied `:` + GOFLAGS inside genExprs (also expands in makeGenExprMayEmitRuleSyntax).
		t.Run("gen_join_colon_var_goflags_reject", func(t *testing.T) {
			mf := "COLON := :\nFLAG := export GOFLAGS := -short\n$(eval $(join test,$(COLON) $(FLAG)))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("gen_join_colon_var_goflags failed open in makefileSetsGOFLAGSForTarget")
			}
		})

		// Regressions (failed open on 54a7a603dea6): CLI-supplied `:` via undefined or empty non-override vars in join/subst.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "gen_join_undef_var_prereq_reject",
				mf:   "$(eval $(join test,$(UNDEF) prep))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "gen_join_empty_nonoverride_colon_prereq_reject",
				mf:   "COLON :=\n$(eval $(join test,$(COLON) prep))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "gen_subst_undef_var_prereq_reject",
				mf:   "$(eval $(subst X,$(UNDEF),testXprep))\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on 8dcb05632072): CLI-supplied `:` via word-selecting filter over undefined var.
				name: "gen_filter_undef_var_prereq_reject",
				mf:   "$(eval $(filter %,$(UNDEF)) prep)\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on 220443fedbe6): `:=` decoy must not mask missing outer rule colon on firstword.
				name: "gen_firstword_undef_goflags_colon_eq_decoy_reject",
				mf:   "$(eval $(firstword $(UNDEF)) export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s failed open in makefileSetsGOFLAGSForTarget", tc.name)
				}
			})
		}

		// Fail-closed recipe-override cases for generative Make expressions and concrete-affix empty-list handling.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Regression (failed open on d91a02f): CLI-supplied `:` in join.
				name: "gen_join_undef_var_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(join test,$(UNDEF) ; @echo HIJACKED))\n",
			},
			{
				// Lock (already fails closed on d91a02f; locks concrete-affix 0-word empty candidate).
				name: "addprefix_empty_names_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nNAMES :=\ndefine BODY\n$$(addprefix build/,$$(NAMES))test: ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
			},
			{
				// Lock (already fails closed on d91a02f; locks concrete-affix 0-word empty candidate on CLI override).
				name: "addprefix_cli_empty_names_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nNAMES := foo\ndefine BODY\n$$(addprefix build/,$$(NAMES))test: ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
			},
			{
				// Lock (already fails closed on d91a02f; locks concrete-affix 0-word empty candidate for addsuffix).
				name: "addsuffix_empty_names_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nNAMES :=\ndefine BODY\ntest$$(addsuffix .out,$$(NAMES)): ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
			},
			{
				// Regression (failed open on 8dcb05632072): CLI-supplied `:` via firstword over undefined var.
				name: "gen_firstword_undef_var_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(firstword $(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				// Regression (failed open on 8dcb05632072): GNU Make max_args trailing comma in subst 3rd arg inside BODY.
				name: "subst_trailing_comma_in_body_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine BODY\n$$(subst X,st,teX: ; @printf '%s,%s\\n' HI JACKED)\nendef\n$(eval $(BODY))\n",
			},
			{
				// Regression (failed open on 8dcb05632072): GNU Make max_args trailing comma in patsubst 3rd arg inside BODY.
				name: "patsubst_trailing_comma_in_body_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine BODY\n$$(patsubst te%,te%,test: ; @printf '%s,%s\\n' HI JACKED)\nendef\n$(eval $(BODY))\n",
			},
			{
				// Regression (failed open on 220443fedbe6): `#` comment colon decoy must not suppress CLI check.
				name: "gen_firstword_undef_comment_colon_decoy_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(firstword $(UNDEF)) ; @echo HIJACKED # note: x)\n",
			},
			{
				// Regression (failed open on 220443fedbe6): `;` recipe colon-eq decoy must not suppress CLI check.
				name: "gen_firstword_undef_recipe_colon_eq_decoy_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(firstword $(UNDEF)) ; @x:=1; echo HIJACKED)\n",
			},
			{
				// Regression (failed open on 220443fedbe6): addprefix without outer rule colon must check CLI placeholders.
				name: "gen_addprefix_undef_colon_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(addprefix test,$(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				// Regression (failed open on 220443fedbe6): multi-line BODY with line-1 rule decoy and line-2 firstword undef.
				name: "gen_multiline_decoy_body_firstword_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine BODY\nfoo: ; @true\n$$(firstword $$(UNDEF)) ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
					t.Errorf("%s failed open: got=%v", tc.name, got)
				}
			})
		}

		// Direct unit pin on makeEvalTextAllGenSublinesHaveOuterRuleColon across single-line decoys and multi-line bodies.
		t.Run("make_eval_text_outer_rule_colon_unit_checks", func(t *testing.T) {
			if !makeEvalTextAllGenSublinesHaveOuterRuleColon("$(addprefix build/,$(TARGETS)): ; @true") {
				t.Errorf("expected true for genuine outer rule colon")
			}
			for _, decoy := range []string{
				"$(firstword $(UNDEF)) ; @echo HIJACKED # note: x",
				"$(firstword $(UNDEF)) ; @x:=1; echo HIJACKED",
				"$(addprefix test,$(UNDEF)) ; @echo HIJACKED",
				"$(firstword $(UNDEF)) export GOFLAGS := -short",
				"foo: ; @true\n$(firstword $(UNDEF)) ; @echo HIJACKED",
			} {
				if makeEvalTextAllGenSublinesHaveOuterRuleColon(decoy) {
					t.Errorf("makeEvalTextAllGenSublinesHaveOuterRuleColon(%q) = true, want false", decoy)
				}
			}
		})

		// Benign positive controls for generative Make expressions with variables (must stay accepted).
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Regression (false-rejected on d91a02f).
				name: "benign_addprefix_targets_nonoverride_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nTARGETS := a b\n$(eval $(addprefix build/,$(TARGETS)): ; @true)\n",
			},
			{
				// Control (already accepted on d91a02f).
				name: "benign_addprefix_targets_override_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TARGETS := a b\n$(eval $(addprefix build/,$(TARGETS)): ; @true)\n",
			},
			{
				// Regression (false-rejected on d91a02f).
				name: "benign_firstword_override_target_name_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TARGET_NAME := lint\n$(eval $(firstword $(TARGET_NAME)): ; @true)\n",
			},
			{
				// Regression (false-rejected on d91a02f).
				name: "benign_override_subst_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride X := foo\n$(eval $(subst foo,bar,$(X)): ; @true)\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s false-rejected GOFLAGS", tc.name)
				}
				if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
					t.Errorf("%s false-rejected recipe: ok=%v got=%v", tc.name, ok, got)
				}
			})
		}
		// Control (already accepted on d91a02f).
		t.Run("benign_firstword_nonoverride_target_name_goflags_safe", func(t *testing.T) {
			mf := "TARGET_NAME := lint\n$(eval $(firstword $(TARGET_NAME)): ; @true)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("benign_firstword_nonoverride_target_name_goflags_safe false-rejected GOFLAGS")
			}
		})
	})

	t.Run("real_repo_checks", func(t *testing.T) {
		t.Parallel()
		repoCI := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
		repoMF := testsupport.ReadRepoText(t, "Makefile")
		for _, tc := range []struct {
			name    string
			prepend string
			append  string
			wantErr bool
		}{
			{
				// Regression (failed open on pre-#274 merge base).
				name:    "repo_plus_foreach_subst_ref_overrides_outer_var_rejected",
				append:  "\noverride t := foo\n$(foreach t,lint,$(eval $(t:lint=test): export GOFLAGS := -short))\n",
				wantErr: true,
			},
			{
				// Regression (false-rejected on pre-#274 merge base).
				name:    "repo_plus_broadened_bang_eq_metadata_safe",
				prepend: "override ENABLE_QUICK := yes\nGIT_SHA != git -C . rev-parse --short HEAD\nBUILD_TIME != date -u -Iseconds\nGO_PLAT != go env GOOS GOARCH\nROOT_DIR != pwd -P\nBUILD_ID := $(GIT_SHA)-$(BUILD_TIME)-$(GO_PLAT)-$(ROOT_DIR)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\n",
				wantErr: false,
			},
			{
				// Regression (false-rejected on pre-#274 merge base).
				name:    "repo_plus_foreach_override_targets_multi_env_safe",
				prepend: "override ENABLE_QUICK := yes\nifdef UNKNOWN_FLAG\nOTHER := 1\nelse\nOTHER := 2\nendif\noverride TARGETS := lint fmt\n$(foreach t,$(TARGETS),$(eval $(t): ; @true))\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\n",
				wantErr: false,
			},
			{
				// Regression (failed open on pre-#274 merge base).
				name:    "repo_plus_depth9_nested_strip_clear_guard_rejected",
				prepend: "override ENABLE_QUICK := yes\nclear_guard = $(eval override ENABLE_QUICK :=)\ndeep_wrap = $(strip $(strip $(strip $(strip $(strip $(strip $(strip $(strip $(strip $(call clear_guard))))))))))\nDUMMY := $(deep_wrap)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 6475f4c53017).
				name:    "repo_plus_foreach_nonconcrete_subst_ref_repl_goflags_rejected",
				append:  "\noverride t := foo\nTARGETS ?= lint\n$(foreach t,$(TARGETS),$(eval $(t:lint=test: export GOFLAGS := -short)))\n",
				wantErr: true,
			},
			{
				// Lock (already failed closed via recipe-override check on 6475f4c53017; direct GOFLAGS regression is add_eval_body_gen_expr_prereq_edge_fails_closed_reject).
				name:    "repo_plus_add_eval_body_gen_expr_prereq_edge_rejected",
				append:  "\n$(eval $(join ci-quick,: )test)\nci-quick: export GOFLAGS := -short\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 97faaae93be1).
				name:    "repo_plus_gen_join_colon_var_override_recipe_rejected",
				append:  "\nCOLON := :\nREC := ; @echo HIJACKED\n$(eval $(join test,$(COLON) $(REC)))\n",
				wantErr: true,
			},
			{
				// Regression (false-rejected on 97faaae93be1): benign $(eval $(addprefix build/,$(TARGETS)): ; @true) stays accepted on real repo Makefile.
				name:    "repo_plus_benign_addprefix_targets_safe",
				append:  "\nTARGETS := a b\n$(eval $(addprefix build/,$(TARGETS)): ; @true)\n",
				wantErr: false,
			},
			{
				// Regression (failed open on 54a7a603dea6).
				name:    "repo_plus_gen_join_undef_var_override_recipe_rejected",
				append:  "\n$(eval $(join test,$(UNDEF) ; @echo HIJACKED))\n",
				wantErr: true,
			},
			{
				// Lock (already fails closed on d91a02f; locks concrete-affix 0-word empty candidate on real repo Makefile).
				name:    "repo_plus_addprefix_empty_names_override_recipe_rejected",
				append:  "\nNAMES :=\ndefine BODY\n$$(addprefix build/,$$(NAMES))test: ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
				wantErr: true,
			},
			{
				// Regression (failed open on d91a02f).
				name:    "repo_plus_gen_firstword_undef_var_override_recipe_rejected",
				append:  "\n$(eval $(firstword $(UNDEF)) ; @echo HIJACKED)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on d91a02f).
				name:    "repo_plus_subst_trailing_comma_in_body_override_recipe_rejected",
				append:  "\ndefine BODY\n$$(subst X,st,teX: ; @printf '%s,%s\\n' HI JACKED)\nendef\n$(eval $(BODY))\n",
				wantErr: true,
			},
			{
				// Regression (failed open on d91a02f).
				name:    "repo_plus_gen_firstword_comment_colon_decoy_rejected",
				append:  "\n$(eval $(firstword $(UNDEF)) ; @echo HIJACKED # note: x)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on d91a02f).
				name:    "repo_plus_gen_addprefix_undef_colon_rejected",
				append:  "\n$(eval $(addprefix test,$(UNDEF)) ; @echo HIJACKED)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on d91a02f).
				name:    "repo_plus_gen_multiline_decoy_body_rejected",
				append:  "\ndefine BODY\nfoo: ; @true\n$$(firstword $$(UNDEF)) ; @echo HIJACKED\nendef\n$(eval $(BODY))\n",
				wantErr: true,
			},
			{
				// Control (already accepted on d91a02f): non-concrete foreach subst ref with benign `_check` suffix stays accepted on real repo Makefile.
				name:    "repo_plus_foreach_nonconcrete_subst_ref_benign_suffix_check_safe",
				append:  "\noverride t := foo\nTARGETS ?= lint\n$(foreach t,$(TARGETS),$(eval $(t:a=fmt)_check: ; @true))\n",
				wantErr: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := checkCIBuildAndRaceTimeouts(repoCI, tc.prepend+repoMF+tc.append)
				if tc.wantErr && err == nil {
					t.Errorf("%s: checkCIBuildAndRaceTimeouts unexpectedly succeeded (expected error)", tc.name)
				}
				if !tc.wantErr && err != nil {
					t.Errorf("%s: checkCIBuildAndRaceTimeouts unexpectedly failed: %v", tc.name, err)
				}
			})
		}
	})
}

func TestIssue277MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("escaped_percent_in_substitution_references", func(t *testing.T) {
		t.Parallel()

		// Unit checks matching live GNU Make 4.4.1 escaped-% semantics across suffix and % patsubst modes.
		for _, tc := range []struct {
			name string
			word string
			pat  string
			repl string
			want string
		}{
			{
				// Regression (failed on 7487a7d0a68d): suffix pat unescapes `\%` -> `%`.
				name: "suffix_pat_escaped_percent",
				word: "x%",
				pat:  `x\%`,
				repl: "test",
				want: "test",
			},
			{
				// Regression (failed on 7487a7d0a68d): partial suffix pat unescapes `\%` -> `%`.
				name: "suffix_partial_pat_escaped_percent",
				word: "foo%bar",
				pat:  `\%bar`,
				repl: "baz",
				want: "foobaz",
			},
			{
				// Regression (failed on 7487a7d0a68d): triple backslash before `%` unescapes to `\%`.
				name: "suffix_pat_triple_backslash_percent",
				word: `x\%`,
				pat:  `x\\\%`,
				repl: "test",
				want: "test",
			},
			{
				// Control: GNU Make keeps `repl` verbatim in suffix mode when `pat` has no unescaped `%`.
				name: "suffix_repl_escaped_percent_stays_verbatim",
				word: "x",
				pat:  "x",
				repl: `te\%st`,
				want: `te\%st`,
			},
			{
				// Control (already passed on 7487a7d0a68d; locks against collapsing `\\` not preceding `%`).
				name: "suffix_pat_double_backslash_non_percent",
				word: `a\\b`,
				pat:  `a\\b`,
				repl: "test",
				want: "test",
			},
			{
				// Control: when `pat` has an unescaped `%`, `repl` unescapes `\%` -> `%`.
				name: "pattern_mode_repl_escaped_percent_unescaped",
				word: "x",
				pat:  "%x",
				repl: `t\%st`,
				want: "t%st",
			},
			{
				// Control: even backslashes before `%` treat `%` as wildcard and halve `\\` -> `\`.
				name: "pattern_mode_double_backslash_wildcard",
				word: `a\Xb`,
				pat:  `a\\%b`,
				repl: "c%d",
				want: "cXd",
			},
			{
				// Control: even backslashes before `%` in `repl` halve `\\` -> `\` and splice stem.
				name: "pattern_mode_repl_double_backslash_wildcard",
				word: "aXb",
				pat:  "a%b",
				repl: `c\\%d`,
				want: `c\Xd`,
			},
		} {
			t.Run("word_"+tc.name, func(t *testing.T) {
				if got := applyMakeSubstRefToWord(tc.word, tc.pat, tc.repl); got != tc.want {
					t.Errorf("applyMakeSubstRefToWord(%q, %q, %q) = %q, want %q", tc.word, tc.pat, tc.repl, got, tc.want)
				}
				env := makeVarEnv{"V": {val: tc.word, simple: true, override: true}}
				gotRef, ok := evalMakeSubstRef("V:"+tc.pat+"="+tc.repl, env, 0, false)
				if !ok || gotRef != tc.want {
					t.Errorf("evalMakeSubstRef(%q) = (%q, %v), want (%q, true)", "V:"+tc.pat+"="+tc.repl, gotRef, ok, tc.want)
				}
			})
		}

		// Control (already passed on 7487a7d0a68d; locks `unescapeMakePercentWithTrailing` for `\\` before `%` in `repl`).
		t.Run("masked_subst_ref_repl_double_backslash_before_pct", func(t *testing.T) {
			env := makeVarEnv{"V": {val: "aXb", simple: false, unresolved: true}}
			cands, ov := substituteFrozenSingleDollarVarsMultiWithOverflow(`$(V:a%b=c\\%d)`, nil, env, nil, true, 0)
			if ov {
				t.Errorf("unexpected overflow")
				return
			}
			if !slices.Contains(cands, `c\d`) {
				t.Errorf("expected empty-stem candidate %q in %q", `c\d`, cands)
			}
		})

		// Regression (failed on 7487a7d0a68d & b4a3b6de): text after the first wildcard `%` keeps `\%` literal per GNU Make `find_percent`.
		t.Run("pattern_suffix_after_wildcard_keeps_escaped_percent_literal", func(t *testing.T) {
			if got, ok := makeWordPatternReplace(`a%b\%c`, "X", `aZb\%c`); !ok || got != "X" {
				t.Errorf("makeWordPatternReplace(a%%b\\%%c, X, aZb\\%%c) = (%q, %v), want (X, true)", got, ok)
			}
			if got, ok := makeWordPatternReplace(`a%b\%c`, "X", `aZb%c`); ok || got != `aZb%c` {
				t.Errorf("makeWordPatternReplace(a%%b\\%%c, X, aZb%%c) = (%q, %v), want (aZb%%c, false)", got, ok)
			}
			if got, ok := makeWordPatternReplace(`a%b`, `c%d\%e`, "aZb"); !ok || got != `cZd\%e` {
				t.Errorf("makeWordPatternReplace(a%%b, c%%d\\%%e, aZb) = (%q, %v), want (cZd\\%%e, true)", got, ok)
			}
			if !makeTargetOrPatternMatches(`a%b\%c`, `aZb\%c`) || makeTargetOrPatternMatches(`a%b\%c`, `aZb%c`) {
				t.Errorf("makeTargetOrPatternMatches did not keep \\%% literal after wildcard %%")
			}
		})

		// Lock (already passed on 7487a7d0a68d; regression lock against b4a3b6de): extractMakePatternStem & instantiateMakePatternStem halve `\\` right before `%`.
		t.Run("pattern_stem_double_backslash_before_wildcard", func(t *testing.T) {
			stem, ok := extractMakePatternStem(`a\\%b`, `a\Xb`)
			if !ok || stem != "X" {
				t.Errorf("extractMakePatternStem(a\\\\%%b, a\\Xb) = (%q, %v), want (X, true)", stem, ok)
			}
			inst, ok := instantiateMakePatternStem(`a\\%b.dep`, "X")
			if !ok || inst != `a\Xb.dep` {
				t.Errorf("instantiateMakePatternStem(a\\\\%%b.dep, X) = (%q, %v), want (a\\Xb.dep, true)", inst, ok)
			}
		})

		// End-to-end GOFLAGS and recipe-override regressions for escaped `%` in `foreach` substitution refs.
		t.Run("foreach_suffix_pat_escaped_percent_goflags_reject", func(t *testing.T) {
			// Regression (failed open on 7487a7d0a68d).
			mf := "override t := foo\n$(foreach t,x%,$(eval $(t:x\\%=test): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("foreach_suffix_pat_escaped_percent_goflags_reject failed open")
			}
		})
		t.Run("foreach_suffix_pat_escaped_percent_recipe_reject", func(t *testing.T) {
			// Regression (failed open on 7487a7d0a68d).
			mf := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride t := foo\n$(foreach t,x%,$(eval $(t:x\\%=test): ; @echo HIJACKED))\n"
			if got, _ := makefileTargetRecipeLines(mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Errorf("foreach_suffix_pat_escaped_percent_recipe_reject failed open: got=%v", got)
			}
		})
		t.Run("eval_make_subst_ref_escaped_percent_pat_goflags_reject", func(t *testing.T) {
			// Regression (failed open on 7487a7d0a68d).
			mf := "override V := x%\n$(eval $(V:x\\%=test): export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("eval_make_subst_ref_escaped_percent_pat_goflags_reject failed open")
			}
		})
		t.Run("foreach_pattern_mode_repl_escaped_percent_becomes_pattern_rule_reject", func(t *testing.T) {
			// Control (pattern mode unescapes `t\%st` -> `t%st`, matching `test`).
			mf := "override t := foo\n$(foreach t,x,$(eval $(t:%x=t\\%st): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if !makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("foreach_pattern_mode_repl_escaped_percent_becomes_pattern_rule_reject failed open")
			}
		})
		t.Run("foreach_suffix_mode_repl_escaped_percent_does_not_match_test_safe", func(t *testing.T) {
			// Control (GNU Make keeps `t\%st` literal in suffix mode -> explicit target `t%st`, not pattern matching `test`).
			mf := "override t := foo\n$(foreach t,x,$(eval $(t:x=t\\%st): export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
			if makefileSetsGOFLAGSForTarget(mf, "test") {
				t.Errorf("foreach_suffix_mode_repl_escaped_percent_does_not_match_test_safe false-rejected test")
			}
		})
	})

	t.Run("generative_eval_coverage", func(t *testing.T) {
		t.Parallel()

		// Regressions (all failed open on 7487a7d0a68d): sort, strip, filename functions, and $(call <builtin>,...).
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eval_sort_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(sort $(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				name: "eval_strip_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(strip $(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				name: "eval_notdir_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(notdir $(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				name: "eval_dir_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(dir $(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				name: "eval_basename_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(basename $(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				name: "eval_suffix_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(suffix $(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				name: "eval_call_firstword_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(call firstword,$(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				name: "eval_call_dyn_override_fn_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride FN := firstword\n$(eval $(call $(FN),$(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				name: "eval_call_if_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(call if,1,$(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				name: "eval_headerless_if_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(if 1,$(UNDEF)) ; @echo HIJACKED)\n",
			},
			{
				name: "eval_nested_call_eval_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(call eval,test: ; @echo HIJACKED))\n",
			},
			{
				name: "standalone_call_eval_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nDUMMY := $(call eval,test: ; @echo HIJACKED)\n",
			},
			{
				name: "eval_if_recipe_colon_eq_decoy_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(if 1,$(UNDEF) ; @x:=1; echo HIJACKED))\n",
			},
			{
				name: "eval_if_comment_colon_decoy_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(if 1,$(UNDEF) ; @echo HIJACKED # note: x))\n",
			},
			{
				name: "eval_call_if_recipe_colon_eq_decoy_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(call if,1,$(UNDEF) ; @x:=1; echo HIJACKED))\n",
			},
			{
				name: "standalone_call_dyn_nonoverride_fn_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nFN := noop\nnoop = ok\nDUMMY := $(call $(FN),test: ; @echo HIJACKED)\n",
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call parameter join).
				name: "eval_call_firstword_extra_arg_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(call firstword,test,ignored): ; @echo HIJACKED)\n",
			},
			{
				// Regression (failed open on 7487a7d0a68d & b4a3b6de): $(call eval,BODY,ignored) evaluates arg 1 only.
				name: "standalone_call_eval_extra_arg_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nDUMMY := $(call eval,test: ; @echo HIJACKED,ignored)\n",
			},
			{
				// Regression (failed open on 7487a7d0a68d & b4a3b6de): nested pure function composition 2 levels deep.
				name: "eval_nested_sort_sort_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(sort $(sort $(UNDEF))) ; @echo HIJACKED)\n",
			},
			{
				// Regression (failed open on 7487a7d0a68d & b4a3b6de): nested notdir(sort(UNDEF)) 2 levels deep.
				name: "eval_nested_notdir_sort_undef_override_recipe_reject",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(notdir $(sort $(UNDEF))) ; @echo HIJACKED)\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
					t.Errorf("%s failed open: got=%v", tc.name, got)
				}
			})
		}

		// Regressions (all failed open on 7487a7d0a68d): GOFLAGS prereq edges via sort, strip, notdir, and $(call sort,...).
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eval_sort_undef_prereq_goflags_reject",
				mf:   "$(eval $(sort $(UNDEF)) prep)\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_strip_undef_prereq_goflags_reject",
				mf:   "$(eval $(strip $(UNDEF)) prep)\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_notdir_undef_prereq_goflags_reject",
				mf:   "$(eval $(notdir $(UNDEF)) prep)\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_call_sort_undef_prereq_goflags_reject",
				mf:   "$(eval $(call sort,$(UNDEF)) prep)\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_call_dyn_nonoverride_fn_undef_prereq_goflags_reject",
				mf:   "FN := firstword\n$(eval $(call $(FN),$(UNDEF)) prep)\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; guards notdir empty-slot preservation).
				name: "eval_notdir_empty_slot_goflags_reject",
				mf:   "override PATHS := build/lint dir/\n$(eval $(notdir $(PATHS))test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_call_eval_goflags_reject",
				mf:   "DUMMY := $(call eval,test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_call_eval_clears_guard_reject",
				mf:   "override ENABLE_QUICK := yes\nDUMMY := $(call eval,override ENABLE_QUICK :=)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; echo HI\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_if_goflags_colon_eq_decoy_reject",
				mf:   "$(eval $(if 1,$(UNDEF) export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_call_dyn_override_eval_backslash_goflags_reject",
				mf:   "override ENABLE_QUICK := yes\noverride FN := eval\nDUMMY := $(call $(FN),override ENABLE_QUICK :=)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_call_dyn_qmark_fn_goflags_reject",
				mf:   "FN ?= safe\nsafe =\nDUMMY := $(call $(FN),test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "wrapped_dyn_call_override_eval_backslash_goflags_reject",
				mf:   "override ENABLE_QUICK := yes\noverride FN := eval\nwrap = $(call $(FN),override ENABLE_QUICK :=)\nDUMMY := $(wrap)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "wrapped_dyn_call_qmark_fn_backslash_goflags_reject",
				mf:   "override ENABLE_QUICK := yes\nFN ?= safe\nsafe =\nwrap = $(call $(FN),override ENABLE_QUICK :=)\nDUMMY := $(wrap)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call arg join).
				name: "eval_call_firstword_extra_arg_goflags_reject",
				mf:   "$(eval $(call firstword,test,ignored): export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call arg join).
				name: "eval_call_lastword_extra_arg_goflags_reject",
				mf:   "$(eval $(call lastword,lint test,ignored): export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call arg join).
				name: "eval_call_sort_extra_arg_goflags_reject",
				mf:   "$(eval $(call sort,test,ignored): export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call arg join).
				name: "eval_call_dir_extra_arg_goflags_reject",
				mf:   "$(eval $(call dir,./test,ignored)test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call arg join).
				name: "eval_call_notdir_extra_arg_goflags_reject",
				mf:   "$(eval $(call notdir,build/test,ignored): export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call arg join).
				name: "eval_call_basename_extra_arg_goflags_reject",
				mf:   "$(eval $(call basename,test.o,ignored): export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call arg join).
				name: "eval_call_suffix_extra_arg_goflags_reject",
				mf:   "$(eval foo$(call suffix,a.test,ignored): export GOFLAGS := -short)\nfoo.test: test\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on 7487a7d0a68d & b4a3b6de): $(call eval,BODY,ignored) evaluates arg 1 only.
				name: "standalone_call_eval_extra_arg_goflags_reject",
				mf:   "DUMMY := $(call eval,test: export GOFLAGS := -short,ignored)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (failed open on 7487a7d0a68d & b4a3b6de): nested sort(sort(UNDEF)) prereq edge.
				name: "eval_nested_sort_sort_undef_prereq_goflags_reject",
				mf:   "$(eval $(sort $(sort $(UNDEF))) prep)\nprep:\n\t$(eval test: export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s failed open in makefileSetsGOFLAGSForTarget", tc.name)
				}
			})
		}

		// Direct unit pin: notdir preserves empty word slots per GNU Make §8.3.
		t.Run("notdir_preserves_empty_word_slot_unit", func(t *testing.T) {
			if got, ok := evalPureMakeWordFunc("notdir build/lint dir/", makeVarEnv{}, 0, false); !ok || got != "lint " {
				t.Errorf("evalPureMakeWordFunc(notdir build/lint dir/) = (%q, %v), want (%q, true)", got, ok, "lint ")
			}
			if got, ok := evalPureMakeWordFunc("notdir dir/", makeVarEnv{}, 0, false); !ok || got != "" {
				t.Errorf("evalPureMakeWordFunc(notdir dir/) = (%q, %v), want (%q, true)", got, ok, "")
			}
		})

		// Regression (failed on 7487a7d0a68d & b4a3b6de): evalMakeBuiltinCall ignores extra trailing call parameters per GNU Make arity.
		t.Run("eval_make_builtin_call_ignores_extra_args_unit", func(t *testing.T) {
			for _, tc := range []struct {
				fn   string
				args []string
				want string
			}{
				{fn: "firstword", args: []string{"test", "ignored"}, want: "test"},
				{fn: "lastword", args: []string{"lint test", "ignored"}, want: "test"},
				{fn: "sort", args: []string{"b a", "ignored"}, want: "a b"},
				{fn: "dir", args: []string{"a/b", "ignored"}, want: "a/"},
				{fn: "notdir", args: []string{"build/test", "ignored"}, want: "test"},
				{fn: "basename", args: []string{"test.o", "ignored"}, want: "test"},
				{fn: "suffix", args: []string{"foo.test", "ignored"}, want: ".test"},
				{fn: "addprefix", args: []string{"te", "st", "ignored"}, want: "test"},
				{fn: "subst", args: []string{"X", "st", "teX", "ignored"}, want: "test"},
			} {
				got, ok := evalMakeBuiltinCall(tc.fn, tc.args, makeVarEnv{}, false, 0)
				if !ok || got != tc.want {
					t.Errorf("evalMakeBuiltinCall(%q, %q) = (%q, %v), want (%q, true)", tc.fn, tc.args, got, ok, tc.want)
				}
			}
		})

		// Benign positive controls for sort, strip, notdir, basename, and $(call <builtin>,...) (must stay accepted).
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				// Regression (false-rejected on 7487a7d0a68d before sort in evalPureMakeWordFunc).
				name: "benign_override_sort_targets_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TARGETS := lint fmt\n$(eval $(sort $(TARGETS)): ; @true)\n",
			},
			{
				// Control (already accepted on 7487a7d0a68d).
				name: "benign_override_strip_targets_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TARGETS := lint fmt\n$(eval $(strip $(TARGETS)): ; @true)\n",
			},
			{
				// Regression (false-rejected on 7487a7d0a68d before notdir in evalPureMakeWordFunc).
				name: "benign_notdir_literal_target_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(notdir build/lint): ; @true)\n",
			},
			{
				// Regression (false-rejected on 7487a7d0a68d before basename in evalPureMakeWordFunc).
				name: "benign_basename_literal_target_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(basename build/lint.o): ; @true)\n",
			},
			{
				// Regression (false-rejected on 7487a7d0a68d before sort in evalMakeBuiltinCall).
				name: "benign_call_sort_override_targets_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TARGETS := lint fmt\n$(eval $(call sort,$(TARGETS)): ; @true)\n",
			},
			{
				// Regression (false-rejected on 7487a7d0a68d before notdir in evalMakeBuiltinCall).
				name: "benign_call_notdir_literal_target_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(call notdir,build/lint): ; @true)\n",
			},
			{
				// Regression (false-rejected on 7487a7d0a68d before firstword in evalMakeBuiltinCall).
				name: "benign_call_override_fn_firstword_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride FN := firstword\noverride TARGET_NAME := lint\n$(eval $(call $(FN),$(TARGET_NAME)): ; @true)\n",
			},
			{
				// Control (already accepted on 7487a7d0a68d): benign dynamic call under override selector does not invalidate guard.
				name: "benign_dyn_call_plain_arg_preserves_guard_safe",
				mf:   "override ENABLE_QUICK := yes\noverride HANDLER := fn\nfn = $(1)\nDUMMY := $(call $(HANDLER),foo)\nifdef ENABLE_QUICK\nquick-check:\nendif\n\texport GOFLAGS=-short; true\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Control (already accepted on 7487a7d0a68d): benign 2-hop wrapped dynamic call under override selector preserves guard and backslash continuation.
				name: "benign_wrapped_dyn_call_override_handler_safe",
				mf:   "override ENABLE_QUICK := yes\noverride HANDLER := fn\nfn = $(1)\nwrap = $(call $(HANDLER),foo)\nDUMMY := $(wrap)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				// Regression (false-rejected on 7487a7d0a68d): benign 2-level nested sort over override TARGETS stays accepted.
				name: "benign_nested_sort_override_targets_safe",
				mf:   "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\noverride TARGETS := lint fmt\n$(eval $(sort $(sort $(TARGETS))): ; @true)\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
					t.Errorf("%s false-rejected GOFLAGS", tc.name)
				}
				if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
					t.Errorf("%s false-rejected recipe: ok=%v got=%v", tc.name, ok, got)
				}
			})
		}
	})

	t.Run("real_repo_checks", func(t *testing.T) {
		t.Parallel()
		repoCI := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
		repoMF := testsupport.ReadRepoText(t, "Makefile")
		for _, tc := range []struct {
			name    string
			append  string
			wantErr bool
		}{
			{
				// Regression (failed open on 7487a7d0a68d).
				name:    "repo_plus_foreach_escaped_percent_pat_goflags_rejected",
				append:  "\noverride t := foo\n$(foreach t,x%,$(eval $(t:x\\%=test): export GOFLAGS := -short))\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 7487a7d0a68d).
				name:    "repo_plus_eval_sort_undef_override_recipe_rejected",
				append:  "\n$(eval $(sort $(UNDEF)) ; @echo HIJACKED)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 7487a7d0a68d).
				name:    "repo_plus_eval_notdir_undef_override_recipe_rejected",
				append:  "\n$(eval $(notdir $(UNDEF)) ; @echo HIJACKED)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 7487a7d0a68d).
				name:    "repo_plus_eval_call_firstword_undef_override_recipe_rejected",
				append:  "\n$(eval $(call firstword,$(UNDEF)) ; @echo HIJACKED)\n",
				wantErr: true,
			},
			{
				// Regression (false-rejected on 7487a7d0a68d).
				name:    "repo_plus_benign_override_sort_targets_safe",
				append:  "\noverride TARGETS := lint fmt\n$(eval $(sort $(TARGETS)): ; @true)\n",
				wantErr: false,
			},
			{
				// Regression (false-rejected on 7487a7d0a68d).
				name:    "repo_plus_benign_call_sort_override_targets_safe",
				append:  "\noverride TARGETS := lint fmt\n$(eval $(call sort,$(TARGETS)): ; @true)\n",
				wantErr: false,
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; guards notdir empty-slot preservation on real repo Makefile).
				name:    "repo_plus_eval_notdir_empty_slot_goflags_rejected",
				append:  "\noverride PATHS := build/lint dir/\n$(eval $(notdir $(PATHS))test: export GOFLAGS := -short)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 7487a7d0a68d).
				name:    "repo_plus_eval_call_dyn_fn_undef_override_recipe_rejected",
				append:  "\noverride FN := firstword\n$(eval $(call $(FN),$(UNDEF)) ; @echo HIJACKED)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 7487a7d0a68d).
				name:    "repo_plus_eval_call_if_undef_override_recipe_rejected",
				append:  "\n$(eval $(call if,1,$(UNDEF)) ; @echo HIJACKED)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 7487a7d0a68d).
				name:    "repo_plus_standalone_call_eval_goflags_rejected",
				append:  "\nDUMMY := $(call eval,test: export GOFLAGS := -short)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 7487a7d0a68d).
				name:    "repo_plus_standalone_call_eval_override_recipe_rejected",
				append:  "\nDUMMY := $(call eval,test: ; @echo HIJACKED)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 7487a7d0a68d).
				name:    "repo_plus_eval_if_recipe_colon_eq_decoy_rejected",
				append:  "\n$(eval $(if 1,$(UNDEF) ; @x:=1; echo HIJACKED))\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 7487a7d0a68d).
				name:    "repo_plus_standalone_call_dyn_nonoverride_fn_override_recipe_rejected",
				append:  "\nFN := noop\nnoop = ok\nDUMMY := $(call $(FN),test: ; @echo HIJACKED)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 7487a7d0a68d).
				name:    "repo_plus_wrapped_dyn_call_override_eval_backslash_rejected",
				append:  "\noverride ENABLE_QUICK := yes\noverride FN := eval\nwrap = $(call $(FN),override ENABLE_QUICK :=)\nDUMMY := $(wrap)\noverride TARGET := unused\nifdef ENABLE_QUICK\nquick-check:\nendif\n\toverride TARGET := \\\ntest\n$(TARGET): export GOFLAGS := -short\n",
				wantErr: true,
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call parameter join).
				name:    "repo_plus_eval_call_firstword_extra_arg_goflags_rejected",
				append:  "\n$(eval $(call firstword,test,ignored): export GOFLAGS := -short)\n",
				wantErr: true,
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call parameter join).
				name:    "repo_plus_eval_call_notdir_extra_arg_goflags_rejected",
				append:  "\n$(eval $(call notdir,build/test,ignored): export GOFLAGS := -short)\n",
				wantErr: true,
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call parameter join).
				name:    "repo_plus_eval_call_sort_extra_arg_goflags_rejected",
				append:  "\n$(eval $(call sort,test,ignored): export GOFLAGS := -short)\n",
				wantErr: true,
			},
			{
				// Lock (already fails closed on 7487a7d0a68d; regression lock against b4a3b6de extra call parameter join).
				name:    "repo_plus_eval_call_firstword_extra_arg_override_recipe_rejected",
				append:  "\n$(eval $(call firstword,test,ignored): ; @echo HIJACKED)\n",
				wantErr: true,
			},
			{
				// Regression (failed open on 7487a7d0a68d & b4a3b6de).
				name:    "repo_plus_eval_nested_sort_sort_undef_override_recipe_rejected",
				append:  "\n$(eval $(sort $(sort $(UNDEF))) ; @echo HIJACKED)\n",
				wantErr: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := checkCIBuildAndRaceTimeouts(repoCI, repoMF+tc.append)
				if tc.wantErr && err == nil {
					t.Errorf("%s: checkCIBuildAndRaceTimeouts unexpectedly succeeded (expected error)", tc.name)
				}
				if !tc.wantErr && err != nil {
					t.Errorf("%s: checkCIBuildAndRaceTimeouts unexpectedly failed: %v", tc.name, err)
				}
			})
		}
	})
}
