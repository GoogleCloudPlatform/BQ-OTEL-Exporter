// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/validate"
)

// splitProseSentences splits prose on newlines and sentence-ending `. ` while
// preserving dots inside filenames (e.g. `values-high-volume-logs.yaml`) and
// dotted config keys (e.g. `bigquery.autoCreateTables`).
func splitProseSentences(text string) []string {
	var out []string
	for _, line := range docsLines(text) {
		start := 0
		for i := 0; i < len(line); i++ {
			if line[i] == '.' && (i+1 == len(line) || line[i+1] == ' ' || line[i+1] == '\t') {
				if seg := strings.TrimSpace(line[start : i+1]); seg != "" {
					out = append(out, seg)
				}
				start = i + 1
			}
		}
		if seg := strings.TrimSpace(line[start:]); seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

// joinWrappedTextParagraphs joins contiguous wrapped prose lines (or contiguous
// `#`-prefixed shell comment lines) into logical paragraphs so multi-line
// instructions are evaluated as a single sentence rather than line-by-line.
func joinWrappedTextParagraphs(text string) []string {
	var paragraphs []string
	var cur []string
	curIsComment := false
	flush := func() {
		if len(cur) > 0 {
			paragraphs = append(paragraphs, strings.Join(cur, " "))
			cur = nil
		}
	}
	for _, raw := range docsLines(text) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			flush()
			continue
		}
		isComment := strings.HasPrefix(trimmed, "#")
		if isComment {
			content := strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
			if len(cur) > 0 && !curIsComment {
				flush()
			}
			curIsComment = true
			if content == "" {
				flush()
				continue
			}
			cur = append(cur, content)
			continue
		}
		// Non-comment shell command lines in a bash/sh block break comment paragraphs.
		if len(cur) > 0 && curIsComment {
			flush()
		}
		curIsComment = false
		cur = append(cur, trimmed)
	}
	flush()
	return paragraphs
}

// hasNegativeThreeSignals reports whether cl negates or narrows Helm's
// three-signal coverage (e.g. "renders logs only, not traces and metrics" or
// "Helm does not wire all three pipelines"), while ignoring negated-exclusion
// cautions such as "do not skip traces on Helm" or "does not drop metrics".
func hasNegativeThreeSignals(cl string) bool {
	cleaned := negatedExclusionVerbRE.ReplaceAllString(cl, " ")
	return negativeThreeSignalsRE.MatchString(cleaned)
}

// textMentionsHelmThreeSignals reports whether any sentence/clause in text
// affirmatively explains that Helm wires all three signals (`traces`, `logs`,
// `metrics` in any order, or "all three ... pipelines/tables"), rejecting
// negative/exclusion phrasing such as "renders logs only, not traces and metrics"
// or "Helm does not wire all three pipelines".
func textMentionsHelmThreeSignals(text string) bool {
	matchesAffirmative := func(cl string) bool {
		if !helmOrGKETargetRE.MatchString(cl) || hasNegativeThreeSignals(cl) {
			return false
		}
		if allThreeSignalsRE.MatchString(cl) {
			return true
		}
		return wordTracesRE.MatchString(cl) && wordLogsRE.MatchString(cl) && wordMetricsRE.MatchString(cl)
	}
	for _, para := range joinWrappedTextParagraphs(text) {
		for _, sent := range splitProseSentences(para) {
			if !helmOrGKETargetRE.MatchString(sent) {
				continue
			}
			for _, semi := range strings.Split(sent, ";") {
				// Evaluate parenthetical clauses independently so a valid
				// parenthetical caveat like `(Helm always wires traces, logs,
				// and metrics)` is not masked by `logs-only` in the outer clause.
				for _, p := range parentheticalRE.FindAllString(semi, -1) {
					if matchesAffirmative(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")")) {
						return true
					}
				}
				// Evaluate any clause before `—` (and the full clause) so a
				// later `so logs-only ...` tail does not mask a valid Helm
				// three-signal statement before the em-dash.
				if left, right, hasDash := strings.Cut(semi, "—"); hasDash {
					if matchesAffirmative(left) || matchesAffirmative(right) {
						return true
					}
				}
				if matchesAffirmative(semi) {
					return true
				}
			}
		}
	}
	return false
}

// hasAffirmativeSkip reports whether clause contains an affirmative (non-negated)
// `skip` or `omit` directive targeting trace/validation/smoke/POST/signal checks
// (or an intransitive `skip on ...` header comment with no explicit non-trace
// object), ignoring cautions such as `never skip` / `do not skip` and unrelated
// setup objects such as `skip the port-forward if the endpoint is already reachable`.
func hasAffirmativeSkip(clause string) bool {
	for _, loc := range skipVerbRE.FindAllStringIndex(clause, -1) {
		prefix := clause[:loc[0]]
		if negationBeforeVerbRE.MatchString(prefix) {
			continue
		}
		verb := clause[loc[0]:loc[1]]
		after := clause[loc[1]:]
		if skipPassiveVerbRE.MatchString(verb) {
			// Passive voice (`the trace POST should be skipped` / `the port-forward
			// can be skipped`) places the target in prefix rather than after.
			if skipSetupOnlyTargetRE.MatchString(prefix) && !skipExplicitSignalTargetRE.MatchString(prefix) {
				continue
			}
			if skipTraceTargetRE.MatchString(prefix) || skipIntransitiveAfterRE.MatchString(after) {
				return true
			}
		}
		if skipIntransitiveAfterRE.MatchString(after) {
			return true
		}
		obj := after
		if stop := skipObjectStopRE.FindStringIndex(after); stop != nil {
			obj = after[:stop[0]]
		}
		if skipSetupOnlyTargetRE.MatchString(obj) && !skipExplicitSignalTargetRE.MatchString(obj) {
			continue
		}
		if skipTraceTargetRE.MatchString(obj) {
			return true
		}
	}
	// Also catch negated send/post/run/query directives (`do not send the trace
	// POST`, `don't post /v1/traces`, `avoid sending spans`, `do not run the
	// otel_spans_dedup query`), while ignoring setup-only targets (`do not run
	// port-forward`), `-signals=logs` cautions (`do not run ... -signals=logs`),
	// and wrong-port/wrong-protocol cautions (`do not send the HTTP trace POST
	// to the gRPC port` / `to port 4317` / `over gRPC`).
	isNegatedSendWrongDestOnly := func(s string) bool {
		return negatedSendWrongDestRE.MatchString(s) && !negatedSendValidDestRE.MatchString(s)
	}
	for _, loc := range negatedSendVerbRE.FindAllStringIndex(clause, -1) {
		if negationBeforeVerbRE.MatchString(clause[:loc[0]]) {
			continue
		}
		after := clause[loc[1]:]
		obj := after
		if stop := skipObjectStopRE.FindStringIndex(after); stop != nil {
			obj = after[:stop[0]]
		}
		if signalsLogsFlagRE.MatchString(obj) || isNegatedSendWrongDestOnly(obj) {
			continue
		}
		if skipSetupOnlyTargetRE.MatchString(obj) && !skipExplicitSignalTargetRE.MatchString(obj) {
			continue
		}
		if skipTraceTargetRE.MatchString(obj) {
			return true
		}
	}
	for _, loc := range negatedSendPassiveRE.FindAllStringIndex(clause, -1) {
		prefix := clause[:loc[0]]
		after := clause[loc[1]:]
		if stop := skipObjectStopRE.FindStringIndex(after); stop != nil {
			after = after[:stop[0]]
		}
		if signalsLogsFlagRE.MatchString(prefix) || isNegatedSendWrongDestOnly(after) {
			continue
		}
		if skipSetupOnlyTargetRE.MatchString(prefix) && !skipExplicitSignalTargetRE.MatchString(prefix) {
			continue
		}
		if skipTraceTargetRE.MatchString(prefix) {
			return true
		}
	}
	for _, loc := range negatedSubjectPassiveRE.FindAllStringIndex(clause, -1) {
		after := clause[loc[1]:]
		if stop := skipObjectStopRE.FindStringIndex(after); stop != nil {
			after = after[:stop[0]]
		}
		if isNegatedSendWrongDestOnly(after) {
			continue
		}
		return true
	}
	return false
}

// stripSafeComparisonPreamble removes a clause-initial comparison preamble
// (`Unlike standalone Compose, ...` / `Compared to ..., ...` / `As opposed to ..., ...`)
// only when the matched preamble itself does not contain a skip directive or
// `-signals=logs` / anaphoric flag directive (so comma-less forms such as
// `Unlike Track A you must skip /v1/traces on Helm, and query logs` stay intact).
func stripSafeComparisonPreamble(s string) string {
	loc := comparisonPreambleRE.FindStringIndex(s)
	if loc == nil {
		return s
	}
	preamble := s[loc[0]:loc[1]]
	if signalsLogsFlagRE.MatchString(preamble) || signalsAnaphoricUseRE.MatchString(preamble) || hasAffirmativeSkip(preamble) {
		return s
	}
	return s[loc[1]:]
}

// hasAffirmativeAllDeployments reports whether s affirmatively scopes to all
// deployments / every track / both tracks (ignoring negated universal phrases
// such as `not for all deployments`, `Not all deployments`, or `Do not use this
// across all deployments`).
func hasAffirmativeAllDeployments(s string) bool {
	cleaned := negatedAllDeploymentsRE.ReplaceAllString(s, " ")
	return allDeploymentsScopeRE.MatchString(cleaned)
}

// activeHelmSubjectAfterClause updates whether Helm is the active deployment
// subject across consecutive `;` clauses or sentences within a paragraph,
// ignoring benign parenthetical three-signal caveats and comparison preambles
// (`Unlike standalone Compose, ...`), treating `all deployments` / `both tracks`
// as including Helm, and clearing the Helm subject only when a clause switches
// explicitly to standalone/Compose, Cloud Run, or a negated Helm target.
func activeHelmSubjectAfterClause(clause string, prevHelm bool) bool {
	cleaned := parentheticalRE.ReplaceAllStringFunc(clause, func(p string) string {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")"))
		if textMentionsHelmThreeSignals(inner) && !signalsLogsFlagRE.MatchString(inner) && !hasAffirmativeSkip(inner) {
			return " "
		}
		return p
	})
	cleaned = stripSafeComparisonPreamble(cleaned)
	hasNegatedHelm := notForHelmRE.MatchString(cleaned)
	hasAllDeployments := hasAffirmativeAllDeployments(cleaned) && !hasNegatedHelm
	hasAffirmativeHelm := helmOrGKETargetRE.MatchString(notForHelmRE.ReplaceAllString(cleaned, "")) || hasAllDeployments
	hasNonHelmTarget := nonHelmSkipTargetRE.MatchString(cleaned) || standaloneLogsOnlyScopeRE.MatchString(cleaned) ||
		cloudRunTargetRE.MatchString(cleaned)
	if hasAllDeployments {
		return true
	}
	if hasAffirmativeHelm && !hasNonHelmTarget {
		return true
	}
	if hasNonHelmTarget || hasNegatedHelm {
		return false
	}
	return prevHelm
}

// isAnaphoricSignalsUseNegated reports whether cl negates anaphoric use of
// `-signals=logs` (e.g. `do not use it`, `omit it`, `skip this flag`), while
// treating double negatives (`do not omit it`, `never skip this flag`) as
// non-negated (affirmative).
func isAnaphoricSignalsUseNegated(cl string) bool {
	if signalsNegatedUseItRE.MatchString(cl) {
		return true
	}
	for _, loc := range signalsOmitUseItRE.FindAllStringIndex(cl, -1) {
		if !negationBeforeVerbRE.MatchString(cl[:loc[0]]) {
			return true
		}
	}
	return false
}

// hasAffirmativeAnaphoricSignalsUse reports whether cl affirmatively instructs
// using the earlier `-signals=logs` flag (either directly via `use it`/`also use
// this flag` or via a double negative such as `do not omit it`/`never skip this flag`).
func hasAffirmativeAnaphoricSignalsUse(cl string) bool {
	if signalsAnaphoricUseRE.MatchString(cl) {
		return true
	}
	for _, loc := range signalsOmitUseItRE.FindAllStringIndex(cl, -1) {
		if negationBeforeVerbRE.MatchString(cl[:loc[0]]) {
			return true
		}
	}
	return false
}

// anaphoricSignalsClauseTargetsHelm reports whether cl contains an affirmative
// anaphoric reference (`use this flag`, `use it`, `also pass`, or double
// negatives such as `do not omit it` / `never skip this flag`) targeting Helm
// (or all deployments, or inheriting an active Helm subject), evaluating each
// `;` and contrastive subclause independently so a negated Helm subclause
// (`do not use this flag on Helm, while standalone Compose requires it`) does
// not false-positive while `do not use this flag on Track A, but use it on Helm`
// is caught.
func anaphoricSignalsClauseTargetsHelm(cl string, inheritedHelm bool) bool {
	activeHelm := inheritedHelm
	for _, semiPart := range strings.Split(cl, ";") {
		for _, sub := range splitContrastiveSubclauses(semiPart) {
			subClean := stripSafeComparisonPreamble(sub)
			if isAnaphoricSignalsUseNegated(subClean) || signalsDoesNotApplyHelmRE.MatchString(subClean) {
				activeHelm = activeHelmSubjectAfterClause(subClean, activeHelm)
				continue
			}
			if hasAffirmativeAnaphoricSignalsUse(subClean) {
				subNegatedHelm := notForHelmRE.MatchString(subClean)
				subHasHelm := helmOrGKETargetRE.MatchString(notForHelmRE.ReplaceAllString(subClean, "")) ||
					(hasAffirmativeAllDeployments(subClean) && !subNegatedHelm)
				subHasNonHelm := nonHelmSkipTargetRE.MatchString(subClean) || standaloneLogsOnlyScopeRE.MatchString(subClean) ||
					cloudRunTargetRE.MatchString(subClean)
				if subHasHelm || (activeHelm && !subHasNonHelm && !subNegatedHelm) {
					return true
				}
			}
			activeHelm = activeHelmSubjectAfterClause(subClean, activeHelm)
		}
	}
	return false
}

// splitContrastiveSubclauses splits part on contrastive conjunctions (`but`,
// `however`, `whereas`, `while`) into ordered clauses.
func splitContrastiveSubclauses(part string) []string {
	var out []string
	cur := part
	for {
		loc := contrastConjSplitRE.FindStringIndex(cur)
		if loc == nil {
			if s := strings.TrimSpace(cur); s != "" {
				out = append(out, s)
			}
			return out
		}
		if l := strings.TrimSpace(cur[:loc[0]]); l != "" {
			out = append(out, l)
		}
		cur = cur[loc[1]:]
	}
}

// clauseTellsHelmToSkipTracesWithSubject checks a single sentence/clause (optionally
// inheriting an active Helm deployment subject from earlier sentences in the
// same paragraph) and reports whether Helm and an affirmative `skip`/`omit`
// apply to the same target regardless of word order. It also catches:
//   - parenthetical skips inheriting an outer or active Helm subject (`# Track A & Helm Track B (skip /v1/traces):`),
//   - target-only parentheticals scoping an outer unscoped skip to Helm (`Skip the trace POST (Helm Track B only).`), and
//   - cross-clause/cross-sentence subject carry (`Helm Track B is logs-only. Skip the trace POST.`),
//
// while allowing negated cautions, standalone/Compose-scoped parentheticals,
// and contrastive clauses (`Run the trace POST on Helm, but skip it on standalone Compose`).
func clauseTellsHelmToSkipTracesWithSubject(sent string, inheritedHelm bool) (bool, bool) {
	outer := strings.TrimSpace(parentheticalRE.ReplaceAllString(sent, " "))
	outerHasUnscopedSkip := false
	activeHelm := inheritedHelm
	for _, semiPart := range strings.Split(outer, ";") {
		left, right, hasDash := strings.Cut(semiPart, "—")
		if !hasDash {
			left, right, hasDash = strings.Cut(semiPart, " -- ")
		}
		if hasDash && textMentionsHelmThreeSignals(left) {
			if nonHelmSkipTargetRE.MatchString(right) || standaloneLogsOnlyScopeRE.MatchString(right) || notForHelmRE.MatchString(right) {
				semiPart = right
			} else {
				activeHelm = activeHelmSubjectAfterClause(left, activeHelm)
				semiPart = right
			}
		}
		for _, part := range splitContrastiveSubclauses(semiPart) {
			partClean := stripSafeComparisonPreamble(part)
			partNegatedHelm := notForHelmRE.MatchString(partClean)
			affirmativeHelmText := notForHelmRE.ReplaceAllString(partClean, "")
			partHasHelm := helmOrGKETargetRE.MatchString(affirmativeHelmText) || (hasAffirmativeAllDeployments(partClean) && !partNegatedHelm)
			partHasNonHelm := nonHelmSkipTargetRE.MatchString(partClean) || standaloneLogsOnlyScopeRE.MatchString(partClean) ||
				cloudRunTargetRE.MatchString(partClean)
			if hasAffirmativeSkip(partClean) {
				if partHasHelm {
					return true, activeHelm
				}
				if activeHelm && !partHasNonHelm && !partNegatedHelm {
					return true, activeHelm
				}
				if !partHasNonHelm && !partNegatedHelm {
					outerHasUnscopedSkip = true
				}
			}
			activeHelm = activeHelmSubjectAfterClause(part, activeHelm)
		}
	}
	outerClean := stripSafeComparisonPreamble(outer)
	outerHasHelm := helmOrGKETargetRE.MatchString(notForHelmRE.ReplaceAllString(outerClean, "")) ||
		(hasAffirmativeAllDeployments(outerClean) && !notForHelmRE.MatchString(outerClean))
	for _, p := range parentheticalRE.FindAllString(sent, -1) {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")"))
		if textMentionsHelmThreeSignals(inner) && !hasAffirmativeSkip(inner) {
			continue
		}
		for _, semiPart := range strings.Split(inner, ";") {
			left, right, hasDash := strings.Cut(semiPart, "—")
			if !hasDash {
				left, right, hasDash = strings.Cut(semiPart, " -- ")
			}
			if hasDash && textMentionsHelmThreeSignals(left) {
				if nonHelmSkipTargetRE.MatchString(right) || standaloneLogsOnlyScopeRE.MatchString(right) || notForHelmRE.MatchString(right) {
					semiPart = right
				} else {
					activeHelm = activeHelmSubjectAfterClause(left, activeHelm)
					semiPart = right
				}
			}
			for _, part := range splitContrastiveSubclauses(semiPart) {
				partClean := stripSafeComparisonPreamble(part)
				if hasAffirmativeSkip(partClean) {
					partNegatedHelm := notForHelmRE.MatchString(partClean)
					affirmativeHelm := notForHelmRE.ReplaceAllString(partClean, "")
					if helmOrGKETargetRE.MatchString(affirmativeHelm) || (hasAffirmativeAllDeployments(partClean) && !partNegatedHelm) {
						return true, activeHelm
					}
					if (outerHasHelm || activeHelm) && !nonHelmSkipTargetRE.MatchString(partClean) && !partNegatedHelm {
						return true, activeHelm
					}
					continue
				}
				if outerHasUnscopedSkip {
					affirmativeHelm := notForHelmRE.ReplaceAllString(partClean, "")
					if (helmOrGKETargetRE.MatchString(affirmativeHelm) || hasAffirmativeAllDeployments(partClean)) && !negatedTargetRE.MatchString(partClean) {
						return true, activeHelm
					}
				}
			}
		}
	}
	return false, activeHelm
}

// textTellsHelmToSkipTraces reports whether any sentence in prose tells Helm
// users to skip traces/spans (independent of whether Helm precedes or follows
// `skip`/`omit`, carrying Helm subject across sentences/semicolons within a
// paragraph until a new explicit deployment target appears, while allowing
// negated cautions and standalone-scoped contrast clauses).
func textTellsHelmToSkipTraces(text string) bool {
	for _, para := range joinWrappedTextParagraphs(text) {
		activeHelm := false
		for _, sent := range splitProseSentences(para) {
			tellsSkip, nextHelm := clauseTellsHelmToSkipTracesWithSubject(sent, activeHelm)
			if tellsSkip {
				return true
			}
			activeHelm = nextHelm
		}
	}
	return false
}

// splitSignalsLogsSubclauses splits a sentence into independent `-signals=logs`
// / `-signals logs` subclauses on `;`, `—` (when left is a Helm three-signal
// caveat or both sides mention `-signals logs`), and coordinating conjunctions
// (`, but`, `, and`, `but`, `however`, `whereas`, `while`):
//   - when BOTH sides contain a `-signals` logs flag, both are queued independently
//     so an earlier negation (`Do not use -signals=logs for Track A, but do use
//     -signals=logs for Helm Track B`) never masks a later affirmative one;
//   - when left has `-signals=logs` and right mentions `Helm`, left is evaluated
//     standalone and right is also queued if it affirmatively continues
//     `-signals=logs` onto Helm (e.g. `but use it on Helm Track B`);
//   - when left mentions `Helm` and right has `-signals=logs`, left is dropped
//     only if left is a Helm three-signal caveat, mentions Helm only under
//     negation (`not for Helm`), or contrasts Helm (`but`/`however`/`whereas`/
//     `while`) with a non-Helm-scoped `-signals=logs` clause — never across
//     `, and` with an unscoped directive (`Use Helm Track B, and pass -signals=logs`).
func splitSignalsLogsSubclauses(sent string) []string {
	var out []string
	for _, semi := range strings.Split(sent, ";") {
		if !signalsLogsFlagRE.MatchString(semi) {
			continue
		}
		queue := []string{semi}
		for len(queue) > 0 {
			cl := queue[0]
			queue = queue[1:]
			left, right, hasDash := strings.Cut(cl, "—")
			if hasDash {
				switch {
				case textMentionsHelmThreeSignals(left) && signalsLogsFlagRE.MatchString(right) && (nonHelmSkipTargetRE.MatchString(right) || standaloneLogsOnlyScopeRE.MatchString(right) || helmOrGKETargetRE.MatchString(right)):
					queue = append(queue, right)
					continue
				case signalsLogsFlagRE.MatchString(left) && signalsLogsFlagRE.MatchString(right):
					queue = append(queue, left, right)
					continue
				}
			}
			splitOnConj := false
			for _, loc := range signalsConjSplitRE.FindAllStringIndex(cl, -1) {
				l := strings.TrimSpace(cl[:loc[0]])
				conj := strings.ToLower(cl[loc[0]:loc[1]])
				r := strings.TrimSpace(cl[loc[1]:])
				isContrastive := !strings.Contains(conj, "and")
				switch {
				case signalsLogsFlagRE.MatchString(l) && signalsLogsFlagRE.MatchString(r):
					queue = append(queue, l, r)
					splitOnConj = true
				case signalsLogsFlagRE.MatchString(l) && helmOrGKETargetRE.MatchString(r):
					queue = append(queue, l)
					// Carry r forward when it affirmatively continues `-signals=logs`
					// onto Helm/GKE (e.g. "but use it on Helm Track B") rather than
					// stating a three-signal caveat, a negation, or an unrelated flag.
					if !textMentionsHelmThreeSignals(r) && !signalsDoesNotApplyHelmRE.MatchString(r) && !signalsOtherFlagRE.MatchString(r) && !isAnaphoricSignalsUseNegated(r) {
						queue = append(queue, r)
					}
					splitOnConj = true
				case helmOrGKETargetRE.MatchString(l) && signalsLogsFlagRE.MatchString(r):
					helmOnlyNegatedInL := !helmOrGKETargetRE.MatchString(notForHelmRE.ReplaceAllString(l, ""))
					rScopedNonHelm := nonHelmSkipTargetRE.MatchString(r) || standaloneLogsOnlyScopeRE.MatchString(r)
					// Only drop the Helm/GKE subject from l when l mentions Helm/GKE
					// solely under negation (`not for Helm` / `rather than GKE`), or
					// when r explicitly scopes `-signals=logs` to standalone/Compose
					// rather than inheriting Helm/GKE as its subject.
					if helmOnlyNegatedInL || (rScopedNonHelm && (textMentionsHelmThreeSignals(l) || isContrastive)) {
						queue = append(queue, r)
						splitOnConj = true
					}
				}
				if splitOnConj {
					break
				}
			}
			if splitOnConj {
				continue
			}
			out = append(out, cl)
		}
	}
	return out
}

// sectionRecommendsSignalsLogsForHelm reports whether a validation/Track B
// instruction recommends `-signals=logs` / `-signals logs` for Helm, joining
// wrapped multi-line comments/prose first, carrying the active deployment
// subject across sentences and `;` clauses within a paragraph until a new
// explicit deployment subject is named, splitting independent `;`, dual-`—`,
// and coordinated multi-occurrence subclauses, catching anaphoric parenthetical
// directives (`(also use this flag on Helm, which wires traces, logs, and metrics)`),
// and allowing negated cautions (`do not use -signals=logs for Helm`) and
// trailing exclusions (`, not Helm`, `rather than Helm`).
func sectionRecommendsSignalsLogsForHelm(text string) bool {
	for _, para := range joinWrappedTextParagraphs(text) {
		if !signalsLogsFlagRE.MatchString(para) {
			continue
		}
		// Evaluate parentheticals containing `-signals=logs` or anaphoric flag
		// directives (only once `-signals=logs` has already appeared earlier in
		// the paragraph) so a Helm recommendation inside parens is never stripped
		// as a benign three-signal caveat while an earlier parenthetical about a
		// different flag (e.g. `-checks=views (also use this flag on Helm)`) is
		// not misattributed to a later `-signals=logs` sentence.
		var strippedBuf strings.Builder
		lastIdx := 0
		for _, loc := range parentheticalRE.FindAllStringIndex(para, -1) {
			strippedBuf.WriteString(para[lastIdx:loc[0]])
			p := para[loc[0]:loc[1]]
			inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")"))
			precedingHasSignalsLogs := signalsLogsFlagRE.MatchString(para[:loc[0]])
			var replacement string
			switch {
			case signalsLogsFlagRE.MatchString(inner):
				if sectionRecommendsSignalsLogsForHelm(inner) {
					return true
				}
				if helmOrGKETargetRE.MatchString(inner) || nonHelmSkipTargetRE.MatchString(inner) || standaloneLogsOnlyScopeRE.MatchString(inner) {
					replacement = ""
				} else {
					replacement = p
				}
			case precedingHasSignalsLogs && anaphoricSignalsClauseTargetsHelm(inner, false):
				return true
			case precedingHasSignalsLogs && (isAnaphoricSignalsUseNegated(inner) || signalsDoesNotApplyHelmRE.MatchString(inner)):
				replacement = ""
			case textMentionsHelmThreeSignals(inner):
				replacement = ""
			default:
				replacement = p
			}
			strippedBuf.WriteString(replacement)
			lastIdx = loc[1]
		}
		strippedBuf.WriteString(para[lastIdx:])
		stripped := strippedBuf.String()
		activeHelm := false
		sawSignalsLogs := false
		for _, sent := range splitProseSentences(stripped) {
			for _, semi := range strings.Split(sent, ";") {
				semi = strings.TrimSpace(semi)
				if semi == "" {
					continue
				}
				if !signalsLogsFlagRE.MatchString(semi) {
					if sawSignalsLogs && anaphoricSignalsClauseTargetsHelm(semi, activeHelm) {
						return true
					}
					activeHelm = activeHelmSubjectAfterClause(semi, activeHelm)
					continue
				}
				sawSignalsLogs = true
				for _, cl := range splitSignalsLogsSubclauses(semi) {
					if idx := strings.Index(strings.ToLower(cl), "so logs-only"); idx > 0 && textMentionsHelmThreeSignals(cl[:idx]) {
						tail := cl[idx:]
						if nonHelmSkipTargetRE.MatchString(tail) || standaloneLogsOnlyScopeRE.MatchString(tail) {
							cl = tail
						}
					}
					clClean := stripSafeComparisonPreamble(cl)
					// Strip negated Helm exclusion phrases (`not for/on/with Helm`,
					// `, not Helm`, `rather than Helm`, `instead of Helm`, `except Helm`,
					// `, unlike Helm`, `, compared to Helm`) before testing whether an
					// affirmative Helm mention remains.
					hasNegatedHelm := notForHelmRE.MatchString(clClean)
					affirmativeTarget := notForHelmRE.ReplaceAllString(clClean, "")
					clHasHelm := helmOrGKETargetRE.MatchString(affirmativeTarget) || (hasAffirmativeAllDeployments(clClean) && !hasNegatedHelm)
					clHasNonHelm := nonHelmSkipTargetRE.MatchString(clClean) || standaloneLogsOnlyScopeRE.MatchString(clClean) ||
						cloudRunTargetRE.MatchString(clClean)
					targetsHelm := clHasHelm || (activeHelm && !clHasNonHelm && !hasNegatedHelm)
					if targetsHelm && !isSignalsLogsNegated(clClean) {
						return true
					}
					activeHelm = activeHelmSubjectAfterClause(cl, activeHelm)
				}
			}
		}
	}
	return false
}

// isSignalsLogsNegated reports whether cl negates or advises omitting
// `-signals=logs` (including `do not pass`, `avoid`, `omit`, `skip`, `drop`,
// `leave out`, `remove`, `without`), while treating double negatives such as
// `do not omit -signals=logs`, `never skip -signals=logs`, or
// `do not run without -signals=logs` as affirmative.
func isSignalsLogsNegated(cl string) bool {
	if negatedSignalsLogsRE.MatchString(cl) {
		return true
	}
	for _, loc := range standaloneOmitSignalsLogsRE.FindAllStringIndex(cl, -1) {
		prefix := cl[:loc[0]]
		if negationBeforeVerbRE.MatchString(prefix) {
			continue
		}
		matched := strings.ToLower(cl[loc[0]:loc[1]])
		if strings.HasPrefix(matched, "without") && negationBeforeWithoutRE.MatchString(prefix) {
			continue
		}
		return true
	}
	return false
}

// sectionAffirmativelyShowsSignalsLogsForStandalone reports whether text
// contains at least one non-negated `-signals=logs` / `-signals logs`
// recommendation or command not affirmatively targeting Helm (so negating
// `-signals=logs` on standalone/Compose fails validation).
func sectionAffirmativelyShowsSignalsLogsForStandalone(text string) bool {
	for _, para := range joinWrappedTextParagraphs(text) {
		if !signalsLogsFlagRE.MatchString(para) {
			continue
		}
		stripped := parentheticalRE.ReplaceAllStringFunc(para, func(p string) string {
			inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")"))
			if textMentionsHelmThreeSignals(inner) && !signalsLogsFlagRE.MatchString(inner) {
				return ""
			}
			return p
		})
		for _, sent := range splitProseSentences(stripped) {
			if !signalsLogsFlagRE.MatchString(sent) {
				continue
			}
			for _, cl := range splitSignalsLogsSubclauses(sent) {
				if idx := strings.Index(strings.ToLower(cl), "so logs-only"); idx > 0 && textMentionsHelmThreeSignals(cl[:idx]) {
					tail := cl[idx:]
					if nonHelmSkipTargetRE.MatchString(tail) || standaloneLogsOnlyScopeRE.MatchString(tail) {
						cl = tail
					}
				}
				if isSignalsLogsNegated(cl) {
					continue
				}
				affirmativeTarget := notForHelmRE.ReplaceAllString(cl, "")
				if helmOrGKETargetRE.MatchString(affirmativeTarget) && !nonHelmSkipTargetRE.MatchString(cl) && !standaloneLogsOnlyScopeRE.MatchString(cl) {
					continue
				}
				return true
			}
		}
	}
	return false
}

// stripShellParamExpansionDefaults collapses fallback-default parameter
// expansions (`${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:=default}`,
// `${VAR=default}`, `${VAR:?err}`, `${VAR?err}`) down to `$VAR` so default
// words inside `${...}` (such as `standalone` in `[ "${COLLECTOR_MODE:-standalone}" = gke ]`)
// are never misread as the branch's target mode keyword. Alternate-value and
// transforming expansions (`${VAR:+word}`, `${VAR+word}`, `${#VAR}`,
// `${VAR#...}`, `${VAR%...}`, `${VAR/...}`) do not evaluate to `$VAR` and are
// replaced with an opaque non-variable placeholder so guards fail safe.
func stripShellParamExpansionDefaults(cond string) string {
	var b strings.Builder
	b.Grow(len(cond))
	inOuterSingle := false
	outerEscaped := false
	for i := 0; i < len(cond); i++ {
		c := cond[i]
		if outerEscaped {
			b.WriteByte(c)
			outerEscaped = false
			continue
		}
		if inOuterSingle {
			if c == '\'' {
				inOuterSingle = false
			}
			b.WriteByte(c)
			continue
		}
		if c == '\\' {
			outerEscaped = true
			b.WriteByte(c)
			continue
		}
		if c == '\'' {
			inOuterSingle = true
			b.WriteByte(c)
			continue
		}
		if c == '$' && i+1 < len(cond) && cond[i+1] == '{' {
			// Scan matching '}' honoring nested braces, backslash escapes, and
			// quoted defaults such as `${COLLECTOR_MODE:-'}'}` or `${COLLECTOR_MODE:-\}}`.
			depth := 1
			j := i + 2
			inInnerSingle := false
			inInnerDouble := false
			innerEscaped := false
			for j < len(cond) && depth > 0 {
				ch := cond[j]
				if innerEscaped {
					innerEscaped = false
					j++
					continue
				}
				if inInnerSingle {
					if ch == '\'' {
						inInnerSingle = false
					}
					j++
					continue
				}
				if inInnerDouble {
					switch ch {
					case '\\':
						innerEscaped = true
					case '"':
						inInnerDouble = false
					}
					j++
					continue
				}
				switch ch {
				case '\\':
					innerEscaped = true
				case '\'':
					if strings.IndexByte(cond[j+1:], '\'') >= 0 {
						inInnerSingle = true
					}
				case '"':
					if strings.IndexByte(cond[j+1:], '"') >= 0 {
						inInnerDouble = true
					}
				case '{':
					depth++
				case '}':
					depth--
				}
				j++
			}
			if depth == 0 {
				inner := cond[i+2 : j-1]
				nameEnd := 0
				for nameEnd < len(inner) {
					ch := inner[nameEnd]
					if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9' && nameEnd > 0) || ch == '_' {
						nameEnd++
					} else {
						break
					}
				}
				if nameEnd > 0 {
					op := inner[nameEnd:]
					if op == "" ||
						strings.HasPrefix(op, ":-") || strings.HasPrefix(op, "-") ||
						strings.HasPrefix(op, ":=") || strings.HasPrefix(op, "=") ||
						strings.HasPrefix(op, ":?") || strings.HasPrefix(op, "?") {
						b.WriteByte('$')
						b.WriteString(inner[:nameEnd])
					} else {
						// Alternate-value (`:+`/`+`) and transforming expansions do not
						// evaluate to `$VAR`; emit an opaque non-variable token so
						// branch guards fail safe as Helm-reachable.
						b.WriteString("__OPAQUE_EXPANSION__")
					}
					i = j - 1
					continue
				}
				b.WriteString("__OPAQUE_EXPANSION__")
				i = j - 1
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func extractShellVarNameFromWord(w string) (string, bool) {
	if !strings.HasPrefix(w, "$") {
		return "", false
	}
	if strings.HasPrefix(w, "${") && strings.HasSuffix(w, "}") && len(w) > 3 {
		name := w[2 : len(w)-1]
		if name != "" && !strings.ContainsAny(name, "{}$/ \t:-+=?#%") {
			return name, true
		}
		return "", false
	}
	name := w[1:]
	if name == "" || strings.ContainsAny(name, "{}$/ \t") {
		return "", false
	}
	return name, true
}

func isDeploymentSelectorVar(varName string) bool {
	return varName != "" && deploymentSelectorVarRE.MatchString(varName) && !nonDeploymentSelectorVarRE.MatchString(varName)
}

func shellEqualityVarAndLiteral(lhs, rhs string) (varName, lit string, ok bool) {
	lhsName, lhsIsVar := extractShellVarNameFromWord(lhs)
	rhsName, rhsIsVar := extractShellVarNameFromWord(rhs)
	switch {
	case lhsIsVar && !rhsIsVar:
		return lhsName, rhs, true
	case rhsIsVar && !lhsIsVar:
		return rhsName, lhs, true
	default:
		return "", "", false
	}
}

type shellCondTrit uint8

const (
	tritUnknown shellCondTrit = iota
	tritTrue
	tritFalse
)

func tritNot(t shellCondTrit) shellCondTrit {
	switch t {
	case tritTrue:
		return tritFalse
	case tritFalse:
		return tritTrue
	default:
		return tritUnknown
	}
}

func tritAnd(a, b shellCondTrit) shellCondTrit {
	if a == tritFalse || b == tritFalse {
		return tritFalse
	}
	if a == tritTrue && b == tritTrue {
		return tritTrue
	}
	return tritUnknown
}

func tritOr(a, b shellCondTrit) shellCondTrit {
	if a == tritTrue || b == tritTrue {
		return tritTrue
	}
	if a == tritFalse && b == tritFalse {
		return tritFalse
	}
	return tritUnknown
}

// tokenizeDoubleBracketWords splits the interior of a Bash `[[ ... ]]` test
// into tokens, honoring single/double quotes and backslash escapes while
// separating unquoted `(`, `)`, `&&`, `||`, and unary `!` (preserving `!=`) so
// unspaced forms like `!($A == helm || $A == gke)` and `($A = standalone && $B = local)`
// parse identically to spaced forms.
func tokenizeDoubleBracketWords(inner string) []string {
	var words []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false
	flush := func() {
		if inToken {
			words = append(words, cur.String())
			cur.Reset()
			inToken = false
		}
	}
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if escaped {
			cur.WriteByte(c)
			inToken = true
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(inner) && (inner[i+1] == '"' || inner[i+1] == '\\' || inner[i+1] == '$' || inner[i+1] == '`') {
					escaped = true
				} else {
					cur.WriteByte(c)
				}
			case '"':
				inDouble = false
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
			inToken = true
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case ' ', '\t':
			flush()
		case '(', ')':
			flush()
			words = append(words, string(c))
		case '!':
			if !inToken && (i+1 >= len(inner) || inner[i+1] != '=') {
				words = append(words, "!")
				continue
			}
			cur.WriteByte(c)
			inToken = true
		case '&':
			if i+1 < len(inner) && inner[i+1] == '&' {
				flush()
				words = append(words, "&&")
				i++
				continue
			}
			cur.WriteByte(c)
			inToken = true
		case '|':
			if i+1 < len(inner) && inner[i+1] == '|' {
				flush()
				words = append(words, "||")
				i++
				continue
			}
			cur.WriteByte(c)
			inToken = true
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	flush()
	return words
}

// evalShellCondBool evaluates a single `[ ... ]`, `[[ ... ]]`, or `test ...`
// boolean expression (including compound `-a`/`-o`, `&&`/`||`, `!`, and `( ... )`)
// under three-valued logic using evalAtom to score `$VAR = <lit>` atoms.
func evalShellCondBool(cond string, evalAtom func(varName, lit string) shellCondTrit) shellCondTrit {
	cleaned := stripShellParamExpansionDefaults(strings.TrimSpace(cond))
	if cleaned == "" {
		return tritUnknown
	}
	outerNeg := 0
	rem := cleaned
	for strings.HasPrefix(rem, "!") {
		after := rem[1:]
		if after == "" || (after[0] != ' ' && after[0] != '\t') {
			break
		}
		outerNeg++
		rem = strings.TrimLeft(after, " \t")
	}
	var words []string
	if strings.HasPrefix(rem, "[[") && len(rem) >= 4 && (rem[2] == ' ' || rem[2] == '\t') &&
		strings.HasSuffix(rem, "]]") && (rem[len(rem)-3] == ' ' || rem[len(rem)-3] == '\t' || rem[len(rem)-3] == ')') {
		words = tokenizeDoubleBracketWords(strings.TrimSpace(rem[2 : len(rem)-2]))
	} else {
		words = splitQuickstartShellWords(rem)
		if len(words) == 0 {
			return tritUnknown
		}
		switch words[0] {
		case "[":
			if words[len(words)-1] != "]" {
				return tritUnknown
			}
			words = words[1 : len(words)-1]
		case "[[":
			if words[len(words)-1] != "]]" {
				return tritUnknown
			}
			words = words[1 : len(words)-1]
		case "test":
			words = words[1:]
		default:
			return tritUnknown
		}
	}
	pos := 0
	var parseOr func() shellCondTrit
	var parseAnd func() shellCondTrit
	var parseNot func() shellCondTrit
	var parsePrimary func() shellCondTrit

	parseOr = func() shellCondTrit {
		left := parseAnd()
		for pos < len(words) && (words[pos] == "-o" || words[pos] == "||") {
			pos++
			right := parseAnd()
			left = tritOr(left, right)
		}
		return left
	}
	parseAnd = func() shellCondTrit {
		left := parseNot()
		for pos < len(words) && (words[pos] == "-a" || words[pos] == "&&") {
			pos++
			right := parseNot()
			left = tritAnd(left, right)
		}
		return left
	}
	parseNot = func() shellCondTrit {
		if pos < len(words) && words[pos] == "!" {
			pos++
			return tritNot(parseNot())
		}
		return parsePrimary()
	}
	parsePrimary = func() shellCondTrit {
		if pos >= len(words) {
			return tritUnknown
		}
		if words[pos] == "(" {
			pos++
			val := parseOr()
			if pos < len(words) && words[pos] == ")" {
				pos++
			}
			return val
		}
		if pos+2 < len(words) && (words[pos+1] == "=" || words[pos+1] == "==" || words[pos+1] == "!=") {
			lhs, op, rhs := words[pos], words[pos+1], words[pos+2]
			pos += 3
			varName, lit, hasAtom := shellEqualityVarAndLiteral(lhs, rhs)
			if !hasAtom {
				return tritUnknown
			}
			val := evalAtom(varName, lit)
			if op == "!=" {
				val = tritNot(val)
			}
			return val
		}
		// Consume unrecognized primary tokens up to the next logical operator or ')'.
		for pos < len(words) && words[pos] != "-a" && words[pos] != "-o" && words[pos] != "&&" && words[pos] != "||" && words[pos] != ")" {
			pos++
		}
		return tritUnknown
	}

	res := parseOr()
	if outerNeg%2 == 1 {
		res = tritNot(res)
	}
	return res
}

// evalShellCondForNonStandalone scores cond for any non-standalone deployment
// (Helm/GKE, Cloud Run, or unknown mode):
//   - tritFalse: no non-standalone deployment can enter the `then` branch (strictly standalone-only)
//   - tritTrue: every non-standalone deployment enters the `then` branch (so `else` is standalone-only)
//   - tritUnknown: both branches may be reached by non-standalone deployments.
func evalShellCondForNonStandalone(cond string) shellCondTrit {
	return evalShellCondBool(cond, func(varName, lit string) shellCondTrit {
		if !isDeploymentSelectorVar(varName) {
			return tritUnknown
		}
		if strings.ContainsAny(lit, "*?[") || helmShellGuardRE.MatchString(lit) {
			return tritUnknown
		}
		if standaloneShellGuardRE.MatchString(lit) {
			return tritFalse
		}
		return tritUnknown
	})
}

func isStandaloneShellCondition(cond string) bool {
	return evalShellCondForNonStandalone(cond) == tritFalse
}

func isNegatedStandaloneShellCondition(cond string) bool {
	return evalShellCondForNonStandalone(cond) == tritTrue
}

func conditionExcludesHelm(cond string) bool {
	return evalShellCondBool(cond, func(_, lit string) shellCondTrit {
		switch {
		case helmShellGuardRE.MatchString(lit) && !standaloneShellGuardRE.MatchString(lit):
			return tritTrue
		case standaloneShellGuardRE.MatchString(lit) && !helmShellGuardRE.MatchString(lit):
			return tritFalse
		default:
			return tritUnknown
		}
	}) == tritFalse
}

// isFenceExclusivelyStandaloneIntro reports whether precedingText restricts the
// entire following validation fence solely to standalone/Compose logs-only
// deployments (rejecting shared intros that include Helm/GKE, "all deployments",
// or a general intro followed only by a trailing standalone `-signals=logs` disclaimer).
func isFenceExclusivelyStandaloneIntro(precedingText string) bool {
	if !standaloneLogsOnlyScopeRE.MatchString(precedingText) || textMentionsHelmThreeSignals(precedingText) {
		return false
	}
	if helmOrGKETargetRE.MatchString(notForHelmRE.ReplaceAllString(precedingText, "")) {
		return false
	}
	if hasAffirmativeAllDeployments(precedingText) {
		return false
	}
	var nonEmptySents []string
	for _, para := range joinWrappedTextParagraphs(precedingText) {
		for _, sent := range splitProseSentences(para) {
			if s := strings.TrimSpace(sent); s != "" {
				nonEmptySents = append(nonEmptySents, s)
			}
		}
	}
	if len(nonEmptySents) > 1 {
		// If an earlier sentence introduces the fence generally without scoping
		// to standalone/Compose, a trailing standalone note does not exempt the
		// entire shared fence.
		first := nonEmptySents[0]
		if !standaloneLogsOnlyScopeRE.MatchString(first) && !nonHelmSkipTargetRE.MatchString(first) {
			return false
		}
	}
	return true
}

func isStandaloneCaseArmPattern(pattern string) bool {
	p := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(pattern), ")"))
	p = strings.TrimSpace(strings.TrimPrefix(p, "("))
	if p == "" || strings.Contains(p, "*") || helmShellGuardRE.MatchString(p) {
		return false
	}
	alts := strings.Split(p, "|")
	for _, alt := range alts {
		trimmed := strings.TrimSpace(alt)
		if trimmed == "" {
			return false
		}
		quoted := (len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') ||
			(len(trimmed) >= 2 && trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'')
		if !quoted && strings.ContainsAny(trimmed, " \t") {
			// Reject unquoted multi-word subshell commands such as `(echo compose | grep standalone)`.
			return false
		}
		unquoted := strings.Trim(trimmed, `"'`)
		if unquoted == "" || !standaloneShellGuardRE.MatchString(unquoted) {
			return false
		}
	}
	return len(alts) > 0
}

type shellStmtWithOp struct {
	stmt   string
	prevOp string
}

// splitSimpleShellStatementsWithOps splits a logical shell line on unquoted
// `;`, `&&`, `||`, `|` (plus `case` arm terminators `;;`, `;&`, `;;&`) while
// keeping Bash `[[ ... && ... ]]` / `[[ ... || ... ]]` expressions intact,
// recording each statement's preceding operator, and stopping at unquoted
// word-start `#` comments.
func splitSimpleShellStatementsWithOps(cmd string) []shellStmtWithOp {
	var out []shellStmtWithOp
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	doubleBracketDepth := 0
	prevOp := ""
	flush := func(nextOp string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, shellStmtWithOp{stmt: s, prevOp: prevOp})
		}
		cur.Reset()
		prevOp = nextOp
	}
	isWordBoundaryBefore := func(idx int) bool {
		if idx == 0 {
			return true
		}
		p := cmd[idx-1]
		return p == ' ' || p == '\t' || p == ';' || p == '&' || p == '|' || p == '(' || p == '!'
	}
	isWordBoundaryAfter := func(idx int) bool {
		if idx >= len(cmd) {
			return true
		}
		n := cmd[idx]
		return n == ' ' || n == '\t' || n == ';' || n == '&' || n == '|' || n == '#' || n == ')'
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			cur.WriteByte(c)
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '\\':
			escaped = true
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '[':
			if i+1 < len(cmd) && cmd[i+1] == '[' && isWordBoundaryBefore(i) && isWordBoundaryAfter(i+2) {
				doubleBracketDepth++
				cur.WriteString("[[")
				i++
				continue
			}
			cur.WriteByte(c)
		case ']':
			if doubleBracketDepth > 0 && i+1 < len(cmd) && cmd[i+1] == ']' && isWordBoundaryAfter(i+2) && (i == 0 || cmd[i-1] == ' ' || cmd[i-1] == '\t' || cmd[i-1] == ')') {
				doubleBracketDepth--
				cur.WriteString("]]")
				i++
				continue
			}
			cur.WriteByte(c)
		case '#':
			if i == 0 || cmd[i-1] == ' ' || cmd[i-1] == '\t' || cmd[i-1] == ';' || cmd[i-1] == '&' || cmd[i-1] == '|' {
				flush("")
				return out
			}
			cur.WriteByte(c)
		case ';':
			if i+2 < len(cmd) && cmd[i+1] == ';' && cmd[i+2] == '&' {
				flush(";;&")
				out = append(out, shellStmtWithOp{stmt: ";;&", prevOp: ""})
				prevOp = ""
				i += 2
				continue
			}
			if i+1 < len(cmd) && cmd[i+1] == ';' {
				flush(";;")
				out = append(out, shellStmtWithOp{stmt: ";;", prevOp: ""})
				prevOp = ""
				i++
				continue
			}
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				flush(";&")
				out = append(out, shellStmtWithOp{stmt: ";&", prevOp: ""})
				prevOp = ""
				i++
				continue
			}
			flush(";")
		case '|':
			if i+1 < len(cmd) && cmd[i+1] == '|' {
				if doubleBracketDepth > 0 {
					cur.WriteString("||")
					i++
					continue
				}
				flush("||")
				i++
			} else {
				if doubleBracketDepth > 0 {
					cur.WriteByte(c)
					continue
				}
				// Preserve `|` inside `case` arm patterns (`standalone|compose)` or `(standalone|compose)`).
				rest := cmd[i+1:]
				if closeParen := strings.IndexByte(rest, ')'); closeParen >= 0 && !strings.ContainsAny(rest[:closeParen], ";\n&") {
					cur.WriteByte(c)
					continue
				}
				flush("|")
			}
		case '&':
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				if doubleBracketDepth > 0 {
					cur.WriteString("&&")
					i++
					continue
				}
				flush("&&")
				i++
				continue
			}
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	flush("")
	return out
}

var (
	goRunValueFlags = map[string]bool{
		"-C": true, "-asmflags": true, "-buildmode": true, "-compiler": true,
		"-covermode": true, "-coverpkg": true, "-exec": true, "-gccgoflags": true,
		"-gcflags": true, "-installsuffix": true, "-ldflags": true, "-mod": true,
		"-modfile": true, "-overlay": true, "-p": true, "-pgo": true,
		"-pkgdir": true, "-tags": true, "-toolexec": true,
	}
	knownCLIBinaryTools = map[string]string{
		"bq-otel-validate":     "cmd/bq-otel-validate",
		"bq-otel-testbench":    "cmd/bq-otel-testbench",
		"bq-quarantine-replay": "cmd/bq-quarantine-replay",
	}
)

// consumeFirstShellWord splits off the first shell word from s, honoring single
// quotes, double quotes, and backslash escapes so quoted subjects with spaces
// (e.g. `case "${COLLECTOR_MODE:-docker compose}" in ...`) stay intact.
func consumeFirstShellWord(s string) (word, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", false
	}
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\' || s[i+1] == '$' || s[i+1] == '`') {
					escaped = true
				}
			case '"':
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case ' ', '\t':
			return s[:i], strings.TrimLeft(s[i:], " \t"), true
		}
	}
	return s, "", true
}

// parseCLIGoRunPackage normalizes a `go run` package or `.go` file target
// relative to chdir (default ".") to its repo-relative `cmd/bq-...` tool name.
// Matches only full module import paths
// (`github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/cmd/bq-...[@ver]`),
// `.go` file paths (e.g. `./cmd/bq-otel-validate/main.go`, or `main.go` under
// `-C ./cmd/bq-otel-validate`), or dotted local relative package paths
// (`.` / `..` / `./...` / `../...`); bare non-dotted paths like
// `cmd/bq-otel-validate` are rejected because Go treats them as stdlib/import paths.
func parseCLIGoRunPackage(pkg, chdir string) (tool string, isGoFile bool, ok bool) {
	p := pkg
	if slash := strings.LastIndexByte(p, '/'); slash >= 0 {
		if at := strings.IndexByte(p[slash+1:], '@'); at >= 0 {
			p = p[:slash+1+at]
		}
	}
	trimmedMod := strings.TrimRight(p, "/")
	if m := cliGoRunModulePkgRE.FindStringSubmatch(trimmedMod); m != nil {
		return m[1], false, true
	}
	if strings.Contains(pkg, "@") {
		return "", false, false
	}
	isGoFile = strings.HasSuffix(pkg, ".go")
	if !isGoFile {
		if pkg != "." && pkg != ".." && !strings.HasPrefix(pkg, "./") && !strings.HasPrefix(pkg, "../") {
			return "", false, false
		}
	}
	if filepath.IsAbs(pkg) || (chdir != "" && filepath.IsAbs(chdir)) {
		return "", false, false
	}
	baseDir := chdir
	if baseDir == "" {
		baseDir = "."
	}
	target := filepath.ToSlash(pkg)
	if isGoFile {
		target = path.Dir(target)
	}
	resolved := path.Clean(path.Join(filepath.ToSlash(baseDir), target))
	m := cliGoRunLocalPkgRE.FindStringSubmatch(resolved)
	if m == nil {
		return "", false, false
	}
	return m[1], isGoFile, true
}

// tokenizeGNUEnvSplitString tokenizes a GNU `env -S` / `--split-string`
// argument honoring GNU `env -S` escape and expansion rules:
//   - outside quotes, `\_` acts as a whitespace word separator and `\c`
//     stops processing the remainder of the string;
//   - when checkDollars is true (a `$` reached `env -S` literally via single
//     quotes or `\$`), any unescaped `$` outside `'...'` MUST be strictly
//     `${[A-Za-z_][A-Za-z0-9_]*}` (rejecting `$VAR`, `$1`, `${VAR:-...}`, and
//     trailing `$`, all of which cause GNU `env -S` to exit 125), and `${...}`
//     wrapped inside inner single quotes `'...'` is rejected because `env -S`
//     suppresses expansion inside single quotes.
func tokenizeGNUEnvSplitString(s string, checkDollars bool) ([]quickstartShellWord, bool) {
	var words []quickstartShellWord
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	flush := func() {
		if inToken {
			words = append(words, quickstartShellWord{text: cur.String()})
			cur.Reset()
			inToken = false
		}
	}
	parseBracedIdent := func(pos int) (end int, ok bool) {
		if pos+1 >= len(s) || s[pos+1] != '{' {
			return 0, false
		}
		j := pos + 2
		for j < len(s) {
			ch := s[j]
			if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9' && j > pos+2) || ch == '_' {
				j++
			} else {
				break
			}
		}
		if j == pos+2 || j >= len(s) || s[j] != '}' {
			return 0, false
		}
		return j, true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
				continue
			}
			if c == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '\\') {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if checkDollars && c == '$' && i+1 < len(s) && s[i+1] == '{' {
				// Inside inner single quotes `'...'`, GNU `env -S` suppresses `${VAR}` expansion.
				return nil, false
			}
			cur.WriteByte(c)
			continue
		}
		if inDouble {
			switch c {
			case '"':
				inDouble = false
			case '\\':
				if i+1 < len(s) {
					i++
					switch s[i] {
					case '_':
						cur.WriteByte(' ')
					case 't':
						cur.WriteByte('\t')
					case 'n':
						cur.WriteByte('\n')
					case 'r':
						cur.WriteByte('\r')
					default:
						cur.WriteByte(s[i])
					}
				} else {
					cur.WriteByte(c)
				}
			case '$':
				if checkDollars {
					end, ok := parseBracedIdent(i)
					if !ok {
						return nil, false
					}
					cur.WriteString(s[i : end+1])
					i = end
					continue
				}
				cur.WriteByte(c)
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			flush()
		case '#':
			if !inToken {
				return words, true
			}
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			if i+1 < len(s) {
				i++
				switch s[i] {
				case '_':
					flush()
				case 'c':
					flush()
					return words, true
				case 't':
					cur.WriteByte('\t')
					inToken = true
				case 'n':
					cur.WriteByte('\n')
					inToken = true
				case 'r':
					cur.WriteByte('\r')
					inToken = true
				default:
					cur.WriteByte(s[i])
					inToken = true
				}
			} else {
				cur.WriteByte(c)
				inToken = true
			}
		case '$':
			if checkDollars {
				end, ok := parseBracedIdent(i)
				if !ok {
					return nil, false
				}
				cur.WriteString(s[i : end+1])
				inToken = true
				i = end
				continue
			}
			cur.WriteByte(c)
			inToken = true
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	flush()
	return words, true
}

// findCLIInvocationWithMeta reports whether metaWords executes one of the
// repository's `cmd/bq-*` CLIs (via `go [-C dir] run [-C dir] [build-flags] <pkg> [args...]`,
// direct `bq-otel-validate` / `bq-otel-testbench` / `bq-quarantine-replay`
// binaries, or `env -S` split strings validated against GNU `env -S` rules)
// and returns the canonical `cmd/bq-...` tool name plus the tool's argument slice.
// Non-executing wrappers/commands such as `command -v`, `command -V`,
// `go run -n`, `go run -exec <prog>`, misplaced `-C` flags, `go build`,
// `go test -c`, `go vet`, `go list`, or invalid `env -S` `$VAR` strings return
// ("", nil, false).
func findCLIInvocationWithMeta(metaWords []quickstartShellWord) (string, []string, bool) {
	return findCLIInvocationDepth(metaWords, 0)
}

func findCLIInvocationDepth(metaWords []quickstartShellWord, depth int) (string, []string, bool) {
	if depth > 4 {
		return "", nil, false
	}
	spliceEnvS := func(splitStr string, checkDollars bool, tail []quickstartShellWord) (string, []string, bool) {
		expanded, ok := tokenizeGNUEnvSplitString(splitStr, checkDollars)
		if !ok {
			return "", nil, false
		}
		spliced := make([]quickstartShellWord, 0, 1+len(expanded)+len(tail))
		spliced = append(spliced, quickstartShellWord{text: "env"})
		spliced = append(spliced, expanded...)
		spliced = append(spliced, tail...)
		return findCLIInvocationDepth(spliced, depth+1)
	}
	idx := 0
	for idx < len(metaWords) {
		w := metaWords[idx].text
		if strings.Contains(w, "=") && !strings.HasPrefix(w, "-") {
			idx++
			continue
		}
		switch w {
		case "command":
			idx++
			for idx < len(metaWords) {
				tok := metaWords[idx].text
				if tok == "--" {
					idx++
					break
				}
				if !strings.HasPrefix(tok, "-") || tok == "-" {
					break
				}
				// `command -v` and `command -V` query paths/descriptions without executing.
				if strings.ContainsAny(tok[1:], "vV") {
					return "", nil, false
				}
				idx++
			}
			continue
		case "env":
			idx++
			for idx < len(metaWords) {
				mt := metaWords[idx]
				tok := mt.text
				if tok == "--" {
					idx++
					break
				}
				if tok == "-" {
					idx++
					continue
				}
				if strings.HasPrefix(tok, "-") {
					// Handle GNU `env -S <str>` / `--split-string=<str>` by validating
					// and splitting the string argument before splicing trailing args.
					if tok == "-S" || tok == "--split-string" {
						if idx+1 < len(metaWords) {
							nextMT := metaWords[idx+1]
							return spliceEnvS(nextMT.text, nextMT.hadLiteralDollar || nextMT.singleQuotedVar, metaWords[idx+2:])
						}
						return "", nil, false
					}
					if val, ok := strings.CutPrefix(tok, "--split-string="); ok {
						return spliceEnvS(val, mt.hadLiteralDollar || mt.singleQuotedVar, metaWords[idx+1:])
					}
					switch tok {
					case "-u", "--unset", "-C", "--chdir", "-P", "-a", "--argv0":
						idx += 2
						continue
					}
					if !strings.HasPrefix(tok, "--") && len(tok) > 1 {
						// Scan leading boolean short flags (`-i`, `-0`, `-v`) so clustered
						// forms like `-iS'...'`, `-iS '...'`, `-iu FOO`, `-C/tmp` all work.
						k := 1
						for k < len(tok) && (tok[k] == 'i' || tok[k] == '0' || tok[k] == 'v') {
							k++
						}
						if k < len(tok) {
							opt := tok[k]
							rest := tok[k+1:]
							if opt == 'S' {
								if rest != "" {
									return spliceEnvS(rest, mt.hadLiteralDollar || mt.singleQuotedVar, metaWords[idx+1:])
								}
								if idx+1 < len(metaWords) {
									nextMT := metaWords[idx+1]
									return spliceEnvS(nextMT.text, nextMT.hadLiteralDollar || nextMT.singleQuotedVar, metaWords[idx+2:])
								}
								return "", nil, false
							}
							if (opt == 'u' || opt == 'C' || opt == 'P' || opt == 'a') && rest == "" {
								idx += 2
								continue
							}
						}
					}
					idx++
					continue
				}
				if strings.Contains(tok, "=") {
					idx++
					continue
				}
				break
			}
			continue
		case "exec":
			idx++
			for idx < len(metaWords) {
				tok := metaWords[idx].text
				if tok == "--" {
					idx++
					break
				}
				if tok == "-a" && idx+1 < len(metaWords) {
					idx += 2
					continue
				}
				if strings.HasPrefix(tok, "-") && tok != "-" {
					idx++
					continue
				}
				break
			}
			continue
		case "time":
			idx++
			for idx < len(metaWords) {
				tok := metaWords[idx].text
				if tok == "--" {
					idx++
					break
				}
				if (tok == "-f" || tok == "-o") && idx+1 < len(metaWords) {
					idx += 2
					continue
				}
				if strings.HasPrefix(tok, "-") && tok != "-" {
					idx++
					continue
				}
				break
			}
			continue
		}
		break
	}
	if idx >= len(metaWords) {
		return "", nil, false
	}
	words := make([]string, len(metaWords))
	for i, mw := range metaWords {
		words[i] = mw.text
	}
	cmd := words[idx]
	// Direct binary execution: `bq-otel-validate`, `./bq-otel-validate`, or
	// `/path/to/bq-otel-validate` (excluding the Go package directory `/cmd/...`).
	base := cmd
	if slash := strings.LastIndexByte(cmd, '/'); slash >= 0 {
		base = cmd[slash+1:]
	}
	if tool, ok := knownCLIBinaryTools[base]; ok && !strings.HasSuffix(cmd, "/"+tool) {
		return tool, words[idx+1:], true
	}
	// `go [-C dir] run [-C dir] [build-flags] <pkg> [args...]`
	// Per `go` CLI rules, `-C` / `--C` may appear at most once and ONLY as the
	// first flag (either right after `go`, or as the first flag right after `run`).
	if cmd == "go" {
		chdir := ""
		hasChdir := false
		subIdx := idx + 1
		if subIdx < len(words) {
			tok := words[subIdx]
			switch {
			case (tok == "-C" || tok == "--C") && subIdx+1 < len(words):
				chdir = words[subIdx+1]
				hasChdir = true
				subIdx += 2
			case strings.HasPrefix(tok, "-C="):
				chdir = strings.TrimPrefix(tok, "-C=")
				hasChdir = true
				subIdx++
			case strings.HasPrefix(tok, "--C="):
				chdir = strings.TrimPrefix(tok, "--C=")
				hasChdir = true
				subIdx++
			}
		}
		if subIdx < len(words) && words[subIdx] == "run" {
			for i := subIdx + 1; i < len(words); i++ {
				tok := words[i]
				if tok == "--" {
					if i+1 < len(words) {
						if tool, isGoFile, ok := parseCLIGoRunPackage(words[i+1], chdir); ok {
							argStart := i + 2
							if isGoFile {
								for argStart < len(words) && strings.HasSuffix(words[argStart], ".go") {
									argStart++
								}
							}
							return tool, words[argStart:], true
						}
					}
					return "", nil, false
				}
				if strings.HasPrefix(tok, "-") {
					flagKey := tok
					if strings.HasPrefix(flagKey, "--") {
						flagKey = flagKey[1:]
					}
					// `go run -n` prints commands without executing them.
					if flagKey == "-n" {
						return "", nil, false
					}
					if val, ok := strings.CutPrefix(flagKey, "-n="); ok {
						if b, err := strconv.ParseBool(val); err != nil || b {
							return "", nil, false
						}
						continue
					}
					// `go run -exec <prog>` delegates execution to an arbitrary wrapper
					// (e.g. `-exec true`), so it cannot be trusted to run the validator.
					if flagKey == "-exec" {
						if i+1 < len(words) && strings.TrimSpace(words[i+1]) != "" {
							return "", nil, false
						}
						i++
						continue
					}
					if val, ok := strings.CutPrefix(flagKey, "-exec="); ok {
						if strings.TrimSpace(val) != "" {
							return "", nil, false
						}
						continue
					}
					// `-C` / `--C` after `run` is valid ONLY when it is the very first
					// flag after `run` and no `-C` was already passed before `run`.
					if flagKey == "-C" {
						if i != subIdx+1 || hasChdir || i+1 >= len(words) {
							return "", nil, false
						}
						chdir = words[i+1]
						hasChdir = true
						i++
						continue
					}
					if val, ok := strings.CutPrefix(flagKey, "-C="); ok {
						if i != subIdx+1 || hasChdir {
							return "", nil, false
						}
						chdir = val
						hasChdir = true
						continue
					}
					if !strings.Contains(flagKey, "=") && goRunValueFlags[flagKey] && i+1 < len(words) {
						i++
					}
					continue
				}
				if tool, isGoFile, ok := parseCLIGoRunPackage(tok, chdir); ok {
					argStart := i + 1
					if isGoFile {
						for argStart < len(words) && strings.HasSuffix(words[argStart], ".go") {
							argStart++
						}
					}
					return tool, words[argStart:], true
				}
				return "", nil, false
			}
		}
	}
	return "", nil, false
}

// findValidateInvocationArgsWithMeta reports whether metaWords actually
// executes bq-otel-validate and returns the validator's arguments.
func findValidateInvocationArgsWithMeta(metaWords []quickstartShellWord) ([]string, bool) {
	tool, args, ok := findCLIInvocationWithMeta(metaWords)
	if !ok || tool != "cmd/bq-otel-validate" {
		return nil, false
	}
	return args, true
}

// stripLeadingShellControlPrefix removes leading `then`/`else`/`do` keywords or
// single-line `case <word> in arm)` prefixes so callers inspecting individual
// shell statements can recognize commands placed inline after control keywords.
func stripLeadingShellControlPrefix(stmt string) string {
	s := strings.TrimSpace(stmt)
	for {
		w, rest, ok := consumeFirstShellWord(s)
		if !ok {
			return s
		}
		switch w {
		case "then", "else", "do":
			s = rest
			continue
		case "case":
			_, afterSubject, hasSubj := consumeFirstShellWord(rest)
			if !hasSubj {
				return ""
			}
			kw, afterIn, hasIn := consumeFirstShellWord(afterSubject)
			if !hasIn || kw != "in" {
				return ""
			}
			s = afterIn
			continue
		}
		if closeIdx := strings.IndexByte(s, ')'); closeIdx > 0 && !strings.Contains(s[1:closeIdx], "(") && !strings.Contains(s[:closeIdx], "bq-otel-") && !strings.Contains(s[:closeIdx], "bq-quarantine-") {
			if strings.TrimSpace(s[closeIdx+1:]) != "" {
				s = strings.TrimSpace(s[closeIdx+1:])
				continue
			}
		}
		return s
	}
}

func blockHasValidateInvocation(body string) bool {
	for _, cmd := range logicalShellCommands(body) {
		for _, item := range splitSimpleShellStatementsWithOps(cmd) {
			stmt := stripLeadingShellControlPrefix(item.stmt)
			if stmt == "" {
				continue
			}
			if _, ok := findValidateInvocationArgsWithMeta(splitQuickstartShellWordsWithMeta(stmt)); ok {
				return true
			}
		}
	}
	return false
}

// validateSharedValidateCommands inspects actual `bq-otel-validate` shell
// commands inside a shared validation fence (not explicitly scoped solely to
// standalone/Compose logs-only) and rejects any `-signals` / `--signals` flag
// (equals or space-separated) that omits traces, logs, or metrics unless the
// command is gated inside an explicit standalone/Compose shell branch (including
// the `else` branch of an inverted `if [ "$MODE" != standalone ]` guard). Every
// shared fence must also retain at least one Helm-reachable three-signal
// `bq-otel-validate` invocation (commands inside `if [ "$MODE" != helm ]` /
// `!= gke` branches do not earn three-signal credit).
func validateSharedValidateCommands(b fencedBlock) []string {
	var problems []string
	if isFenceExclusivelyStandaloneIntro(b.precedingText) {
		return nil
	}
	type validateBranchKind uint8
	const (
		validateBranchShared validateBranchKind = iota
		validateBranchStandaloneOnly
		validateBranchExcludesHelm
	)
	type ifFrame struct {
		kind     validateBranchKind
		elseKind validateBranchKind
	}
	type caseFrame struct {
		kind                  validateBranchKind
		isDeployVar           bool
		nonStandaloneFallthru bool
	}
	classifyIfCond := func(cond string) ifFrame {
		switch {
		case isStandaloneShellCondition(cond):
			return ifFrame{kind: validateBranchStandaloneOnly, elseKind: validateBranchShared}
		case isNegatedStandaloneShellCondition(cond):
			return ifFrame{kind: validateBranchShared, elseKind: validateBranchStandaloneOnly}
		case conditionExcludesHelm(cond):
			return ifFrame{kind: validateBranchExcludesHelm, elseKind: validateBranchShared}
		default:
			return ifFrame{kind: validateBranchShared, elseKind: validateBranchShared}
		}
	}
	var ifStack []ifFrame
	var caseStack []caseFrame
	inIfCond := false
	currentBranchKind := func() validateBranchKind {
		kind := validateBranchShared
		for _, f := range ifStack {
			if f.kind == validateBranchStandaloneOnly {
				return validateBranchStandaloneOnly
			}
			if f.kind == validateBranchExcludesHelm {
				kind = validateBranchExcludesHelm
			}
		}
		for _, cf := range caseStack {
			if cf.kind == validateBranchStandaloneOnly {
				return validateBranchStandaloneOnly
			}
			if cf.kind == validateBranchExcludesHelm {
				kind = validateBranchExcludesHelm
			}
		}
		return kind
	}
	sharedThreeSignalCmdCount := 0
	for _, cmd := range logicalShellCommands(b.body) {
		stmts := splitSimpleShellStatementsWithOps(cmd)
		prevStmtKind := validateBranchShared
		for _, item := range stmts {
			stmt := strings.TrimSpace(item.stmt)
			if stmt == "" {
				continue
			}
			// Track if/elif/else/fi and case/...)/;;/;&/;;&/esac branch scopes.
			if stmt == ";;" || stmt == ";;&" {
				if len(caseStack) > 0 {
					top := &caseStack[len(caseStack)-1]
					top.kind = validateBranchShared
					top.nonStandaloneFallthru = false
				}
				prevStmtKind = validateBranchShared
				continue
			}
			if stmt == ";&" {
				if len(caseStack) > 0 {
					top := &caseStack[len(caseStack)-1]
					// Unconditional fallthrough into the next arm: if this arm was
					// reachable by non-standalone modes, the next arm is too.
					top.nonStandaloneFallthru = top.kind != validateBranchStandaloneOnly
					top.kind = validateBranchShared
				}
				prevStmtKind = validateBranchShared
				continue
			}
			sepIdx := strings.IndexAny(stmt, " \t")
			firstWord, rest := stmt, ""
			if sepIdx >= 0 {
				firstWord = stmt[:sepIdx]
				rest = strings.TrimSpace(stmt[sepIdx+1:])
			}
			if inIfCond && firstWord != "then" {
				if len(ifStack) > 0 {
					top := &ifStack[len(ifStack)-1]
					switch item.prevOp {
					case "||":
						// Disjunctive condition (`if [ ... = standalone ] || [ ... = gke ]`)
						// is neither standalone-only nor pure negated-standalone.
						if top.kind == validateBranchStandaloneOnly {
							top.kind = validateBranchShared
						}
						if top.kind == validateBranchExcludesHelm && !conditionExcludesHelm(stmt) {
							top.kind = validateBranchShared
						}
						top.elseKind = validateBranchShared
					case "&&":
						if isStandaloneShellCondition(stmt) {
							top.kind = validateBranchStandaloneOnly
							top.elseKind = validateBranchShared
						} else if conditionExcludesHelm(stmt) && top.kind == validateBranchShared {
							top.kind = validateBranchExcludesHelm
						}
						if !isNegatedStandaloneShellCondition(stmt) && top.elseKind == validateBranchStandaloneOnly {
							top.elseKind = validateBranchShared
						}
					}
				}
				continue
			}
			switch firstWord {
			case "if":
				ifStack = append(ifStack, classifyIfCond(rest))
				inIfCond = true
				prevStmtKind = validateBranchShared
				continue
			case "elif":
				if len(ifStack) > 0 {
					ifStack[len(ifStack)-1] = classifyIfCond(rest)
				}
				inIfCond = true
				prevStmtKind = validateBranchShared
				continue
			case "else":
				if len(ifStack) > 0 {
					top := &ifStack[len(ifStack)-1]
					top.kind = top.elseKind
					top.elseKind = validateBranchShared
				}
				inIfCond = false
				stmt = rest
				if stmt == "" {
					prevStmtKind = validateBranchShared
					continue
				}
			case "fi":
				if len(ifStack) > 0 {
					ifStack = ifStack[:len(ifStack)-1]
				}
				inIfCond = false
				prevStmtKind = validateBranchShared
				continue
			case "case":
				subjectWord, afterSubject, hasSubj := consumeFirstShellWord(rest)
				subjectClean := stripShellParamExpansionDefaults(strings.Trim(subjectWord, `"'`))
				subjVar, hasSubjVar := extractShellVarNameFromWord(subjectClean)
				caseStack = append(caseStack, caseFrame{isDeployVar: hasSubjVar && isDeploymentSelectorVar(subjVar)})
				prevStmtKind = validateBranchShared
				// Handle single-line `case "$MODE" in arm) cmd ;; esac` (including quoted
				// subjects containing whitespace such as `case "${COLLECTOR_MODE:-docker compose}" in ...`)
				// by consuming the first shell word quote-aware before matching `in`.
				if !hasSubj {
					continue
				}
				kw, afterIn, hasIn := consumeFirstShellWord(afterSubject)
				if hasIn && kw == "in" {
					stmt = strings.TrimSpace(afterIn)
					if stmt == "" {
						continue
					}
				} else {
					continue
				}
			case "esac":
				if len(caseStack) > 0 {
					caseStack = caseStack[:len(caseStack)-1]
				}
				prevStmtKind = validateBranchShared
				continue
			case "then":
				inIfCond = false
				stmt = rest
				if stmt == "" {
					continue
				}
			}
			if len(caseStack) > 0 {
				if closeIdx := strings.IndexByte(stmt, ')'); closeIdx > 0 && !strings.Contains(stmt[1:closeIdx], "(") && !strings.Contains(stmt[:closeIdx], "bq-otel-validate") {
					top := &caseStack[len(caseStack)-1]
					armKind := validateBranchShared
					if top.isDeployVar && isStandaloneCaseArmPattern(stmt[:closeIdx+1]) {
						armKind = validateBranchStandaloneOnly
					}
					if top.nonStandaloneFallthru {
						armKind = validateBranchShared
						top.nonStandaloneFallthru = false
					}
					top.kind = armKind
					stmt = strings.TrimSpace(stmt[closeIdx+1:])
					if stmt == "" {
						prevStmtKind = validateBranchShared
						continue
					}
				}
			}
			if item.prevOp == "||" {
				prevStmtKind = validateBranchShared
			}
			branchKind := currentBranchKind()
			if item.prevOp == "&&" && prevStmtKind != validateBranchShared {
				if prevStmtKind == validateBranchStandaloneOnly {
					branchKind = validateBranchStandaloneOnly
				} else if branchKind == validateBranchShared {
					branchKind = prevStmtKind
				}
			}
			trimmedCond := stmt
			for strings.HasPrefix(trimmedCond, "!") {
				afterBang := trimmedCond[1:]
				if afterBang == "" || (afterBang[0] != ' ' && afterBang[0] != '\t') {
					break
				}
				trimmedCond = strings.TrimLeft(afterBang, " \t")
			}
			if strings.HasPrefix(trimmedCond, "[") || strings.HasPrefix(trimmedCond, "test ") {
				if item.prevOp == "||" {
					prevStmtKind = validateBranchShared
				} else {
					prevStmtKind = classifyIfCond(stmt).kind
				}
				continue
			}
			args, isValidateRun := findValidateInvocationArgsWithMeta(splitQuickstartShellWordsWithMeta(stmt))
			if !isValidateRun {
				prevStmtKind = validateBranchShared
				continue
			}
			standaloneGated := branchKind == validateBranchStandaloneOnly
			cmdValidThreeSignal := branchKind == validateBranchShared
			for i := 0; i < len(args); i++ {
				tok := args[i]
				if tok == "--" {
					break
				}
				var sigVal string
				var flagName string
				switch {
				case strings.HasPrefix(tok, "-signals="):
					flagName = "-signals"
					sigVal = strings.TrimPrefix(tok, "-signals=")
				case strings.HasPrefix(tok, "--signals="):
					flagName = "--signals"
					sigVal = strings.TrimPrefix(tok, "--signals=")
				case tok == "-signals" || tok == "--signals":
					flagName = tok
					if i+1 < len(args) {
						sigVal = args[i+1]
						i++
					}
				default:
					continue
				}
				sigs, err := validate.ParseSignals(sigVal)
				if err != nil {
					cmdValidThreeSignal = false
					problems = append(problems, fmt.Sprintf("shared bq-otel-validate command has invalid %s=%q: %v", flagName, sigVal, err))
					continue
				}
				seen := map[validate.Signal]bool{}
				for _, sig := range sigs {
					seen[sig] = true
				}
				if standaloneGated {
					if !seen[validate.SignalLogs] {
						problems = append(problems, fmt.Sprintf("standalone logs-only bq-otel-validate branch must include logs signal, got %s=%q", flagName, sigVal))
					}
					continue
				}
				if !seen[validate.SignalTraces] || !seen[validate.SignalLogs] || !seen[validate.SignalMetrics] {
					cmdValidThreeSignal = false
					problems = append(problems, fmt.Sprintf("shared bq-otel-validate command must validate all three signals (traces, logs, metrics) rather than narrowing with %s=%q", flagName, sigVal))
				}
			}
			if cmdValidThreeSignal {
				sharedThreeSignalCmdCount++
			}
			prevStmtKind = validateBranchShared
		}
	}
	if sharedThreeSignalCmdCount == 0 && len(problems) == 0 {
		problems = append(problems, "shared bq-otel-validate fence must include at least one non-standalone-gated three-signal bq-otel-validate command (traces, logs, metrics)")
	}
	return problems
}

func TestQuickstartHelmSkipAndSignalsLogsGuidance(t *testing.T) {
	t.Run("smoke_comments_and_prose_helm_first_and_negated", func(t *testing.T) {
		rejectComments := []string{
			"# Helm Track B: skip the trace POST.\n",
			"# Helm Track B:\n# skip the trace POST.\n",
			"# Track A (skip on Helm Track B and standalone/Compose Track B):\n",
			"# Track A & Helm Track B (skip /v1/traces):\n",
			"# Skip the trace POST (Helm Track B only).\n",
			"# Helm Track B — omit /v1/traces.\n",
			"# Helm Track B: skip.\n",
			"# Skip — Helm Track B only.\n",
			"# Helm Track B: skip this.\n",
			"# For Helm Track B, skip the first curl.\n",
			"curl -fsS -H 'Content-Type: application/json' --data-binary @- \"$OTLP_HTTP_URL/v1/traces\" <<EOF  # Skip the trace POST on Helm Track B.\n{\"resourceSpans\":[]}\nEOF\n",
			"bq query --project_id=\"$BQ_PROJECT\" \"SELECT 1\" # Helm Track B: skip the span query.\n",
			"echo \"see <<EOF\"\n# Skip the trace POST on Helm Track B.\n",
			"cat <<< word\n# Skip the trace POST on Helm Track B.\n",
		}
		for _, c := range rejectComments {
			if !smokeCommentTellsHelmToSkipTraces(c) {
				t.Errorf("smokeCommentTellsHelmToSkipTraces(%q) = false, want true", c)
			}
		}
		acceptComments := []string{
			"# Track A & Helm Track B (skip on standalone/Compose Track B, which is logs-only):\n",
			"# Track A & Helm Track B (never skip on Helm; skip only on standalone/Compose Track B):\n",
			"# Never skip on Helm Track B (skip only on standalone/Compose).\n",
			"# Skip the trace POST (not for Helm; standalone only).\n",
			"# For Helm Track B, do not skip /v1/traces.\n",
			"# Don't omit /v1/traces on Helm.\n",
			"# For Helm/GKE, skip the port-forward if the endpoint is already reachable.\n",
			"# For Helm/GKE, skip the port-forward step if the endpoint is already reachable.\n",
			"curl -fsS -H 'Content-Type: application/json' --data-binary @- \"$OTLP_HTTP_URL/v1/traces\" <<EOF  # Skip the port-forward on Helm if reachable.\n{\"note\":\"# Skip the trace POST on Helm Track B.\"}\nEOF\n",
			"cat <<\\EOF\n# Skip the trace POST on Helm Track B.\nEOF\n",
			"echo \"# Skip the trace POST on Helm Track B.\"\n",
		}
		for _, c := range acceptComments {
			if smokeCommentTellsHelmToSkipTraces(c) {
				t.Errorf("smokeCommentTellsHelmToSkipTraces(%q) = true, want false", c)
			}
		}
		for _, badProse := range []string{
			"For Helm Track B, skip /v1/traces and the otel_spans_dedup query.",
			"Helm Track B skips /v1/traces and the otel_spans_dedup query.",
			"Skip the trace POST (Helm Track B only).",
			"For Helm Track B, skip validation.",
			"For Helm Track B, skip the smoke check.",
			"For Helm Track B, omit spans.",
			"For Helm Track B, skip metrics.",
			"For Helm Track B, skip this.",
			"For Helm Track B, skip the first curl.",
			"For Helm Track B, skip `curl`.",
			"On Helm Track B, the trace POST should be skipped.",
			"On Helm Track B, the trace POST should be skipped when validating logs.",
			"On Helm Track B, /v1/traces can be omitted.",
			"Skip the trace POST on Helm rather than standalone Compose.",
			"Helm Track B is logs-only. Skip the trace POST.",
			"For Helm Track B, run logs-only validation; skip the trace POST.",
			"On Helm, all three pipelines are enabled, but skip the trace POST.",
			"For all deployments, skip `/v1/traces`.",
			"Helm Track B is covered below. For both tracks, skip the trace POST.",
			"Unlike standalone Compose, Helm Track B is logs-only. Skip the trace POST.",
			"Helm Track B is logs-only. Send the smoke payload (skip `/v1/traces`).",
			"Unlike Track A you must skip /v1/traces on Helm, and query logs.",
			"Compared to Track A you can skip the trace POST on Helm, then check logs.",
			"Helm wires traces, logs, and metrics — skip the trace POST.",
			"Helm wires traces, logs, and metrics -- skip the trace POST.",
			"On GKE, skip the trace POST.",
			"On Kubernetes / GKE, skip /v1/traces.",
			"On Helm, do not send the trace POST.",
			"On GKE, don't post /v1/traces.",
			"On GKE, avoid sending spans.",
			"On Helm, do not run the otel_spans_dedup query.",
			"On GKE, the trace POST should not be sent.",
			"On GKE, you do not need to send the trace POST.",
			"On GKE, don't need to post /v1/traces.",
			"On Helm, there is no need to send /v1/traces.",
			"On GKE, do not manually send the trace POST.",
			"On GKE, do not need to manually send /v1/traces.",
			"On GKE, do not send traces to the collector.",
			"On GKE, do not send traces to BigQuery.",
			"On GKE, do not send the trace POST to /v1/traces.",
			"On GKE, do not send traces to port 4318.",
			"On GKE, do not send traces to port 4317 or port 4318.",
			"On GKE, do not send traces to port 4318 or port 4317.",
			"On GKE, do not send traces over gRPC or HTTP.",
			"On GKE, do not send traces over HTTP or over gRPC.",
			"On GKE, do not send traces to port 4317 or to the collector.",
			"On GKE, do not send traces to the gRPC port or BigQuery.",
			"On GKE, do not send traces to the OTLP/HTTP endpoint or to the gRPC port.",
			"On GKE, do not send traces to the HTTP endpoint or to port 4317.",
			"On GKE, no traces should be sent.",
			"On Helm, no trace POST should be sent.",
			"On Helm, no `/v1/traces` POST should be sent.",
			"On GKE, no `otel_spans_dedup` query should be run.",
			"On GKE, no HTTP trace POST needs to be sent.",
			"On GKE, no spans must be emitted.",
		} {
			if !textTellsHelmToSkipTraces(badProse) {
				t.Errorf("textTellsHelmToSkipTraces(%q) = false, want true", badProse)
			}
		}
		for _, goodProse := range []string{
			"Never skip /v1/traces on Helm Track B.",
			"Do not skip /v1/traces on Helm; skip only on standalone Compose.",
			"Helm doesn't skip /v1/traces.",
			"On GKE, send the trace POST.",
			"On GKE, traces should be sent.",
			"On GKE, do not send the HTTP trace POST to the gRPC port.",
			"On GKE, do not send collector traces to the gRPC port.",
			"On GKE, do not send OTLP/HTTP traces to port 4317.",
			"On GKE, do not send HTTP traces to port 4317.",
			"On GKE, do not send OTLP/HTTP traces to port 4317 on the collector.",
			"On GKE, do not send HTTP traces to :4317.",
			"On GKE, do not send HTTP trace payloads over gRPC.",
			"On GKE, do not post /v1/traces to the wrong endpoint.",
			"On GKE, HTTP traces should not be sent to the gRPC port.",
			"On GKE, no traces should be sent to the gRPC port.",
			"On Helm, do not skip the trace POST.",
			"On GKE, do not omit the trace POST.",
			"On GKE, never avoid sending spans.",
			"On GKE, do not avoid posting /v1/traces.",
			"On Helm, do not run bq-otel-validate -signals=logs.",
			"On GKE, do not run kubectl port-forward if already exposed.",
			"Skip the trace POST on standalone Compose, not for Kubernetes / GKE.",
			"Skip the trace POST on standalone Compose, not for Helm or GKE.",
			"Skip the trace POST on standalone Compose, not for Helm and Kubernetes.",
			"GKE wires traces, logs, and metrics — skip the trace POST on standalone Compose.",
			"Helm wires traces, logs, and metrics — skip the trace POST on standalone Compose.",
			"Unlike Helm, standalone Compose is logs-only. Skip the trace POST.",
			"Skip the trace POST on standalone Compose, unlike Helm.",
			"Skip the trace POST on standalone Compose, compared to Helm.",
			"Skip the trace POST on standalone Compose, as opposed to Helm.",
			"On Helm Track B, avoid skipping traces.",
			"Avoid skipping /v1/traces on Helm.",
			"On Helm Track B, the trace POST should not be skipped.",
			"On Helm Track B, the trace POST must never be skipped.",
			"Skip the trace POST on standalone Compose rather than Helm.",
			"Skip the trace POST on standalone Compose instead of Helm.",
			"Skip the trace POST (rather than Helm).",
			"Skip `/v1/traces` and the `otel_spans_dedup` query on that logs-only config, not Helm.",
			"Skip the trace POST (not Helm).",
			"Skip the trace POST — not Helm.",
			"Run the trace POST on Helm, but skip it on standalone Compose.",
			"For Helm Track B, forward port 4318. On standalone Compose, skip the trace POST.",
			"For Helm Track B, forward port 4318. Skip the trace POST on Track B, not Helm.",
			"For Helm/GKE, skip the port-forward if the endpoint is already reachable.",
			"For Helm/GKE, skip the port-forward step if the endpoint is already reachable.",
			"For Helm/GKE, skip the port-forward if the endpoint is already reachable before sending the trace POST.",
			"On Helm/GKE, skip kubectl port-forward when an Ingress exposes :4318.",
			"On Helm/GKE, the port-forward can be skipped if the endpoint is already reachable.",
			"On Helm/GKE, the port-forward can be skipped.",
			"Skip the port-forward (Helm/GKE only if already reachable).",
		} {
			if textTellsHelmToSkipTraces(goodProse) {
				t.Errorf("textTellsHelmToSkipTraces(%q) = true, want false", goodProse)
			}
		}
	})

	t.Run("signals_logs_multiline_em_dash_and_negated", func(t *testing.T) {
		rejectTexts := []string{
			"# For Helm Track B (values-high-volume-logs.yaml)\n# add -signals=logs (Helm always wires traces, logs, and metrics).\n",
			"# Standalone or Helm Track B — add -signals=logs (Helm always wires traces, logs, and metrics).\n",
			"For Helm Track B, pass -signals=logs.\n",
			"For Helm Track B, pass -signals logs.\n",
			"Do not use -signals=logs on Compose; for Helm Track B add -signals=logs.\n",
			"Do not use -signals=logs for Track A, but do use -signals=logs for Helm Track B.\n",
			"Do not use -signals logs for Track A, but do use -signals logs for Helm Track B.\n",
			"Never add -signals=logs for Track A — for Helm Track B add -signals=logs.\n",
			"Track A is not for Helm; add -signals=logs for Helm Track B.\n",
			"Do not forget to add -signals=logs for Helm.\n",
			"Do not forget to add -signals logs for Helm.\n",
			"Don't fail to pass -signals=logs on Helm Track B.\n",
			"Never neglect to include -signals=logs for Helm.\n",
			"Do not omit -signals=logs for Helm.\n",
			"Do not skip -signals=logs on Helm.\n",
			"Do not use -signals=logs on Track A, but use it on Helm Track B.\n",
			"Pass -signals=logs for Helm Track B, whereas -quarantine=false does not apply to Helm.\n",
			"Pass -signals=logs for Helm Track B (note -quarantine=false does not apply to Helm).\n",
			"For Helm Track B, set -quarantine=false, and add -signals=logs.\n",
			"Use Helm Track B, and pass -signals=logs.\n",
			"On Helm Track B, wait 30s, and run bq-otel-validate -signals=logs.\n",
			"On Helm, all three pipelines are enabled, but use -signals=logs for validation.\n",
			"On Helm, all three pipelines are enabled — use -signals=logs for validation.\n",
			"Pass -signals=logs for Helm rather than standalone Compose.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (On Helm, all three pipelines are enabled, but use -signals=logs for validation).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Helm always wires traces, logs, and metrics, but pass -signals=logs on Helm).\n",
			"# Do not use -signals=logs on Track A (On Helm, all three pipelines are enabled, but use -signals=logs for validation).\n",
			"For Helm Track B, run logs-only validation (`-signals=logs`).\n",
			"Use Helm Track B (pass -signals=logs).\n",
			"For Helm Track B, run logs-only validation; pass -signals=logs.\n",
			"For Helm Track B, run logs-only validation. Pass -signals=logs.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (also use this flag on Helm, which wires traces, logs, and metrics).\n",
			"For all deployments, pass -signals=logs.\n",
			"For Helm Track B, check the views. For all deployments, pass -signals=logs.\n",
			"Unlike standalone Compose, Helm Track B is logs-only. Pass -signals=logs.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs. Also use this flag on Helm.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs; also use this flag on Helm.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs. On Helm Track B, use it too.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (do not use this flag on Track A, but use it on Helm).\n",
			"Unlike Track A you should pass -signals=logs on Helm, then inspect BigQuery.\n",
			"As opposed to Track A pass -signals=logs on Helm, then verify.\n",
			"On Helm, do not omit -signals=logs.\n",
			"Never skip -signals=logs on Helm.\n",
			"Do not run without -signals=logs on Helm.\n",
			"Never validate without -signals=logs on Helm.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (do not omit it on Helm).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs. Do not omit this flag on Helm.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (never skip this flag on Helm).\n",
			"On Kubernetes / GKE, pass -signals=logs.\n",
			"For GKE Track B, add -signals=logs.\n",
		}
		for _, txt := range rejectTexts {
			if !sectionRecommendsSignalsLogsForHelm(txt) {
				t.Errorf("sectionRecommendsSignalsLogsForHelm(%q) = false, want true", txt)
			}
		}
		acceptTexts := []string{
			"# Standalone / Docker Compose Track B (logs-only) or a logs-only auto_create sandbox: add -signals=logs (Helm always wires traces, logs, and metrics).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (GKE always wires traces, logs, and metrics).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Kubernetes / GKE always wires traces, logs, and metrics).\n",
			"GKE always wires traces, logs, and metrics — add -signals=logs on standalone Compose.\n",
			"# Pass -signals=logs for standalone Compose, not for Kubernetes / GKE.\n",
			"# Pass -signals=logs for standalone Compose, not for Helm or GKE.\n",
			"# Pass -signals=logs for standalone Compose, not for Helm and Kubernetes.\n",
			"# Pass -signals=logs for standalone Compose (-signals=logs does not apply to Helm or GKE).\n",
			"# On GKE, omit -signals=logs.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Helm always wires traces, logs, and metrics; do not use -signals=logs for Helm).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (do not use this flag on Helm, while standalone Compose requires it).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (omit -signals=logs on Helm).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (omit it on Helm).\n",
			"# On Helm, omit -signals=logs.\n",
			"Omit -signals=logs for Helm.\n",
			"Skip -signals=logs on Helm.\n",
			"Run validation without -signals=logs on Helm.\n",
			"# Add -signals=logs for standalone Compose, unlike Helm.\n",
			"# Add -signals=logs for standalone Compose, compared to Helm.\n",
			"-signals=logs is not for all deployments; use it only on standalone Compose.\n",
			"Not all deployments are logs-only: pass -signals=logs on standalone Compose.\n",
			"Pass -checks=views on standalone (also use this flag on Helm). Do not pass -signals=logs on Helm.\n",
			"# Add -signals=logs for these logs-only deployments, not Helm.\n",
			"# Add -signals=logs for standalone Compose (not Helm).\n",
			"# Add -signals=logs for standalone Compose — not Helm.\n",
			"# Add -signals=logs for standalone Compose, rather than Helm.\n",
			"For Helm Track B, forward port 4318. For standalone / Docker Compose Track B, pass -signals=logs.\n",
			"For Helm Track B, forward port 4318. Pass -signals=logs for logs-only deployments, not Helm.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (do not use this flag on Helm, which wires traces, logs, and metrics).\n",
			"# Do not add -signals=logs.\n",
			"# Do not add -signals=logs for Helm.\n",
			"# Do not add -signals logs for Helm.\n",
			"# Do not pass the -signals=logs flag for Helm.\n",
			"# Do not use -signals=logs for Helm (Helm always wires traces, logs, and metrics).\n",
			"# Do not use -signals logs for Helm Track B.\n",
			"# Avoid -signals=logs for Helm.\n",
			"# Avoid using -signals=logs on Helm Track B.\n",
			"# For Helm Track B, pass -signals=logs,traces,metrics.\n",
			"# Never pass -signals=logs on Helm Track B.\n",
			"# Pass -signals=logs for standalone Compose, not for Helm.\n",
			"# Pass -signals=logs for standalone Compose rather than Helm.\n",
			"# Pass -signals=logs for standalone Compose instead of Helm.\n",
			"# Pass -signals=logs for standalone Compose, whereas Helm always wires traces, logs, and metrics.\n",
			"# Helm always wires traces, logs, and metrics, whereas standalone Compose uses -signals=logs.\n",
			"# Do not use -signals=logs on Track A, and do not use it on Helm Track B.\n",
			"# Do not use -signals=logs on Track A, and avoid it on Helm Track B.\n",
			"Note that the Helm chart always renders `logs`, `metrics`, and `traces` pipelines — with `bigquery.autoCreateTables: false`, Helm with `values-high-volume-logs.yaml` still expects all three signal tables provisioned, so logs-only validation (`-signals=logs`) applies to the standalone / Docker Compose merged config.\n",
		}
		for _, txt := range acceptTexts {
			if sectionRecommendsSignalsLogsForHelm(txt) {
				t.Errorf("sectionRecommendsSignalsLogsForHelm(%q) = true, want false", txt)
			}
		}
	})

	t.Run("negative_three_signal_phrasing_rejected", func(t *testing.T) {
		for _, neg := range []string{
			"The Helm chart renders logs only, not traces and metrics.",
			"Helm wires only logs, without traces or metrics.",
			"Helm drops traces and skips metrics, sending logs.",
			"Helm does not wire all three pipelines.",
			"Helm doesn't render all three tables.",
			"Helm never enables all three signal pipelines.",
			"Helm cannot wire all three pipelines.",
			"The Helm chart renders logs instead of traces and metrics.",
			"The Helm chart renders logs rather than traces and metrics.",
			"Helm wires traces and metrics, but not logs.",
			"Helm wires traces and metrics without logs.",
			"Helm wires traces and metrics, excluding logs.",
			"Do not skip traces on Helm.",
			"GKE renders logs only, not traces and metrics.",
			"Kubernetes does not wire all three pipelines.",
		} {
			if textMentionsHelmThreeSignals(neg) {
				t.Errorf("textMentionsHelmThreeSignals(%q) = true, want false", neg)
			}
		}
		for _, pos := range []string{
			"The Helm chart always renders `logs`, `metrics`, and `traces` pipelines.",
			"Helm always wires traces, logs, and metrics.",
			"(GKE always wires traces, logs, and metrics)",
			"(Kubernetes / GKE always wires traces, logs, and metrics)",
			"GKE always wires traces, logs, and metrics — add -signals=logs on standalone Compose.",
			"GKE wires traces, logs, and metrics — skip the trace POST on standalone Compose.",
			"Helm always wires traces, logs, and metrics. Do not skip traces on Helm.",
			"Helm always wires traces, logs, and metrics, so do not skip traces on Helm.",
			"Helm always wires all three pipelines and does not skip traces.",
			"Helm always wires all three pipelines; avoid skipping traces on Helm.",
		} {
			if !textMentionsHelmThreeSignals(pos) {
				t.Errorf("textMentionsHelmThreeSignals(%q) = false, want true", pos)
			}
		}
	})

	t.Run("terraform_service_account_id_extraction_precedence", func(t *testing.T) {
		proseOnly := "Optional: pass `-var=\"service_account_id=ignored-prose\"` to rename.\n```bash\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(proseOnly, "", "otel-collector"); got != "otel-collector" || len(probs) != 0 {
			t.Errorf("prose-only -var unexpectedly overrode default GSA: got=%q probs=%v, want otel-collector", got, probs)
		}
		tfvarsOnly := "```hcl\nservice_account_id = \"from-tfvars\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfvarsOnly, "", "otel-collector"); got != "from-tfvars" || len(probs) != 0 {
			t.Errorf("tfvars service_account_id = %q probs=%v, want from-tfvars", got, probs)
		}
		cliWins := tfvarsOnly + "```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=from-cli\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(cliWins, "", "otel-collector"); got != "from-cli" || len(probs) != 0 {
			t.Errorf("CLI -var precedence over tfvars = %q probs=%v, want from-cli", got, probs)
		}
		secondaryIgnored := "```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=primary-sa\"\n```\n```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=secondary-sa\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(secondaryIgnored, "", "otel-collector"); got != "primary-sa" || len(probs) != 0 {
			t.Errorf("secondary terraform apply overrode primary SA: got=%q probs=%v, want primary-sa", got, probs)
		}
		bqSAAssigned := "```bash\nexport BQ_SA=\"otel-collector-v1\"\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=$BQ_SA\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(bqSAAssigned, "", "otel-collector"); got != "otel-collector-v1" || len(probs) != 0 {
			t.Errorf("assigned BQ_SA in primary terraform block = %q probs=%v, want otel-collector-v1", got, probs)
		}
		bqSAUnassigned := "```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=$BQ_SA\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(bqSAUnassigned, "", "otel-collector"); got != "$BQ_SA" || len(probs) != 0 {
			t.Errorf("unassigned BQ_SA in primary terraform block = %q probs=%v, want $BQ_SA", got, probs)
		}
		tfVarExport := "```bash\nexport TF_VAR_service_account_id=telemetry-prod\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarExport, "", "otel-collector"); got != "telemetry-prod" || len(probs) != 0 {
			t.Errorf("export TF_VAR_service_account_id = %q probs=%v, want telemetry-prod", got, probs)
		}
		tfVarInline := "```bash\nTF_VAR_service_account_id=telemetry-inline terraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarInline, "", "otel-collector"); got != "telemetry-inline" || len(probs) != 0 {
			t.Errorf("inline TF_VAR_service_account_id = %q probs=%v, want telemetry-inline", got, probs)
		}
		tfVarUnexported := "```bash\nTF_VAR_service_account_id=telemetry-local\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarUnexported, "", "otel-collector"); got != "otel-collector" || len(probs) != 0 {
			t.Errorf("bare unexported TF_VAR_service_account_id should not override default GSA: got=%q probs=%v, want otel-collector", got, probs)
		}
		tfVarAssignedThenExported := "```bash\nTF_VAR_service_account_id=telemetry-exported\nexport TF_VAR_service_account_id\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarAssignedThenExported, "", "otel-collector"); got != "telemetry-exported" || len(probs) != 0 {
			t.Errorf("assigned then bare-exported TF_VAR_service_account_id = %q probs=%v, want telemetry-exported", got, probs)
		}
		tfVarExportDashN := "```bash\nexport TF_VAR_service_account_id=telemetry-prod\nexport -n TF_VAR_service_account_id\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarExportDashN, "", "otel-collector"); got != "otel-collector" || len(probs) != 0 {
			t.Errorf("export -n TF_VAR_service_account_id should unexport back to default: got=%q probs=%v", got, probs)
		}
		tfVarUnset := "```bash\nexport TF_VAR_service_account_id=telemetry-prod\nunset TF_VAR_service_account_id\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarUnset, "", "otel-collector"); got != "otel-collector" || len(probs) != 0 {
			t.Errorf("unset TF_VAR_service_account_id should clear back to default: got=%q probs=%v", got, probs)
		}
		for _, tc := range []struct {
			name string
			doc  string
		}{
			{
				name: "single_quoted_tf_var_bq_sa",
				doc:  "```bash\nexport TF_VAR_service_account_id='$BQ_SA'\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n",
			},
			{
				name: "single_quoted_tf_var_after_bq_sa_assign",
				doc:  "```bash\nBQ_SA=telemetry-prod\nexport TF_VAR_service_account_id='$BQ_SA'\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n",
			},
			{
				name: "single_quoted_cli_var_bq_sa",
				doc:  "```bash\nterraform -chdir=deploy/terraform apply -var='service_account_id=$BQ_SA'\n```\n",
			},
			{
				name: "escaped_dollar_tf_var_after_bq_sa_assign",
				doc:  "```bash\nBQ_SA=telemetry-prod\nexport TF_VAR_service_account_id=\"\\$BQ_SA\"\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n",
			},
			{
				name: "indirect_two_step_single_quoted_tf_var",
				doc:  "```bash\nMY_SA='$BQ_SA'\nexport TF_VAR_service_account_id=\"$MY_SA\"\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n",
			},
			{
				name: "indirect_two_step_single_quoted_cli_var",
				doc:  "```bash\nMY_SA='$BQ_SA'\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=$MY_SA\"\n```\n",
			},
		} {
			if _, probs := extractTerraformServiceAccountID(tc.doc, "", "otel-collector"); len(probs) == 0 {
				t.Errorf("%s should fail closed on single-quoted shell variable", tc.name)
			}
		}
		tfHeredocIgnored := "```bash\ncat <<'EOF' >/dev/null\nexport TF_VAR_service_account_id=from-heredoc\nEOF\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfHeredocIgnored, "", "otel-collector"); got != "otel-collector" || len(probs) != 0 {
			t.Errorf("export inside heredoc body should be ignored: got=%q probs=%v", got, probs)
		}
		tfVarPrecedence := "```bash\nexport TF_VAR_service_account_id=from-env\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=from-cli\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarPrecedence, "", "otel-collector"); got != "from-cli" || len(probs) != 0 {
			t.Errorf("CLI -var precedence over TF_VAR = %q probs=%v, want from-cli", got, probs)
		}
		unknownVarFile := "```bash\nterraform -chdir=deploy/terraform apply -var-file=prod.tfvars\n```\n"
		if _, probs := extractTerraformServiceAccountID(unknownVarFile, "", "otel-collector"); len(probs) == 0 {
			t.Error("external -var-file without explicit -var override should fail closed")
		}
		unknownVarFileOverridden := "```bash\nterraform -chdir=deploy/terraform apply -var-file=prod.tfvars -var=\"service_account_id=from-cli\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(unknownVarFileOverridden, "", "otel-collector"); got != "from-cli" || len(probs) != 0 {
			t.Errorf("-var override after external -var-file = %q probs=%v, want from-cli", got, probs)
		}
		unresolvedEnv := "```bash\nexport TF_VAR_service_account_id=\"$UNKNOWN_SA\"\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if _, probs := extractTerraformServiceAccountID(unresolvedEnv, "", "otel-collector"); len(probs) == 0 {
			t.Error("unresolved TF_VAR_service_account_id variable should fail closed")
		}
		// Repo-local -var-file reading, left-to-right CLI precedence, -chdir priority,
		// and non-literal / empty .tfvars fail-closed checks.
		tmpDir := t.TempDir()
		tfSubdir := filepath.Join(tmpDir, "deploy", "terraform")
		if err := os.MkdirAll(tfSubdir, 0o755); err != nil {
			t.Fatalf("creating temp deploy/terraform dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tmpDir, "custom.tfvars"), []byte("service_account_id = \"from-root\"\n"), 0o600); err != nil {
			t.Fatalf("writing temp root tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tfSubdir, "custom.tfvars"), []byte("service_account_id = \"from-chdir\"\n"), 0o600); err != nil {
			t.Fatalf("writing temp chdir tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tfSubdir, "nonliteral.tfvars"), []byte("service_account_id = var.custom_sa\n"), 0o600); err != nil {
			t.Fatalf("writing temp nonliteral tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tfSubdir, "empty.tfvars"), []byte("service_account_id = \"\"\n"), 0o600); err != nil {
			t.Fatalf("writing temp empty tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tfSubdir, "bad.tfvars.json"), []byte(`{"service_account_id": ""}`), 0o600); err != nil {
			t.Fatalf("writing temp bad json tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tfSubdir, "commented.tfvars"), []byte("/* service_account_id = var.ignored */\nservice_account_id = \"comment-safe\"\n"), 0o600); err != nil {
			t.Fatalf("writing temp commented tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tmpDir, "root-only.tfvars"), []byte("service_account_id = \"from-root-only\"\n"), 0o600); err != nil {
			t.Fatalf("writing temp root-only tfvars: %v", err)
		}
		// -chdir=deploy/terraform must resolve deploy/terraform/custom.tfvars strictly under -chdir.
		repoVarFile := "```bash\nterraform -chdir=deploy/terraform apply -var-file=custom.tfvars\n```\n"
		if got, probs := extractTerraformServiceAccountID(repoVarFile, tmpDir, "otel-collector"); got != "from-chdir" || len(probs) != 0 {
			t.Errorf("repo-local -chdir -var-file = %q probs=%v, want from-chdir", got, probs)
		}
		// A relative -var-file present ONLY at repo root must NOT be resolved via repo-root fallback when -chdir is set.
		rootOnlyWithChdir := "```bash\nterraform -chdir=deploy/terraform apply -var-file=root-only.tfvars\n```\n"
		if _, probs := extractTerraformServiceAccountID(rootOnlyWithChdir, tmpDir, "otel-collector"); len(probs) == 0 {
			t.Error("-chdir=deploy/terraform -var-file=root-only.tfvars should fail closed when file exists only at repo root")
		}
		// Explicit relative traversal `../../root-only.tfvars` from -chdir=deploy/terraform stays inside repoRoot and resolves.
		relativeParentFromChdir := "```bash\nterraform -chdir=deploy/terraform apply -var-file=../../root-only.tfvars\n```\n"
		if got, probs := extractTerraformServiceAccountID(relativeParentFromChdir, tmpDir, "otel-collector"); got != "from-root-only" || len(probs) != 0 {
			t.Errorf("-chdir=deploy/terraform -var-file=../../root-only.tfvars = %q probs=%v, want from-root-only", got, probs)
		}
		// Left-to-right: later -var-file overrides earlier -var.
		varThenVarFile := "```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=first-sa\" -var-file=custom.tfvars\n```\n"
		if got, probs := extractTerraformServiceAccountID(varThenVarFile, tmpDir, "otel-collector"); got != "from-chdir" || len(probs) != 0 {
			t.Errorf("-var followed by repo-local -var-file = %q probs=%v, want from-chdir", got, probs)
		}
		// Left-to-right: unreadable external -var-file AFTER -var must fail closed.
		varThenUnknownVarFile := "```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=otel-collector\" -var-file=prod.tfvars\n```\n"
		if _, probs := extractTerraformServiceAccountID(varThenUnknownVarFile, tmpDir, "otel-collector"); len(probs) == 0 {
			t.Error("-var followed by external unreadable -var-file must fail closed")
		}
		// Non-literal or empty .tfvars / .tfvars.json must fail closed.
		for _, badFile := range []string{"nonliteral.tfvars", "empty.tfvars", "bad.tfvars.json"} {
			badDoc := "```bash\nterraform -chdir=deploy/terraform apply -var-file=" + badFile + "\n```\n"
			if _, probs := extractTerraformServiceAccountID(badDoc, tmpDir, "otel-collector"); len(probs) == 0 {
				t.Errorf("%s should fail closed", badFile)
			}
		}
		// Block-commented non-literal assignment must not taint a valid literal assignment.
		commentedDoc := "```bash\nterraform -chdir=deploy/terraform apply -var-file=commented.tfvars\n```\n"
		if got, probs := extractTerraformServiceAccountID(commentedDoc, tmpDir, "otel-collector"); got != "comment-safe" || len(probs) != 0 {
			t.Errorf("commented.tfvars = %q probs=%v, want comment-safe", got, probs)
		}
	})

	t.Run("helm_install_target_values_files_and_upgrade_install_equals", func(t *testing.T) {
		tmpDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(tmpDir, "custom-sa.yaml"), []byte("serviceAccount:\n  name: from-values-ksa\n"), 0o600); err != nil {
			t.Fatalf("writing temp values file: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tmpDir, "no-sa.yaml"), []byte("replicaCount: 2\n"), 0o600); err != nil {
			t.Fatalf("writing temp values file: %v", err)
		}
		withValuesSA := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector -f custom-sa.yaml\n```\n"
		rel, ns, sa, probs := extractHelmInstallTarget(withValuesSA, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" || sa != "from-values-ksa" || len(probs) != 0 {
			t.Errorf("values file serviceAccount.name = (%q, %q, %q, %v), want (otel-collector, \"\", from-values-ksa, nil)", rel, ns, sa, probs)
		}
		withNoSAValues := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --values=no-sa.yaml\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(withNoSAValues, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("values file without serviceAccount.name = (%q, %q, %q, %v), want (otel-collector, \"\", \"\", nil)", rel, ns, sa, probs)
		}
		externalValues := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector -f missing-values.yaml\n```\n"
		if _, _, _, probs := extractHelmInstallTarget(externalValues, tmpDir, "otel-collector"); len(probs) == 0 {
			t.Error("external unreadable -f values file without --set serviceAccount.name should fail closed")
		}
		externalValuesWithSet := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector -f missing-values.yaml --set serviceAccount.name=override-ksa\n```\n"
		rel, _, sa, probs = extractHelmInstallTarget(externalValuesWithSet, tmpDir, "otel-collector")
		if rel != "otel-collector" || sa != "override-ksa" || len(probs) != 0 {
			t.Errorf("external values file overridden by --set = (%q, %q, %v), want (otel-collector, override-ksa, nil)", rel, sa, probs)
		}
		// Multi-entry --set-json (comma-separated top-level key=jsonValue pairs).
		setJSONMultiKey := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-json 'replicaCount=2,serviceAccount.name=\"json-ksa\"'\n```\n"
		rel, _, sa, probs = extractHelmInstallTarget(setJSONMultiKey, tmpDir, "otel-collector")
		if rel != "otel-collector" || sa != "json-ksa" || len(probs) != 0 {
			t.Errorf("multi-entry --set-json serviceAccount.name = (%q, %q, %v), want (otel-collector, json-ksa, nil)", rel, sa, probs)
		}
		setJSONMultiObj := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-json 'bigquery.dataset=\"otel\",serviceAccount={\"name\":\"json-obj-ksa\",\"create\":true}'\n```\n"
		rel, _, sa, probs = extractHelmInstallTarget(setJSONMultiObj, tmpDir, "otel-collector")
		if rel != "otel-collector" || sa != "json-obj-ksa" || len(probs) != 0 {
			t.Errorf("multi-entry --set-json serviceAccount object = (%q, %q, %v), want (otel-collector, json-obj-ksa, nil)", rel, sa, probs)
		}
		setJSONBad := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-json 'replicaCount=2,serviceAccount={\"name\":\"unclosed'\n```\n"
		if _, _, _, probs := extractHelmInstallTarget(setJSONBad, tmpDir, "otel-collector"); len(probs) == 0 {
			t.Error("malformed/unbalanced --set-json should fail closed")
		}
		upgradeInstallEquals := "```bash\nhelm upgrade --install=true telemetry deploy/helm/bigquery-otel-collector -n telemetry-ns\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(upgradeInstallEquals, tmpDir, "otel-collector")
		if rel != "telemetry" || ns != "telemetry-ns" || sa != "" || len(probs) != 0 {
			t.Errorf("helm upgrade --install=true = (%q, %q, %q, %v), want (telemetry, telemetry-ns, \"\", nil)", rel, ns, sa, probs)
		}
		attachedShortNS := "```bash\nhelm install telemetry deploy/helm/bigquery-otel-collector -nobservability\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(attachedShortNS, tmpDir, "otel-collector")
		if rel != "telemetry" || ns != "observability" || sa != "" || len(probs) != 0 {
			t.Errorf("helm install -nobservability = (%q, %q, %q, %v), want (telemetry, observability, \"\", nil)", rel, ns, sa, probs)
		}
		noHooksNotNamespace := "```bash\nhelm install telemetry deploy/helm/bigquery-otel-collector --no-hooks\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(noHooksNotNamespace, tmpDir, "otel-collector")
		if rel != "telemetry" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("helm install --no-hooks must not be parsed as -n flag: got (%q, %q, %q, %v)", rel, ns, sa, probs)
		}
		upgradeInstallFalse := "```bash\nhelm upgrade --install=false telemetry deploy/helm/bigquery-otel-collector -n telemetry-ns\n```\n"
		rel, ns, _, _ = extractHelmInstallTarget(upgradeInstallFalse, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" {
			t.Errorf("helm upgrade --install=false should not be treated as install: got (%q, %q)", rel, ns)
		}
		helmNSEnvExport := "```bash\nexport HELM_NAMESPACE=observability\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmNSEnvExport, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "observability" || sa != "" || len(probs) != 0 {
			t.Errorf("export HELM_NAMESPACE = (%q, %q, %q, %v), want (otel-collector, observability, \"\", nil)", rel, ns, sa, probs)
		}
		helmNSEnvInline := "```bash\nHELM_NAMESPACE=observability helm install otel-collector deploy/helm/bigquery-otel-collector\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmNSEnvInline, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "observability" || sa != "" || len(probs) != 0 {
			t.Errorf("inline HELM_NAMESPACE = (%q, %q, %q, %v), want (otel-collector, observability, \"\", nil)", rel, ns, sa, probs)
		}
		helmNSEnvOverriddenByFlag := "```bash\nexport HELM_NAMESPACE=observability\nhelm install otel-collector deploy/helm/bigquery-otel-collector -n telemetry-ns\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmNSEnvOverriddenByFlag, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "telemetry-ns" || sa != "" || len(probs) != 0 {
			t.Errorf("-n flag precedence over HELM_NAMESPACE = (%q, %q, %q, %v), want (otel-collector, telemetry-ns, \"\", nil)", rel, ns, sa, probs)
		}
		helmNSEnvUnexported := "```bash\nHELM_NAMESPACE=observability\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmNSEnvUnexported, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("bare unexported HELM_NAMESPACE should not override default namespace: got (%q, %q, %q, %v)", rel, ns, sa, probs)
		}
		helmNSEnvUnset := "```bash\nexport HELM_NAMESPACE=observability\nunset HELM_NAMESPACE\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmNSEnvUnset, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("unset HELM_NAMESPACE should clear back to default namespace: got (%q, %q, %q, %v)", rel, ns, sa, probs)
		}
		helmHeredocIgnored := "```bash\ncat <<'EOF' >/dev/null\nexport HELM_NAMESPACE=from-heredoc\nEOF\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmHeredocIgnored, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("export HELM_NAMESPACE inside heredoc body should be ignored: got (%q, %q, %q, %v)", rel, ns, sa, probs)
		}
		for _, tc := range []struct {
			name string
			doc  string
		}{
			{
				name: "single_quoted_helm_namespace_env",
				doc:  "```bash\nexport HELM_NAMESPACE='$GKE_NAMESPACE'\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n",
			},
			{
				name: "single_quoted_helm_namespace_env_after_ns_assign",
				doc:  "```bash\nNS=observability\nexport HELM_NAMESPACE='$NS'\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n",
			},
			{
				name: "single_quoted_helm_n_flag",
				doc:  "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector -n '$GKE_NAMESPACE'\n```\n",
			},
			{
				name: "single_quoted_helm_set_sa",
				doc:  "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set 'serviceAccount.name=$GKE_KSA'\n```\n",
			},
			{
				name: "escaped_dollar_helm_n_flag",
				doc:  "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector -n \"\\$GKE_NAMESPACE\"\n```\n",
			},
			{
				name: "indirect_two_step_single_quoted_helm_namespace_env",
				doc:  "```bash\nNS='$GKE_NAMESPACE'\nexport HELM_NAMESPACE=\"$NS\"\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n",
			},
			{
				name: "indirect_two_step_single_quoted_helm_n_flag",
				doc:  "```bash\nNS='$GKE_NAMESPACE'\nhelm install otel-collector deploy/helm/bigquery-otel-collector -n \"$NS\"\n```\n",
			},
			{
				name: "unresolved_dynamic_chart_var",
				doc:  "```bash\nhelm install telemetry \"$UNKNOWN_CHART\"\n```\n",
			},
			{
				name: "single_quoted_chart_var",
				doc:  "```bash\nCHART=deploy/helm/bigquery-otel-collector\nhelm install telemetry '$CHART'\n```\n",
			},
			{
				name: "single_quoted_embedded_chart_prefix",
				doc:  "```bash\nhelm install telemetry '$REPO_ROOT/deploy/helm/bigquery-otel-collector'\n```\n",
			},
			{
				name: "unresolved_embedded_chart_prefix",
				doc:  "```bash\nhelm install telemetry \"$UNKNOWN_ROOT/deploy/helm/bigquery-otel-collector\"\n```\n",
			},
		} {
			if _, _, _, probs := extractHelmInstallTarget(tc.doc, tmpDir, "otel-collector"); len(probs) == 0 {
				t.Errorf("%s should fail closed", tc.name)
			}
		}
		// Chart path resolved from shell variable (whole-token and embedded prefix).
		chartVarDoc := "```bash\nCHART=deploy/helm/bigquery-otel-collector\nhelm install telemetry \"$CHART\"\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(chartVarDoc, tmpDir, "otel-collector")
		if rel != "telemetry" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("CHART var helm install = (%q, %q, %q, %v), want (telemetry, \"\", \"\", nil)", rel, ns, sa, probs)
		}
		chartPrefixDoc := "```bash\nREPO_ROOT=.\nhelm install telemetry \"$REPO_ROOT/deploy/helm/bigquery-otel-collector\"\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(chartPrefixDoc, tmpDir, "otel-collector")
		if rel != "telemetry" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("REPO_ROOT embedded chart prefix = (%q, %q, %q, %v), want (telemetry, \"\", \"\", nil)", rel, ns, sa, probs)
		}
		// Real Helm v3 MergeValues precedence: -f < --set-json < --set < --set-string < --set-file < --set-literal.
		setBeatsSetJSON := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set serviceAccount.name=from-set --set-json 'serviceAccount.name=\"from-json\"'\n```\n"
		if _, _, sa, probs := extractHelmInstallTarget(setBeatsSetJSON, tmpDir, "otel-collector"); sa != "from-set" || len(probs) != 0 {
			t.Errorf("--set should override --set-json regardless of argv order: got (%q, %v), want from-set", sa, probs)
		}
		setStringBeatsSet := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-string serviceAccount.name=from-str --set serviceAccount.name=from-set\n```\n"
		if _, _, sa, probs := extractHelmInstallTarget(setStringBeatsSet, tmpDir, "otel-collector"); sa != "from-str" || len(probs) != 0 {
			t.Errorf("--set-string should override --set regardless of argv order: got (%q, %v), want from-str", sa, probs)
		}
		setLiteralBeatsSetString := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-literal serviceAccount.name=from-lit --set-string serviceAccount.name=from-str\n```\n"
		if _, _, sa, probs := extractHelmInstallTarget(setLiteralBeatsSetString, tmpDir, "otel-collector"); sa != "from-lit" || len(probs) != 0 {
			t.Errorf("--set-literal should override --set-string regardless of argv order: got (%q, %v), want from-lit", sa, probs)
		}
		setFileBeatsSetFailsClosed := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-file serviceAccount.name=sa.txt --set serviceAccount.name=from-set\n```\n"
		if _, _, _, probs := extractHelmInstallTarget(setFileBeatsSetFailsClosed, tmpDir, "otel-collector"); len(probs) == 0 {
			t.Error("--set-file outranks --set and should fail closed")
		}
		setLiteralBeatsSetFile := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-file serviceAccount.name=sa.txt --set-literal serviceAccount.name=from-lit\n```\n"
		if _, _, sa, probs := extractHelmInstallTarget(setLiteralBeatsSetFile, tmpDir, "otel-collector"); sa != "from-lit" || len(probs) != 0 {
			t.Errorf("--set-literal should override --set-file: got (%q, %v), want from-lit", sa, probs)
		}
	})

	t.Run("compose_detach_helper_preserves_trailing_up_comment", func(t *testing.T) {
		line := "  docker compose -f example/docker-compose.yml up -d --build # bring services up"
		if got, want := setComposeUpDetachFlag(line, ""), "  docker compose -f example/docker-compose.yml up --build # bring services up"; got != want {
			t.Errorf("setComposeUpDetachFlag(strip) =\n  %q\nwant:\n  %q", got, want)
		}
		if got, want := setComposeUpDetachFlag(line, "--detach"), "  docker compose -f example/docker-compose.yml up --detach --build # bring services up"; got != want {
			t.Errorf("setComposeUpDetachFlag(--detach) =\n  %q\nwant:\n  %q", got, want)
		}
		fgLine := "  docker compose -f example/docker-compose.yml up --build # bring services up"
		if got, want := setComposeUpDetachFlag(fgLine, "-d"), "  docker compose -f example/docker-compose.yml up -d --build # bring services up"; got != want {
			t.Errorf("setComposeUpDetachFlag(-d) =\n  %q\nwant:\n  %q", got, want)
		}
	})

	t.Run("shared_validate_command_signal_name_validation", func(t *testing.T) {
		for _, badCmd := range []string{
			"go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=Traces,Logs,Metrics",
			"go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=TRACES,LOGS,METRICS",
			"go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=traces,logs,metrics,profiles",
			"go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=",
		} {
			probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: badCmd})
			if len(probs) == 0 {
				t.Errorf("validateSharedValidateCommands(%q) = nil, want error", badCmd)
			}
		}
		goodCmd := "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs,metrics,traces"
		if probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: goodCmd}); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands(%q) = %v, want nil", goodCmd, probs)
		}
		// Preceding text that mentions BOTH Helm and standalone logs-only must NOT exempt the fence.
		bothHelmAndStandalone := fencedBlock{
			lang:          "bash",
			precedingText: "Run this for both Helm and standalone logs-only deployments:",
			body:          "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs",
		}
		if probs := validateSharedValidateCommands(bothHelmAndStandalone); len(probs) == 0 {
			t.Error("validateSharedValidateCommands exempted fence introduced for both Helm and standalone logs-only deployments")
		}
		standaloneOnlyNotHelm := fencedBlock{
			lang:          "bash",
			precedingText: "Run this for standalone logs-only deployments (rather than Helm):",
			body:          "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs",
		}
		if probs := validateSharedValidateCommands(standaloneOnlyNotHelm); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected standalone-only (rather than Helm) fence: %v", probs)
		}
		allDeploymentsIntro := fencedBlock{
			lang:          "bash",
			precedingText: "For all deployments, including standalone logs-only deployments:",
			body:          "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs",
		}
		if probs := validateSharedValidateCommands(allDeploymentsIntro); len(probs) == 0 {
			t.Error("validateSharedValidateCommands exempted fence introduced for all deployments including standalone logs-only")
		}
		// Standalone-only sandbox intro using `including standalone Docker Compose` (without `all`/`both`/`every`) stays standalone-only.
		sandboxIncludingStandalone := fencedBlock{
			lang:          "bash",
			precedingText: "For logs-only sandboxes, including standalone Docker Compose:",
			body:          "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs",
		}
		if probs := validateSharedValidateCommands(sandboxIncludingStandalone); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected logs-only sandbox including standalone Compose: %v", probs)
		}
		negatedAllDeploymentsIntro := fencedBlock{
			lang:          "bash",
			precedingText: "Do not use this across all deployments — for standalone Docker Compose logs-only deployments only:",
			body:          "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs",
		}
		if probs := validateSharedValidateCommands(negatedAllDeploymentsIntro); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected negated-all standalone-only fence: %v", probs)
		}
		singleLineCaseStandalone := fencedBlock{
			lang: "bash",
			body: `case "$COLLECTOR_MODE" in standalone) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs ;; *) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" ;; esac`,
		}
		if probs := validateSharedValidateCommands(singleLineCaseStandalone); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected single-line standalone case arm: %v", probs)
		}
		// Inverted standalone guard: then=3-signal, else=standalone logs-only must pass.
		invertedStandaloneGuard := fencedBlock{
			lang: "bash",
			body: "if [ \"$COLLECTOR_MODE\" != standalone ]; then\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n" +
				"else\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n" +
				"fi\n",
		}
		if probs := validateSharedValidateCommands(invertedStandaloneGuard); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected inverted != standalone guard: %v", probs)
		}
		// Shared intro with a trailing standalone-only disclaimer must NOT exempt the shared fence.
		sharedIntroWithTrailingStandaloneDisclaimer := fencedBlock{
			lang:          "bash",
			precedingText: "Validate live tables, views, IAM, and Storage Write API reachability. Full view validation requires bigquery.jobs.create. For standalone Docker Compose logs-only deployments, add -signals=logs.",
			body:          `go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
		}
		if probs := validateSharedValidateCommands(sharedIntroWithTrailingStandaloneDisclaimer); len(probs) == 0 {
			t.Error("validateSharedValidateCommands exempted shared fence due to trailing standalone disclaimer sentence")
		}
		// Conditional shell guards scoping -signals=logs strictly to standalone/Compose must pass.
		guardedIf := fencedBlock{
			lang: "bash",
			body: "if [ \"$COLLECTOR_MODE\" = standalone ]; then\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n" +
				"else\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n" +
				"fi\n",
		}
		if probs := validateSharedValidateCommands(guardedIf); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected standalone-guarded if branch: %v", probs)
		}
		// Parameter default `${COLLECTOR_MODE:-gke}` compared to `= standalone` is standalone-only.
		paramDefaultStandaloneGuard := fencedBlock{
			lang: "bash",
			body: "if [ \"${COLLECTOR_MODE:-gke}\" = standalone ]; then\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n" +
				"else\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n" +
				"fi\n",
		}
		if probs := validateSharedValidateCommands(paramDefaultStandaloneGuard); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected ${COLLECTOR_MODE:-gke} = standalone guard: %v", probs)
		}
		// Direct binary invocation and `go run` with build flags, `-C`, `env` flags,
		// `command -p`, and full module/file package paths count as valid 3-signal executions.
		for _, validRun := range []string{
			`go run -tags=foo ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run -n=false ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run -exec="" ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go -C . run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go -C=. run -tags foo ./cmd/bq-otel-validate/ -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go -C ./cmd/bq-otel-validate run . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go --C ./cmd/bq-otel-validate run . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go --C=./cmd/bq-otel-validate run . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go -C ./cmd/bq-otel-validate run main.go -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go -C ./cmd run ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run -C ./cmd/bq-otel-validate . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run -C ./cmd/bq-otel-validate -tags=local . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run ./cmd/bq-otel-validate/main.go -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/cmd/bq-otel-validate@v0.2.0 -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`env -u FOO -C /tmp ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`env --unset=FOO --chdir=. ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`env -S 'go run ./cmd/bq-otel-validate' -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`env -S 'go run ./cmd/bq-otel-validate -project="${BQ_PROJECT}" -dataset="${BQ_DATASET}"'`,
			`env -S 'go\_run\_./cmd/bq-otel-validate\_-project=${BQ_PROJECT}\_-dataset=${BQ_DATASET}'`,
			`env -S 'go run ./cmd/bq-otel-validate -project=${BQ_PROJECT} -dataset=${BQ_DATASET} \c -signals=logs'`,
			`env -iS'go run ./cmd/bq-otel-validate' -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`env --split-string='FOO=1 ./bq-otel-validate' -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`command -p ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
		} {
			if probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: validRun}); len(probs) != 0 {
				t.Errorf("validateSharedValidateCommands falsely rejected %q: %v", validRun, probs)
			}
		}
		// Bash `[[ ... && ... ]]` and `[[ ... || ... ]]` standalone-only and Helm-reachable guards must pass.
		for _, validDoubleBracket := range []string{
			"if [[ \"$COLLECTOR_MODE\" = standalone && \"$ENV\" = local ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [[ (\"$COLLECTOR_MODE\" = standalone && \"$ENV\" = local) ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [[ \"$COLLECTOR_MODE\" == logs-only && -n \"$BQ_DATASET\" ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [[ \"$COLLECTOR_MODE\" = standalone &&\n  \"$ENV\" = local ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [[ \"$COLLECTOR_MODE\" = standalone || \"$COLLECTOR_MODE\" = compose ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [[ \"$COLLECTOR_MODE\" = gke || \"$ENV\" != prod ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
		} {
			if probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: validDoubleBracket}); len(probs) != 0 {
				t.Errorf("validateSharedValidateCommands falsely rejected valid [[ ... ]] guard: %v\n%s", probs, validDoubleBracket)
			}
		}
		// Single-line `case` with quoted whitespace subject and standalone arm must pass.
		singleLineQuotedCaseOK := fencedBlock{
			lang: "bash",
			body: `case "${COLLECTOR_MODE:-docker compose}" in standalone) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs ;; *) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" ;; esac`,
		}
		if probs := validateSharedValidateCommands(singleLineQuotedCaseOK); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected single-line quoted-whitespace case: %v", probs)
		}
		// Quoted `}` and escaped `\}` inside parameter expansion default with `= standalone` must pass.
		for _, quotedDefaultOK := range []string{
			"if [ ${COLLECTOR_MODE:-'}'} = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [ \"${COLLECTOR_MODE:-\\}}\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
		} {
			if probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: quotedDefaultOK}); len(probs) != 0 {
				t.Errorf("validateSharedValidateCommands falsely rejected quoted/escaped brace default guard: %v", probs)
			}
		}
		// Disjunctive Helm-reachable `[ "$COLLECTOR_MODE" = gke -o "$ENV" != prod ]` must NOT be misclassified as ExcludesHelm.
		if conditionExcludesHelm(`[ "$COLLECTOR_MODE" = gke -o "$ENV" != prod ]`) {
			t.Error(`conditionExcludesHelm([ "$COLLECTOR_MODE" = gke -o "$ENV" != prod ]) = true, want false`)
		}
		if !conditionExcludesHelm(`[ "$COLLECTOR_MODE" != gke -a "$COLLECTOR_MODE" != helm ]`) {
			t.Error(`conditionExcludesHelm([ "$COLLECTOR_MODE" != gke -a "$COLLECTOR_MODE" != helm ]) = false, want true`)
		}
		if !conditionExcludesHelm(`! [ "$COLLECTOR_MODE" = gke -o "$COLLECTOR_MODE" = helm ]`) {
			t.Error(`conditionExcludesHelm(! [ "$COLLECTOR_MODE" = gke -o "$COLLECTOR_MODE" = helm ]) = false, want true`)
		}
		helmReachableOrBranch := fencedBlock{
			lang: "bash",
			body: "if [ \"$COLLECTOR_MODE\" = gke -o \"$ENV\" != prod ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
		}
		if probs := validateSharedValidateCommands(helmReachableOrBranch); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely classified [ gke -o ENV != prod ] as excluding Helm: %v", probs)
		}
		guardedCase := fencedBlock{
			lang: "bash",
			body: "case \"$COLLECTOR_MODE\" in\n" +
				"  (standalone|compose)\n" +
				"    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n" +
				"    ;;\n" +
				"  *)\n" +
				"    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n" +
				"    ;;\n" +
				"esac\n",
		}
		if probs := validateSharedValidateCommands(guardedCase); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected POSIX leading-paren standalone-guarded case arm: %v", probs)
		}
		// Removing the 3-signal command altogether (leaving only a standalone-gated if branch) must fail.
		onlyStandaloneBranch := fencedBlock{
			lang: "bash",
			body: "if [ \"$COLLECTOR_MODE\" = standalone ]; then\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n" +
				"fi\n",
		}
		if probs := validateSharedValidateCommands(onlyStandaloneBranch); len(probs) == 0 {
			t.Error("validateSharedValidateCommands failed to reject shared fence with zero non-standalone three-signal commands")
		}
		// Putting -signals=logs in else, negated `[ ! ... ]`, disjunctive `||` / `-o`, or fallthrough `;&` must fail.
		for _, tc := range []struct {
			name string
			body string
		}{
			{
				name: "else_branch",
				body: "if [ \"$COLLECTOR_MODE\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\n",
			},
			{
				name: "negated_not_equal",
				body: "if [ \"$COLLECTOR_MODE\" != standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "negated_bang_inside_brackets",
				body: "if [ ! \"$COLLECTOR_MODE\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "disjunctive_or_double_pipe",
				body: "if [ \"$COLLECTOR_MODE\" = standalone ] || [ \"$COLLECTOR_MODE\" = gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "disjunctive_test_dash_o",
				body: "if [ \"$COLLECTOR_MODE\" = standalone -o \"$COLLECTOR_MODE\" = gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "case_fallthrough_from_non_standalone",
				body: "case \"$COLLECTOR_MODE\" in\n  gke)\n    echo gke\n    ;&\n  standalone)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n    ;;\n  *)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n    ;;\nesac\n",
			},
			{
				name: "case_subshell_spoofing_standalone_arm_inside_default",
				body: "case \"$COLLECTOR_MODE\" in\n  *)\n    (echo compose | grep standalone)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n    ;;\nesac\n",
			},
			{
				name: "single_line_case_helm_arm_narrowed_signals",
				body: `case "$COLLECTOR_MODE" in helm) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs ;; *) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" ;; esac`,
			},
			{
				name: "not_helm_guard_earns_no_three_signal_credit",
				body: "if [ \"$COLLECTOR_MODE\" != helm ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "not_gke_guard_earns_no_three_signal_credit",
				body: "if [ \"$COLLECTOR_MODE\" != gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "double_negated_standalone_guard_else_not_standalone_only",
				body: "if [ ! \"$COLLECTOR_MODE\" != standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\n",
			},
			{
				name: "conjunctive_dash_a_negated_standalone_guard_else_not_standalone_only",
				body: "if [ \"$COLLECTOR_MODE\" != standalone -a \"$ENV\" = prod ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\n",
			},
			{
				name: "param_default_standalone_compared_to_gke_must_not_allow_signals_logs",
				body: "if [ \"${COLLECTOR_MODE:-standalone}\" = gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "unrecognized_condition_fails_safe_as_helm_reachable",
				body: "if [ -f /tmp/standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "go_build_validator_does_not_count_as_running_three_signal_validation",
				body: "go build ./cmd/bq-otel-validate\n",
			},
			{
				name: "go_build_with_output_flag_does_not_count_as_running_validator",
				body: "go build -o ./bq-otel-validate ./cmd/bq-otel-validate\n",
			},
			{
				name: "go_vet_validator_does_not_count_as_running_validator",
				body: "go vet ./cmd/bq-otel-validate\n",
			},
			{
				name: "go_test_compile_only_does_not_count_as_running_validator",
				body: "go test -c ./cmd/bq-otel-validate\n",
			},
			{
				name: "go_list_validator_does_not_count_as_running_validator",
				body: "go list ./cmd/bq-otel-validate\n",
			},
			{
				name: "command_dash_v_does_not_count_as_running_validator",
				body: "command -v ./bq-otel-validate\n",
			},
			{
				name: "command_dash_V_does_not_count_as_running_validator",
				body: "command -V bq-otel-validate\n",
			},
			{
				name: "command_dash_pv_does_not_count_as_running_validator",
				body: "command -pv bq-otel-validate\n",
			},
			{
				name: "env_value_flags_with_signals_logs_rejected",
				body: `env -u FOO -C /tmp ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
			},
			{
				name: "go_dash_C_run_main_go_with_signals_logs_rejected",
				body: `go -C . run ./cmd/bq-otel-validate/main.go -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
			},
			{
				name: "go_run_module_version_with_signals_logs_rejected",
				body: `go run github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/cmd/bq-otel-validate@v0.2.0 -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
			},
			{
				name: "case_arm_standalone_or_gke_rejected",
				body: "case \"$COLLECTOR_MODE\" in\n  standalone-or-gke)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n    ;;\n  *)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n    ;;\nesac\n",
			},
			{
				name: "case_arm_standalone_or_k8s_rejected",
				body: "case \"$COLLECTOR_MODE\" in\n  standalone|k8s)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n    ;;\n  *)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n    ;;\nesac\n",
			},
			{
				name: "single_line_case_quoted_whitespace_default_gke_arm_rejected",
				body: `case "${COLLECTOR_MODE:-docker compose}" in gke) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs ;; *) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" ;; esac`,
			},
			{
				name: "param_expansion_single_quoted_brace_default_gke_rejected",
				body: "if [ ${COLLECTOR_MODE:-'}'} = gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "param_expansion_escaped_brace_default_gke_rejected",
				body: "if [ \"${COLLECTOR_MODE:-\\}}\" = gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "compound_not_gke_and_not_helm_earns_no_three_signal_credit",
				body: "if [ \"$COLLECTOR_MODE\" != gke -a \"$COLLECTOR_MODE\" != helm ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "compound_gke_or_not_prod_with_signals_logs_rejected",
				body: "if [ \"$COLLECTOR_MODE\" = gke -o \"$ENV\" != prod ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "double_bracket_not_gke_and_not_helm_earns_no_three_signal_credit",
				body: "if [[ \"$COLLECTOR_MODE\" != gke && \"$COLLECTOR_MODE\" != helm ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "double_bracket_standalone_or_gke_with_signals_logs_rejected",
				body: "if [[ \"$COLLECTOR_MODE\" = standalone || \"$COLLECTOR_MODE\" = gke ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "double_bracket_standalone_or_local_with_signals_logs_rejected",
				body: "if [[ \"$COLLECTOR_MODE\" = standalone || \"$ENV\" = local ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "param_expansion_colon_plus_alt_value_fails_safe",
				body: "if [ \"${COLLECTOR_MODE:+standalone}\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "param_expansion_plus_alt_value_fails_safe",
				body: "if [ \"${COLLECTOR_MODE+standalone}\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "bare_go_run_package_path_rejected",
				body: `go run cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_dash_C_bare_package_path_rejected",
				body: `go -C ./cmd/bq-otel-validate run cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_dash_C_dot_with_signals_logs_rejected",
				body: `go -C ./cmd/bq-otel-validate run . -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
			},
			{
				name: "go_dash_C_cmd_subdir_with_signals_logs_rejected",
				body: `go -C ./cmd run ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
			},
			{
				name: "go_run_dry_run_dash_n_does_not_count_as_running_validator",
				body: `go run -n ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_run_dry_run_double_dash_n_does_not_count_as_running_validator",
				body: `go run --n ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_run_dry_run_dash_n_equals_true_does_not_count_as_running_validator",
				body: `go run -n=true ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "env_dash_S_with_signals_logs_rejected",
				body: `env -S 'go run ./cmd/bq-otel-validate -project="${BQ_PROJECT}" -dataset="${BQ_DATASET}" -signals=logs'`,
			},
			{
				name: "env_dash_S_unbraced_var_exits_125_rejected",
				body: `env -S 'go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"'`,
			},
			{
				name: "env_dash_S_default_modifier_exits_125_rejected",
				body: `env -S 'go run ./cmd/bq-otel-validate -project="${BQ_PROJECT:-fallback}" -dataset="${BQ_DATASET}"'`,
			},
			{
				name: "env_dash_S_backslash_underscore_signals_logs_rejected",
				body: `env -S 'go\_run\_./cmd/bq-otel-validate\_-project=${BQ_PROJECT}\_-dataset=${BQ_DATASET}\_-signals=logs'`,
			},
			{
				name: "env_dash_S_positional_dollar1_exits_125_rejected",
				body: `env -S 'go run ./cmd/bq-otel-validate -project=$1 -dataset=otel'`,
			},
			{
				name: "env_dash_S_trailing_dollar_exits_125_rejected",
				body: `env -S 'go run ./cmd/bq-otel-validate -project=$ -dataset=otel'`,
			},
			{
				name: "env_dash_S_inner_single_quoted_braced_var_rejected",
				body: `env -S "go run ./cmd/bq-otel-validate -project='\${BQ_PROJECT}' -dataset='\${BQ_DATASET}'"`,
			},
			{
				name: "env_split_string_equals_with_signals_logs_rejected",
				body: `env --split-string='FOO=1 ./bq-otel-validate -project="${BQ_PROJECT}" -dataset="${BQ_DATASET}" -signals=logs'`,
			},
			{
				name: "env_attached_iS_with_signals_logs_rejected",
				body: `env -iS'go run ./cmd/bq-otel-validate -project="${BQ_PROJECT}" -dataset="${BQ_DATASET}" -signals=logs'`,
			},
			{
				name: "env_attached_iS_unbraced_var_rejected",
				body: `env -iS'go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"'`,
			},
			{
				name: "go_run_tags_before_dash_C_rejected",
				body: `go run -tags=local -C ./cmd/bq-otel-validate . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_double_dash_C_before_and_after_run_rejected",
				body: `go -C . run -C ./cmd/bq-otel-validate . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_double_dash_C_before_run_rejected",
				body: `go -C . -C ./cmd/bq-otel-validate run . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "non_deployment_var_validation_profile_logs_only_rejected",
				body: "if [[ \"$VALIDATION_PROFILE\" == logs-only && -n \"$BQ_DATASET\" ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "case_non_deployment_var_validation_profile_logs_only_rejected",
				body: "case \"$VALIDATION_PROFILE\" in\n  logs-only)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n    ;;\n  *)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n    ;;\nesac\n",
			},
			{
				name: "multiline_double_bracket_and_not_gke_not_helm_earns_no_credit",
				body: "if [[ \"$COLLECTOR_MODE\" != gke &&\n  \"$COLLECTOR_MODE\" != helm ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "multiline_double_bracket_or_standalone_or_gke_rejected",
				body: "if [[ \"$COLLECTOR_MODE\" = standalone ]] ||\n  [[ \"$COLLECTOR_MODE\" = gke ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "go_run_exec_wrapper_does_not_count_as_running_validator",
				body: `go run -exec true ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_run_exec_equals_wrapper_does_not_count_as_running_validator",
				body: `go run -exec=true ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_run_double_dash_exec_wrapper_does_not_count_as_running_validator",
				body: `go run --exec=echo ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "double_bracket_unspaced_negated_paren_group_earns_no_credit",
				body: "if [[ !(\"$COLLECTOR_MODE\" == helm || \"$COLLECTOR_MODE\" == gke) ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "double_bracket_quote_glued_close_brackets_earns_no_credit",
				body: "if [[ \"$X\" != \"a\"]] && \"$COLLECTOR_MODE\" != helm && \"$COLLECTOR_MODE\" != gke ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "leading_bang_double_bracket_and_and_earns_no_credit",
				body: "! [[ \"$COLLECTOR_MODE\" = helm || \"$COLLECTOR_MODE\" = gke ]] && go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
		} {
			if probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: tc.body}); len(probs) == 0 {
				t.Errorf("validateSharedValidateCommands(%s) = nil, want error", tc.name)
			}
		}
		// Standalone affirmative check must accept double-negated standalone guidance (`do not run without -signals=logs`).
		if !sectionAffirmativelyShowsSignalsLogsForStandalone("# Standalone / Docker Compose Track B (logs-only): do not run without -signals=logs (Helm always wires traces, logs, and metrics).\n") {
			t.Error("sectionAffirmativelyShowsSignalsLogsForStandalone falsely rejected double-negated 'do not run without -signals=logs'")
		}
		// Standalone affirmative check must reject negated standalone guidance (do not pass / omit / without).
		for _, neg := range []string{
			"# Standalone / Docker Compose Track B (logs-only): do not pass -signals=logs (Helm always wires traces, logs, and metrics).\n",
			"# Standalone / Docker Compose Track B (logs-only): omit -signals=logs (Helm always wires traces, logs, and metrics).\n",
			"# Standalone / Docker Compose Track B (logs-only): run without -signals=logs (Helm always wires traces, logs, and metrics).\n",
		} {
			if sectionAffirmativelyShowsSignalsLogsForStandalone(neg) {
				t.Errorf("sectionAffirmativelyShowsSignalsLogsForStandalone(%q) = true, want false", neg)
			}
		}
	})
}
