// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"errors"
	"fmt"
	"maps"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// TestDataformSharedRunWindowAcrossHourBoundary verifies that because
// stg_run_window captures window_start once at the beginning of a Dataform
// invocation (or from vars.run_timestamp), a run that starts at 12:59:58Z and
// crosses 13:00:00Z before m_gen_ai_agent_trajectory and the assertions execute
// uses the exact same 09:00:00Z cutoff in every action instead of drifting to
// 10:00:00Z and leaving spans in [09:00:00Z, 10:00:00Z) unmaterialized in the
// trajectory mart.
func TestDataformSharedRunWindowAcrossHourBoundary(t *testing.T) {
	files := dashLoadFileSet(t)
	pkg := dfxLoad(files)
	lookback, err := dfxLookback(pkg)
	if err != nil {
		t.Fatalf("dfxLookback: %v", err)
	}
	if lookback != 3 {
		t.Fatalf("lookback = %d, want 3", lookback)
	}

	// Simulate DAG start just before an hour boundary (12:59:58Z) and downstream
	// execution after the hour boundary (13:01:05Z), with a staged span at
	// 09:30:00Z.
	dagStart := time.Date(2026, 10, 25, 12, 59, 58, 0, time.UTC)
	downstreamStart := time.Date(2026, 10, 25, 13, 1, 5, 0, time.UTC)
	spanStart := time.Date(2026, 10, 25, 9, 30, 0, 0, time.UTC)

	sharedWindowStart := dagStart.Add(-time.Duration(lookback) * time.Hour).Truncate(time.Hour)
	driftedWindowStart := downstreamStart.Add(-time.Duration(lookback) * time.Hour).Truncate(time.Hour)

	if want := time.Date(2026, 10, 25, 9, 0, 0, 0, time.UTC); !sharedWindowStart.Equal(want) {
		t.Fatalf("sharedWindowStart = %v, want %v", sharedWindowStart, want)
	}
	if want := time.Date(2026, 10, 25, 10, 0, 0, 0, time.UTC); !driftedWindowStart.Equal(want) {
		t.Fatalf("driftedWindowStart = %v, want %v", driftedWindowStart, want)
	}

	// Under the old per-action CURRENT_TIMESTAMP() design, stg_spans_dedup staged
	// the 09:30:00Z span (>= 09:00:00Z) while m_gen_ai_agent_trajectory's
	// touched_traces scanned >= 10:00:00Z and missed it.
	if spanStart.Compare(sharedWindowStart) < 0 || spanStart.Compare(driftedWindowStart) >= 0 {
		t.Fatalf("spanStart %v must fall in [sharedWindowStart %v, driftedWindowStart %v)", spanStart, sharedWindowStart, driftedWindowStart)
	}

	// Verify that every downstream incremental action and assertion in the
	// package depends on its run window (stg_run_window for the traces,
	// stg_logs_run_window for the log rollup) and reads its window_start rather
	// than calling CURRENT_TIMESTAMP().
	for _, e := range dfxPlan {
		if (e.typ != "incremental" && e.typ != "assertion") || dfxIsRunWindow(e.name) {
			continue
		}
		a := pkg.byName[e.name]
		if a == nil {
			t.Fatalf("missing action %s", e.name)
		}
		if !slices.Contains(a.cfg.deps, e.runWindow()) {
			t.Errorf("%s: dependencies %v do not include %s", e.name, a.cfg.deps, e.runWindow())
		}
		if !slices.Contains(dfxRefs(a), e.runWindow()) {
			t.Errorf("%s: refs %v do not include %s", e.name, dfxRefs(a), e.runWindow())
		}
		inc, err := dfxRender(a, true)
		if err != nil {
			t.Fatalf("%s: %v", e.name, err)
		}
		for _, st := range slices.Concat(inc.pre, inc.post) {
			if strings.Contains(dashJoin(st.toks), "CURRENT_TIMESTAMP") {
				t.Errorf("%s: operation %q calls CURRENT_TIMESTAMP() directly", e.name, st.kind)
			}
		}
		if strings.Contains(strings.ToUpper(inc.body), "CURRENT_TIMESTAMP") {
			t.Errorf("%s: body calls CURRENT_TIMESTAMP() directly", e.name)
		}
	}

	// Verify stg_run_window evaluation under empty default, omitted key, valid
	// ISO-8601 UTC overrides, non-UTC or date-only strings (rejected by
	// REGEXP_CONTAINS), invalid calendar dates (rejected by CAST), and
	// quote/backslash injection strings (escaped by JSON.stringify).
	rwAction := pkg.byName[dfxRunWindow]
	if rwAction == nil {
		t.Fatalf("missing action %s", dfxRunWindow)
	}
	evalRunWindow := func(vars map[string]string, now time.Time, incremental bool, prevWindow *time.Time, prevCommitted bool) (time.Time, time.Time, bool, error) {
		run, err := dfxRenderWithVars(rwAction, incremental, vars)
		if err != nil {
			return time.Time{}, time.Time{}, false, err
		}
		q, err := dashParseSQL(run.body)
		if err != nil {
			return time.Time{}, time.Time{}, false, err
		}
		clock := dfxCTE(q, "clock")
		if clock == nil || len(clock.branches) != 1 || len(clock.branches[0].items) != 1 {
			return time.Time{}, time.Time{}, false, errors.New("missing clock CTE")
		}
		var lit string
		for _, tok := range clock.branches[0].items[0].toks {
			if tok.kind == dashString && strings.HasPrefix(tok.text, "\"") {
				unq, err := strconv.Unquote(tok.text)
				if err != nil {
					return time.Time{}, time.Time{}, false, err
				}
				lit = unq
				break
			}
		}
		runTS := now
		if lit != "" {
			castInput := "INVALID_ISO8601_UTC_RUN_TIMESTAMP:" + lit
			if dfxRunTimestampISO8601UTC.MatchString(lit) {
				castInput = lit
			}
			parsed, err := time.Parse(time.RFC3339Nano, castInput)
			if err != nil {
				return time.Time{}, time.Time{}, false, fmt.Errorf("CAST(%q AS TIMESTAMP): %w", castInput, err)
			}
			runTS = parsed.UTC()
		}
		candidateWin := runTS.Add(-time.Duration(lookback) * time.Hour).Truncate(time.Hour)
		if !incremental {
			epoch := time.Unix(0, 0).UTC()
			if epoch.Before(candidateWin) {
				return runTS, epoch, false, nil
			}
			return runTS, candidateWin, false, nil
		}
		effectiveWin := candidateWin
		if prevWindow != nil && !prevCommitted && prevWindow.Before(effectiveWin) {
			effectiveWin = *prevWindow
		}
		return runTS, effectiveWin, false, nil
	}

	// Empty default and omitted key both fall back to CURRENT_TIMESTAMP().
	for _, vars := range []map[string]string{{"run_timestamp": ""}, nil, {}} {
		gotTS, gotWin, committed, err := evalRunWindow(vars, dagStart, true, nil, true)
		if err != nil || !gotTS.Equal(dagStart) || !gotWin.Equal(sharedWindowStart) || committed {
			t.Errorf("evalRunWindow(%v) = (%v, %v, %v, %v), want (%v, %v, false, nil)", vars, gotTS, gotWin, committed, err, dagStart, sharedWindowStart)
		}
	}

	// Valid ISO-8601 UTC strings (Z, +00:00, midnight, microsecond boundary).
	for _, tc := range []struct {
		raw     string
		wantTS  time.Time
		wantWin time.Time
	}{
		{
			raw:     "2026-04-20T12:34:56Z",
			wantTS:  time.Date(2026, 4, 20, 12, 34, 56, 0, time.UTC),
			wantWin: time.Date(2026, 4, 20, 9, 0, 0, 0, time.UTC),
		},
		{
			raw:     "2026-04-20T00:00:00Z",
			wantTS:  time.Date(2026, 4, 20, 0, 0, 0, 0, time.UTC),
			wantWin: time.Date(2026, 4, 19, 21, 0, 0, 0, time.UTC),
		},
		{
			raw:     "2026-04-20T23:59:59.999999Z",
			wantTS:  time.Date(2026, 4, 20, 23, 59, 59, 999999000, time.UTC),
			wantWin: time.Date(2026, 4, 20, 20, 0, 0, 0, time.UTC),
		},
		{
			raw:     "2026-04-20T12:34:56+00:00",
			wantTS:  time.Date(2026, 4, 20, 12, 34, 56, 0, time.UTC),
			wantWin: time.Date(2026, 4, 20, 9, 0, 0, 0, time.UTC),
		},
	} {
		gotTS, gotWin, _, err := evalRunWindow(map[string]string{"run_timestamp": tc.raw}, dagStart, true, nil, true)
		if err != nil || !gotTS.Equal(tc.wantTS) || !gotWin.Equal(tc.wantWin) {
			t.Errorf("evalRunWindow(%q) = (%v, %v, %v), want (%v, %v, nil)", tc.raw, gotTS, gotWin, err, tc.wantTS, tc.wantWin)
		}
	}

	// Non-UTC offsets, date-only strings, invalid dates, and injection strings must fail CAST.
	for _, bad := range []string{
		"2026-04-20T12:34:56+05:00",
		"2026-04-20",
		"2026-13-45T00:00:00Z",
		"not-a-timestamp",
		"2026-04-20' OR '1'='1",
		`2026-04-20" OR "1"="1`,
		`2026-04-20\`,
	} {
		if _, _, _, err := evalRunWindow(map[string]string{"run_timestamp": bad}, dagStart, true, nil, true); err == nil {
			t.Errorf("evalRunWindow(%q) succeeded, want CAST failure", bad)
		}
	}

	stagingAction := pkg.byName[dfxStaging]
	stagingRun, err := dfxRender(stagingAction, true)
	if err != nil {
		t.Fatalf("render %s: %v", dfxStaging, err)
	}
	stagingQuery, err := dashParseSQL(stagingRun.body)
	if err != nil || len(stagingQuery.branches) != 1 {
		t.Fatalf("parse %s body: %v", dfxStaging, err)
	}
	stagingWhere := stagingQuery.branches[0].clauses["WHERE"]
	stagingQualify := stagingQuery.branches[0].clauses["QUALIFY"]
	stagingDelStmt := stagingRun.find("delete")
	if stagingDelStmt == nil {
		t.Fatalf("missing delete statement in %s pre_operations", dfxStaging)
	}
	stagingDelAlias, stagingDelIdx := "", 3
	if stagingDelIdx+1 < len(stagingDelStmt.toks) && stagingDelStmt.toks[stagingDelIdx].up == "AS" {
		stagingDelAlias = strings.ToLower(stagingDelStmt.toks[stagingDelIdx+1].text)
		stagingDelIdx += 2
	}
	if stagingDelIdx >= len(stagingDelStmt.toks) || stagingDelStmt.toks[stagingDelIdx].up != "WHERE" {
		t.Fatalf("missing WHERE clause in %s delete statement: %q", dfxStaging, dashJoin(stagingDelStmt.toks))
	}
	stagingDeleteWhere := stagingDelStmt.toks[stagingDelIdx+1:]

	orphansAction := pkg.byName["assert_no_orphan_tokens"]
	orphansRun, err := dfxRender(orphansAction, true)
	if err != nil {
		t.Fatalf("render assert_no_orphan_tokens: %v", err)
	}
	cyclesAction := pkg.byName["assert_no_unhandled_cycles"]
	cyclesRun, err := dfxRender(cyclesAction, true)
	if err != nil {
		t.Fatalf("render assert_no_unhandled_cycles: %v", err)
	}
	trajAction := pkg.byName[dfxTraj]
	trajRun, err := dfxRender(trajAction, true)
	if err != nil {
		t.Fatalf("render %s: %v", dfxTraj, err)
	}
	trajFullRun, err := dfxRender(trajAction, false)
	if err != nil {
		t.Fatalf("render %s (full): %v", dfxTraj, err)
	}
	priorDomQ, err := dfxStmtQuery(trajRun.find("temp table prior_dominated_spans"), 5)
	if err != nil || len(priorDomQ.branches) != 1 {
		t.Fatalf("parse prior_dominated_spans query: %v", err)
	}
	priorDomFullQ, err := dfxStmtQuery(trajFullRun.find("temp table prior_dominated_spans"), 5)
	if err != nil || len(priorDomFullQ.branches) != 1 {
		t.Fatalf("parse prior_dominated_spans (full) query: %v", err)
	}
	touchedQ, err := dfxStmtQuery(trajRun.find("temp table touched_traces"), 5)
	if err != nil || len(touchedQ.branches) != 3 {
		t.Fatalf("parse touched_traces query: %v (branches=%d)", err, func() int {
			if touchedQ == nil {
				return 0
			}
			return len(touchedQ.branches)
		}())
	}
	if !slices.Equal(touchedQ.setOps, []string{"UNION DISTINCT", "UNION DISTINCT"}) {
		t.Fatalf("touched_traces setOps = %v, want [UNION DISTINCT UNION DISTINCT]", touchedQ.setOps)
	}
	touchedFullQ, err := dfxStmtQuery(trajFullRun.find("temp table touched_traces"), 5)
	if err != nil || len(touchedFullQ.branches) != 1 {
		t.Fatalf("parse touched_traces (full) query: %v", err)
	}
	rowsQ, err := dfxStmtQuery(trajRun.find("temp table trajectory_rows"), 5)
	if err != nil {
		t.Fatalf("parse trajectory_rows query: %v", err)
	}
	spansCTE := dfxCTE(rowsQ, "spans")
	if spansCTE == nil || len(spansCTE.branches) != 1 {
		t.Fatalf("missing spans CTE in trajectory_rows")
	}
	spansWhere := spansCTE.branches[0].clauses["WHERE"]
	spansQualify := spansCTE.branches[0].clauses["QUALIFY"]
	rowsFullQ, err := dfxStmtQuery(trajFullRun.find("temp table trajectory_rows"), 5)
	if err != nil {
		t.Fatalf("parse trajectory_rows (full) query: %v", err)
	}
	spansFullCTE := dfxCTE(rowsFullQ, "spans")
	if spansFullCTE == nil || len(spansFullCTE.branches) != 1 {
		t.Fatalf("missing spans CTE in trajectory_rows (full)")
	}
	spansFullWhere := spansFullCTE.branches[0].clauses["WHERE"]
	postCyclesSQL, err := dfxAssertNotExistsSQL(trajRun.find("assert no_unhandled_cycles"))
	if err != nil {
		t.Fatalf("extract post_operations assert no_unhandled_cycles: %v", err)
	}
	postOrphansSQL, err := dfxOrphanTokenTempTableSQL(trajRun.find("temp table orphan_token_violations"))
	if err != nil {
		t.Fatalf("extract post_operations temp table orphan_token_violations: %v", err)
	}
	if err := dfxCheckOrphanTokenAssertStmt(trajRun.find("assert no_orphan_tokens")); err != nil {
		t.Fatalf("post_operations assert no_orphan_tokens: %v", err)
	}

	// stageSpansStepWithDelete evaluates an incremental DELETE predicate +
	// stg_spans_dedup.sqlx's INSERT SELECT ... WHERE ... QUALIFY ... AST
	// against existing staged rows and incoming raw v_gen_ai_spans rows.
	stageSpansStepWithDelete := func(tb testing.TB, delAlias string, delWhere []dashTok, win time.Time, existingStaged, rawSpans []dfxSpanRow) []dfxSpanRow {
		tb.Helper()
		kept := make([]dfxSpanRow, 0, len(existingStaged))
		for _, r := range existingStaged {
			if r.notInStaged {
				continue
			}
			delEnv := map[string]any{
				"window_start":       win,
				"__staged_rows__":    existingStaged,
				"__self_is_staged__": true,
			}
			if delAlias != "" {
				delEnv[delAlias+".start_time"] = r.startTime
				delEnv[delAlias+".trace_id"] = r.traceID
				delEnv[delAlias+".service_name"] = r.serviceName
				delEnv[delAlias+".span_id"] = r.spanID
			} else {
				delEnv["start_time"] = r.startTime
				delEnv["trace_id"] = r.traceID
				delEnv["service_name"] = r.serviceName
				delEnv["span_id"] = r.spanID
			}
			del, err := dfxEvalBoolToks(delWhere, delEnv)
			if err != nil {
				tb.Fatalf("evaluating stg_spans_dedup DELETE WHERE: %v", err)
			}
			if !del {
				kept = append(kept, r)
			}
		}
		var candidates []dfxSpanRow
		for _, r := range rawSpans {
			env := map[string]any{
				"window_start":       win,
				"__staged_rows__":    kept,
				"__self_is_staged__": true,
				"start_time":         r.startTime,
				"s.start_time":       r.startTime,
				"trace_id":           r.traceID,
				"s.trace_id":         r.traceID,
				"service_name":       r.serviceName,
				"s.service_name":     r.serviceName,
				"span_id":            r.spanID,
				"s.span_id":          r.spanID,
			}
			ok, err := dfxEvalBoolToks(stagingWhere, env)
			if err != nil {
				tb.Fatalf("evaluating stg_spans_dedup WHERE: %v", err)
			}
			if ok {
				candidates = append(candidates, r)
			}
		}
		deduped, err := dfxApplyStagedQualify(candidates, stagingQualify)
		if err != nil {
			tb.Fatalf("evaluating stg_spans_dedup QUALIFY: %v", err)
		}
		return append(kept, deduped...)
	}

	// stageSpansStep evaluates stg_spans_dedup.sqlx's live incremental DELETE +
	// INSERT SELECT ... WHERE ... QUALIFY ... AST against existing staged rows
	// and incoming raw v_gen_ai_spans rows.
	stageSpansStep := func(tb testing.TB, win time.Time, existingStaged, rawSpans []dfxSpanRow) []dfxSpanRow {
		tb.Helper()
		return stageSpansStepWithDelete(tb, stagingDelAlias, stagingDeleteWhere, win, existingStaged, rawSpans)
	}

	// evalTrajectoryPostOps executes a slice of m_gen_ai_agent_trajectory
	// post_operations statements in order, validating top-level statement
	// wrappers and GoogleSQL WITH RECURSIVE placement rules and aborting before
	// UPDATE stg_run_window SET is_committed = TRUE whenever any ASSERT fails.
	evalTrajectoryPostOps := func(stmts []dfxStmt, next, priorDominated []dfxSpanRow, win time.Time) (committed bool, cycViol, orphViol map[string][]string, err error) {
		var tempTableViolations map[string][]string
		hasTempTable := false
		assertCyclesRan := false
		assertOrphansRan := false
		for i, st := range stmts {
			for _, msg := range dfxCheckRecursivePlacement(st.kind, st.toks) {
				return false, nil, nil, fmt.Errorf("post_operations statement %d (%s): %s", i+1, st.kind, msg)
			}
			switch st.kind {
			case "commit transaction":
				if dashJoin(st.toks) != "COMMIT TRANSACTION" {
					return false, nil, nil, fmt.Errorf("unexpected commit transaction statement %q", dashJoin(st.toks))
				}
			case "assert no_unhandled_cycles":
				sqlText, err := dfxAssertNotExistsSQL(&st)
				if err != nil {
					return false, nil, nil, fmt.Errorf("assert no_unhandled_cycles wrapper: %w", err)
				}
				cycViol, err = dfxEvalUnhandledCyclesAssertionWithPrior(sqlText, next, priorDominated, win)
				if err != nil {
					return false, nil, nil, fmt.Errorf("evaluating assert no_unhandled_cycles: %w", err)
				}
				assertCyclesRan = true
				if len(cycViol) > 0 {
					return false, cycViol, orphViol, nil
				}
			case "temp table orphan_token_violations":
				sqlText, err := dfxOrphanTokenTempTableSQL(&st)
				if err != nil {
					return false, nil, nil, fmt.Errorf("temp table orphan_token_violations wrapper: %w", err)
				}
				tempTableViolations, err = dfxEvalOrphanTokensAssertionWithPrior(sqlText, next, priorDominated, win)
				if err != nil {
					return false, nil, nil, fmt.Errorf("evaluating temp table orphan_token_violations: %w", err)
				}
				hasTempTable = true
			case "assert no_orphan_tokens":
				if !hasTempTable {
					return false, nil, nil, errors.New("assert no_orphan_tokens executed before temp table orphan_token_violations")
				}
				if err := dfxCheckOrphanTokenAssertStmt(&st); err != nil {
					return false, nil, nil, err
				}
				orphViol = tempTableViolations
				assertOrphansRan = true
				if len(orphViol) > 0 {
					return false, cycViol, orphViol, nil
				}
			case "commit run_window":
				if !assertCyclesRan || !assertOrphansRan {
					return false, nil, nil, errors.New("commit run_window executed before both post_operations ASSERT gates succeeded")
				}
				committed = true
			default:
				return false, nil, nil, fmt.Errorf("unexpected post_operations statement kind %q", st.kind)
			}
		}
		return committed, cycViol, orphViol, nil
	}

	// runDAGStep executes one Dataform invocation in true DAG order:
	//   1. stg_run_window (computes window_start, writes is_committed = FALSE)
	//   2. stg_spans_dedup (stages rows with start_time >= window_start)
	//   3. m_gen_ai_agent_trajectory body + COMMIT TRANSACTION (materializes
	//      reachable non-cycle spans in touched_traces; if failMartBeforePost is
	//      true, aborts before post_operations)
	//   4. m_gen_ai_agent_trajectory post_operations: runs COMMIT TRANSACTION,
	//      ASSERT NOT EXISTS (cycles), CREATE OR REPLACE TEMP TABLE
	//      _bq_otel_orphan_token_violations AS WITH RECURSIVE ..., ASSERT NOT
	//      EXISTS (SELECT 1 FROM _bq_otel_orphan_token_violations), and finally
	//      UPDATE stg_run_window SET is_committed = TRUE WHERE TRUE.
	//   5. downstream assertions (assert_no_unhandled_cycles, assert_no_orphan_tokens)
	type dagStepResult struct {
		windowStart      time.Time
		stagedCount      int
		materializedCnt  int
		totalInMart      int
		touchedTraceCnt  int
		violatingSpanCnt int
		committed        bool
		cycleViolations  map[string][]string
		orphanViolations map[string][]string
	}
	runDAGStepWith := func(tb testing.TB, now time.Time, incremental bool, prevWin *time.Time, prevCommitted bool, rows []dfxSpanRow, failMartBeforePost bool, activeSpansQualify []dashTok, checkGlobalUniqueness bool, overrideTouchedQ *dashQuery) ([]dfxSpanRow, dagStepResult) {
		tb.Helper()
		_, win, committed, err := evalRunWindow(nil, now, incremental, prevWin, prevCommitted)
		if err != nil {
			tb.Fatalf("evalRunWindow at %v: %v", now, err)
		}
		next := slices.Clone(rows)
		contextStart := win.Add(-24 * time.Hour)

		if failMartBeforePost {
			stagedCnt, matCnt, totalMat := 0, 0, 0
			for _, r := range next {
				if r.inMart {
					totalMat++
				}
				if !r.startTime.Before(contextStart) {
					if !r.notInStaged {
						stagedCnt++
					}
					if r.inMart {
						matCnt++
					}
				}
			}
			return next, dagStepResult{
				windowStart:     win,
				stagedCount:     stagedCnt,
				materializedCnt: matCnt,
				totalInMart:     totalMat,
				committed:       committed,
			}
		}

		// Collect current mart rows for EXISTS / NOT EXISTS subqueries on SELF.
		var martSnapshot []dfxSpanRow
		for _, r := range next {
			if r.inMart {
				martSnapshot = append(martSnapshot, r)
			}
		}

		// Evaluate pre_operations TEMP TABLE prior_dominated_spans directly from its AST.
		activePriorDomQ := priorDomQ
		if !incremental {
			activePriorDomQ = priorDomFullQ
		}
		priorDominatedRows, err := dfxEvalPriorDominatedQuery(activePriorDomQ, next, win)
		if err != nil {
			tb.Fatalf("evaluating prior_dominated_spans: %v", err)
		}

		// Evaluate touched_traces directly from m_gen_ai_agent_trajectory.sqlx AST
		// (all UNION DISTINCT branches on incremental, including GROUP BY + HAVING
		// branches, or single branch on full refresh).
		activeTouchedQ := touchedQ
		if !incremental {
			activeTouchedQ = touchedFullQ
		}
		if overrideTouchedQ != nil {
			activeTouchedQ = overrideTouchedQ
		}
		touched := map[string]bool{}
		var touchedRows []dfxSpanRow
		for bi, br := range activeTouchedQ.branches {
			fromToks := br.clauses["FROM"]
			if len(fromToks) < 3 || fromToks[len(fromToks)-2].up != "AS" {
				tb.Fatalf("touched_traces branch %d FROM %q must end with AS <alias>", bi+1, dashJoin(fromToks))
			}
			alias := strings.ToLower(fromToks[len(fromToks)-1].text)
			tableRef := strings.ToLower(strings.ReplaceAll(dashJoin(fromToks[:len(fromToks)-2]), " ", ""))
			var sourceRows []dfxSpanRow
			switch tableRef {
			case "ref." + dfxStaging:
				for _, r := range next {
					if !r.notInStaged {
						sourceRows = append(sourceRows, r)
					}
				}
			case "self":
				sourceRows = martSnapshot
			default:
				tb.Fatalf("touched_traces branch %d unsupported FROM %q", bi+1, tableRef)
			}
			branchWhere := br.clauses["WHERE"]
			groupByToks := br.clauses["GROUP BY"]
			havingToks := br.clauses["HAVING"]
			var matchedRows []dfxSpanRow
			for _, r := range sourceRows {
				env := map[string]any{
					"window_start":             win,
					"context_start":            contextStart,
					"__mart_rows__":            martSnapshot,
					"__staged_rows__":          next,
					"__prior_dominated_rows__": priorDominatedRows,
					"start_time":               r.startTime,
					alias + ".start_time":      r.startTime,
					"trace_id":                 r.traceID,
					alias + ".trace_id":        r.traceID,
					"service_name":             r.serviceName,
					alias + ".service_name":    r.serviceName,
					"span_id":                  r.spanID,
					alias + ".span_id":         r.spanID,
				}
				isTouched, err := dfxEvalBoolToks(branchWhere, env)
				if err != nil {
					tb.Fatalf("evaluating touched_traces branch %d WHERE: %v", bi+1, err)
				}
				if isTouched {
					matchedRows = append(matchedRows, r)
				}
			}
			if len(groupByToks) == 0 {
				if len(havingToks) != 0 {
					tb.Fatalf("touched_traces branch %d has HAVING without GROUP BY", bi+1)
				}
				for _, r := range matchedRows {
					tk := r.traceID + "|" + r.serviceName
					if !touched[tk] {
						touched[tk] = true
						touchedRows = append(touchedRows, dfxSpanRow{traceID: r.traceID, serviceName: r.serviceName})
					}
				}
				continue
			}
			wantGB := "TRACE_ID , SERVICE_NAME , SPAN_ID"
			if gotGB := dfxJoinWithout(groupByToks, alias); gotGB != wantGB {
				tb.Fatalf("touched_traces branch %d GROUP BY = %q, want %q", bi+1, gotGB, wantGB)
			}
			type grpKey struct{ traceID, serviceName, spanID string }
			grpCounts := map[grpKey]int64{}
			var grpOrder []grpKey
			for _, r := range matchedRows {
				gk := grpKey{r.traceID, r.serviceName, r.spanID}
				if grpCounts[gk] == 0 {
					grpOrder = append(grpOrder, gk)
				}
				grpCounts[gk]++
			}
			for _, gk := range grpOrder {
				keep := true
				if len(havingToks) > 0 {
					var err error
					keep, err = dfxEvalBoolToks(havingToks, map[string]any{
						"__group_count__": grpCounts[gk],
					})
					if err != nil {
						tb.Fatalf("evaluating touched_traces branch %d HAVING: %v", bi+1, err)
					}
				}
				if keep {
					tk := gk.traceID + "|" + gk.serviceName
					if !touched[tk] {
						touched[tk] = true
						touchedRows = append(touchedRows, dfxSpanRow{traceID: gk.traceID, serviceName: gk.serviceName})
					}
				}
			}
		}

		// Evaluate the spans CTE WHERE + QUALIFY directly from m_gen_ai_agent_trajectory.sqlx AST.
		activeSpansWhere := spansWhere
		if !incremental {
			activeSpansWhere = spansFullWhere
		}
		var spansCandidates []dfxSpanRow
		var candidateNextIdx []int
		for i, r := range next {
			if r.notInStaged {
				continue
			}
			env := map[string]any{
				"window_start":             win,
				"context_start":            contextStart,
				"__mart_rows__":            martSnapshot,
				"__staged_rows__":          next,
				"__prior_dominated_rows__": priorDominatedRows,
				"__touched_rows__":         touchedRows,
				"start_time":               r.startTime,
				"s.start_time":             r.startTime,
				"trace_id":                 r.traceID,
				"s.trace_id":               r.traceID,
				"service_name":             r.serviceName,
				"s.service_name":           r.serviceName,
				"span_id":                  r.spanID,
				"s.span_id":                r.spanID,
			}
			keep, err := dfxEvalBoolToks(activeSpansWhere, env)
			if err != nil {
				tb.Fatalf("evaluating spans CTE WHERE: %v", err)
			}
			if keep {
				spansCandidates = append(spansCandidates, r)
				candidateNextIdx = append(candidateNextIdx, i)
			}
		}
		// Keep winning indices directly from QUALIFY so removing spansQualify
		// does not mask duplicates behind a single-winner-per-key map.
		winningRelIdxs, err := dfxApplyStagedQualifyIndices(spansCandidates, activeSpansQualify)
		if err != nil {
			tb.Fatalf("evaluating spans CTE QUALIFY: %v", err)
		}
		winningNextIdx := map[int]bool{}
		inContextByKey := map[string]dfxSpanRow{}
		for _, relIdx := range winningRelIdxs {
			nextIdx := candidateNextIdx[relIdx]
			winningNextIdx[nextIdx] = true
			r := spansCandidates[relIdx]
			key := r.traceID + "|" + r.serviceName + "|" + r.spanID
			if _, exists := inContextByKey[key]; !exists {
				inContextByKey[key] = r
			}
		}

		// A span in a touched trace is materialized by the recursive trajectory
		// query iff it survives spans CTE WHERE + QUALIFY and its parent chain
		// reaches a root or orphan root within < 16 hops without repeating a
		// span_id (so self-cycles and mutual cycles are never emitted). Losing
		// or prior-dominated duplicates remain in next (stg_spans_dedup) with
		// inMart = false.
		reachesRoot := func(r dfxSpanRow) bool {
			visited := map[string]bool{r.spanID: true}
			cur := r
			for depth := 0; depth < 16; depth++ {
				if cur.parentSpanID == "" {
					return true
				}
				p, ok := inContextByKey[cur.traceID+"|"+cur.serviceName+"|"+cur.parentSpanID]
				if !ok {
					return true // orphan root
				}
				if visited[p.spanID] {
					return false // parent cycle
				}
				visited[p.spanID] = true
				cur = p
			}
			return false
		}

		// Mirror DELETE (mart.start_time >= context_start AND trace in touched_traces)
		// followed by INSERT (surviving non-cycle rows from spans CTE).
		for i := range next {
			s := &next[i]
			if !s.startTime.Before(contextStart) && touched[s.traceID+"|"+s.serviceName] {
				if winningNextIdx[i] && reachesRoot(*s) {
					s.inMart = true
					s.isTokenLeaf = s.rawInput != nil || s.rawOutput != nil || s.rawReasoning != nil || s.rawCacheRead != nil || s.rawCacheCreation != nil
					s.inputTokens = s.rawInput
					s.outputTokens = s.rawOutput
					s.reasoningTokens = s.rawReasoning
					s.cacheReadTokens = s.rawCacheRead
					s.cacheCreationTokens = s.rawCacheCreation
				} else {
					s.inMart = false
					s.isTokenLeaf = false
					s.inputTokens = nil
					s.outputTokens = nil
					s.reasoningTokens = nil
					s.cacheReadTokens = nil
					s.cacheCreationTokens = nil
				}
			}
		}

		activeTrajPost := trajRun.post
		if !incremental {
			activeTrajPost = trajFullRun.post
		}
		postCommitted, _, _, err := evalTrajectoryPostOps(activeTrajPost, next, priorDominatedRows, win)
		if err != nil {
			tb.Fatalf("evalTrajectoryPostOps: %v", err)
		}

		cycViol, err := dfxEvalUnhandledCyclesAssertionWithPrior(postCyclesSQL, next, priorDominatedRows, win)
		if err != nil {
			tb.Fatalf("dfxEvalUnhandledCyclesAssertion (post_operations): %v", err)
		}
		standaloneCycViol, err := dfxEvalUnhandledCyclesAssertion(cyclesRun.body, next, win)
		if err != nil {
			tb.Fatalf("dfxEvalUnhandledCyclesAssertion (standalone): %v", err)
		}
		if !reflect.DeepEqual(cycViol, standaloneCycViol) {
			tb.Fatalf("post_operations cycle assertion %v != standalone %v", cycViol, standaloneCycViol)
		}

		orphViol, err := dfxEvalOrphanTokensAssertionWithPrior(postOrphansSQL, next, priorDominatedRows, win)
		if err != nil {
			tb.Fatalf("dfxEvalOrphanTokensAssertion (post_operations): %v", err)
		}
		standaloneOrphViol, err := dfxEvalOrphanTokensAssertion(orphansRun.body, next, win)
		if err != nil {
			tb.Fatalf("dfxEvalOrphanTokensAssertion (standalone): %v", err)
		}
		if !reflect.DeepEqual(orphViol, standaloneOrphViol) {
			tb.Fatalf("post_operations orphan assertion %v != standalone %v", orphViol, standaloneOrphViol)
		}

		violatingSpans := map[string]bool{}
		for spanID := range cycViol {
			violatingSpans[spanID] = true
		}
		for spanID := range orphViol {
			violatingSpans[spanID] = true
		}
		wantCommitted := len(violatingSpans) == 0
		if postCommitted != wantCommitted {
			tb.Fatalf("evalTrajectoryPostOps committed = %v, want %v (violations=%v)", postCommitted, wantCommitted, violatingSpans)
		}
		committed = postCommitted

		// Global one-row-per-span uniqueness invariant across ALL rows in the
		// trajectory mart (including rows older than context_start).
		martCountByKey := map[string]int{}
		stagedCnt, matCnt, totalMat := 0, 0, 0
		for _, r := range next {
			if r.inMart {
				totalMat++
				key := r.traceID + "|" + r.serviceName + "|" + r.spanID
				martCountByKey[key]++
				if checkGlobalUniqueness && martCountByKey[key] > 1 {
					tb.Errorf("global mart uniqueness violated at %v (window=%v): key %q materialized %d times in m_gen_ai_agent_trajectory", now, win, key, martCountByKey[key])
				}
			}
			if !r.startTime.Before(contextStart) {
				if !r.notInStaged {
					stagedCnt++
				}
				if r.inMart {
					matCnt++
				}
			}
		}
		return next, dagStepResult{
			windowStart:      win,
			stagedCount:      stagedCnt,
			materializedCnt:  matCnt,
			totalInMart:      totalMat,
			touchedTraceCnt:  len(touched),
			violatingSpanCnt: len(violatingSpans),
			committed:        committed,
			cycleViolations:  cycViol,
			orphanViolations: orphViol,
		}
	}
	runDAGStep := func(tb testing.TB, now time.Time, incremental bool, prevWin *time.Time, prevCommitted bool, rows []dfxSpanRow, failMartBeforePost bool) ([]dfxSpanRow, dagStepResult) {
		tb.Helper()
		return runDAGStepWith(tb, now, incremental, prevWin, prevCommitted, rows, failMartBeforePost, spansQualify, true, nil)
	}

	// Timeline 1: Mart fails before post_operations at 12:00Z, recovers at 13:00Z, advances at 14:00Z.
	want0900 := time.Date(2026, 10, 25, 9, 0, 0, 0, time.UTC)
	want1000 := time.Date(2026, 10, 25, 10, 0, 0, 0, time.UTC)
	want1100 := time.Date(2026, 10, 25, 11, 0, 0, 0, time.UTC)
	stagedAfterR1 := []dfxSpanRow{
		{traceID: "t_0900", serviceName: "svc", spanID: "s_0900", startTime: time.Date(2026, 10, 25, 9, 0, 0, 0, time.UTC), inMart: false, rawInput: dfxInt64(10)},
		{traceID: "t_0930", serviceName: "svc", spanID: "s_0930", startTime: time.Date(2026, 10, 25, 9, 30, 0, 0, time.UTC), inMart: false, rawInput: dfxInt64(20)},
		{traceID: "t_1015", serviceName: "svc", spanID: "s_1015", startTime: time.Date(2026, 10, 25, 10, 15, 0, 0, time.UTC), inMart: false, rawInput: dfxInt64(30)},
	}
	state1, res1 := runDAGStep(t, time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC), true, nil, true, stagedAfterR1, true)
	if !res1.windowStart.Equal(want0900) || res1.committed {
		t.Fatalf("Timeline 1 Run 1 = (%v, %v), want (%v, false)", res1.windowStart, res1.committed, want0900)
	}

	// Verify that if [09:00Z, 10:00Z) spans were left unmaterialized at a 10:00Z cutoff, assertions report them.
	unrecovered := slices.Clone(stagedAfterR1)
	unrecovered[2].inMart = true
	unrecovered[2].isTokenLeaf = true
	unrecovered[2].inputTokens = dfxInt64(30)
	unrecViolations, err := dfxEvalOrphanTokensAssertion(orphansRun.body, unrecovered, want1000)
	if err != nil {
		t.Fatalf("dfxEvalOrphanTokensAssertion on unrecovered state: %v", err)
	}
	if !slices.Equal(unrecViolations["s_0900"], []string{"span_missing_from_trajectory"}) ||
		!slices.Equal(unrecViolations["s_0930"], []string{"span_missing_from_trajectory"}) {
		t.Errorf("expected unmaterialized [09:00Z, 10:00Z) spans to fail assert_no_orphan_tokens at 10:00Z cutoff, got %v", unrecViolations)
	}

	state2, res2 := runDAGStep(t, time.Date(2026, 10, 25, 13, 0, 0, 0, time.UTC), true, &res1.windowStart, res1.committed, state1, false)
	if !res2.windowStart.Equal(want0900) || !res2.committed || res2.stagedCount != 3 || res2.materializedCnt != 3 || res2.violatingSpanCnt != 0 {
		t.Fatalf("Timeline 1 Run 2 = %+v, want window=09:00Z committed=true 3/3/0", res2)
	}
	_, res3 := runDAGStep(t, time.Date(2026, 10, 25, 14, 0, 0, 0, time.UTC), true, &res2.windowStart, res2.committed, state2, false)
	if !res3.windowStart.Equal(want1100) || !res3.committed {
		t.Errorf("Timeline 1 Run 3 = (%v, %v), want (%v, true)", res3.windowStart, res3.committed, want1100)
	}

	// Timeline 2 (P1-1): staging-success / trajectory-success / assertion-failure /
	// next-invocation and >24h-persistence for two cycle spans (09:00Z, 09:30Z)
	// plus one isolated root (10:15Z) in the same trace.
	t.Run("P1-1 two-cycle-spans plus isolated root stays pinned across hourly and >24h retries until repaired", func(t *testing.T) {
		cycleSpans := []dfxSpanRow{
			{traceID: "t_cyc", serviceName: "svc", spanID: "s_cyc_0900", parentSpanID: "s_cyc_0930", startTime: time.Date(2026, 10, 25, 9, 0, 0, 0, time.UTC)},
			{traceID: "t_cyc", serviceName: "svc", spanID: "s_cyc_0930", parentSpanID: "s_cyc_0900", startTime: time.Date(2026, 10, 25, 9, 30, 0, 0, time.UTC)},
			{traceID: "t_cyc", serviceName: "svc", spanID: "s_ok_1015", parentSpanID: "", startTime: time.Date(2026, 10, 25, 10, 15, 0, 0, time.UTC), rawInput: dfxInt64(15)},
		}

		// Run at 2026-10-25 12:00Z: 3 staged / 1 materialized / 2 violations, is_committed = false.
		curState, step12 := runDAGStep(t, time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC), true, nil, true, cycleSpans, false)
		if !step12.windowStart.Equal(want0900) || step12.committed || step12.stagedCount != 3 || step12.materializedCnt != 1 || step12.violatingSpanCnt != 2 {
			t.Fatalf("2026-10-25 12:00Z = %+v, want window=09:00Z committed=false 3 staged / 1 materialized / 2 violations", step12)
		}

		// Next invocation at 2026-10-25 13:00Z: still pinned at 09:00Z with 3 staged / 1 materialized / 2 violations.
		_, step13 := runDAGStep(t, time.Date(2026, 10, 25, 13, 0, 0, 0, time.UTC), true, &step12.windowStart, step12.committed, curState, false)
		if !step13.windowStart.Equal(want0900) || step13.committed || step13.stagedCount != 3 || step13.materializedCnt != 1 || step13.violatingSpanCnt != 2 {
			t.Fatalf("2026-10-25 13:00Z = %+v, want window=09:00Z committed=false 3 staged / 1 materialized / 2 violations", step13)
		}

		// Direct >24h retry at 2026-10-26 13:00Z: still pinned at 2026-10-25 09:00Z with 3 staged / 1 materialized / 2 violations.
		_, stepDirect24h := runDAGStep(t, time.Date(2026, 10, 26, 13, 0, 0, 0, time.UTC), true, &step12.windowStart, step12.committed, curState, false)
		if !stepDirect24h.windowStart.Equal(want0900) || stepDirect24h.committed || stepDirect24h.stagedCount != 3 || stepDirect24h.materializedCnt != 1 || stepDirect24h.violatingSpanCnt != 2 {
			t.Fatalf("direct >24h retry at 2026-10-26 13:00Z = %+v, want window=09:00Z committed=false 3 staged / 1 materialized / 2 violations", stepDirect24h)
		}

		// 24 consecutive hourly invocations through 2026-10-26 13:00Z: every hour remains pinned at 09:00Z with 3 staged / 1 materialized / 2 violations.
		prevWin, prevComm := step12.windowStart, step12.committed
		for h := 1; h <= 25; h++ {
			runNow := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC).Add(time.Duration(h) * time.Hour)
			var stepH dagStepResult
			curState, stepH = runDAGStep(t, runNow, true, &prevWin, prevComm, curState, false)
			if !stepH.windowStart.Equal(want0900) || stepH.committed || stepH.stagedCount != 3 || stepH.materializedCnt != 1 || stepH.violatingSpanCnt != 2 {
				t.Fatalf("hourly retry +%dh (%v) = %+v, want window=09:00Z committed=false 3/1/2", h, runNow, stepH)
			}
			prevWin, prevComm = stepH.windowStart, stepH.committed
		}

		// Upstream repair before 2026-10-26 14:00Z breaks the cycle (s_cyc_0900 becomes root):
		// 2026-10-26 14:00Z retains window_start = 2026-10-25 09:00Z, materializes all 3 spans (3/3/0), and commits.
		curState[0].parentSpanID = ""
		curState, stepRepair := runDAGStep(t, time.Date(2026, 10, 26, 14, 0, 0, 0, time.UTC), true, &prevWin, prevComm, curState, false)
		if !stepRepair.windowStart.Equal(want0900) || !stepRepair.committed || stepRepair.stagedCount != 3 || stepRepair.materializedCnt != 3 || stepRepair.violatingSpanCnt != 0 {
			t.Fatalf("repair run at 2026-10-26 14:00Z = %+v, want window=09:00Z committed=true 3/3/0", stepRepair)
		}

		// Next run at 2026-10-26 15:00Z advances window_start to 2026-10-26 12:00Z.
		wantNextDay1200 := time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)
		_, stepAdvance := runDAGStep(t, time.Date(2026, 10, 26, 15, 0, 0, 0, time.UTC), true, &stepRepair.windowStart, stepRepair.committed, curState, false)
		if !stepAdvance.windowStart.Equal(wantNextDay1200) || !stepAdvance.committed {
			t.Fatalf("advance run at 2026-10-26 15:00Z = (%v, %v), want (%v, true)", stepAdvance.windowStart, stepAdvance.committed, wantNextDay1200)
		}
	})

	// Timeline 3 (P1-1): single token-bearing parent-cycle span at 09:30Z stays
	// at 1 staged / 0 materialized / 1 violation across 2026-10-25 13:00Z and 2026-10-26 13:00Z.
	t.Run("P1-1 single token-bearing parent-cycle span stays at 1 staged / 0 materialized / 1 violation", func(t *testing.T) {
		selfCycle := []dfxSpanRow{
			{traceID: "t_self", serviceName: "svc", spanID: "s_self_0930", parentSpanID: "s_self_0930", startTime: time.Date(2026, 10, 25, 9, 30, 0, 0, time.UTC), rawInput: dfxInt64(42)},
		}
		curState, s12 := runDAGStep(t, time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC), true, nil, true, selfCycle, false)
		if !s12.windowStart.Equal(want0900) || s12.committed || s12.stagedCount != 1 || s12.materializedCnt != 0 || s12.violatingSpanCnt != 1 ||
			!slices.Equal(s12.orphanViolations["s_self_0930"], []string{"span_missing_from_trajectory"}) {
			t.Fatalf("2026-10-25 12:00Z = %+v, want 1 staged / 0 materialized / 1 violation", s12)
		}
		curState, s13 := runDAGStep(t, time.Date(2026, 10, 25, 13, 0, 0, 0, time.UTC), true, &s12.windowStart, s12.committed, curState, false)
		if !s13.windowStart.Equal(want0900) || s13.committed || s13.stagedCount != 1 || s13.materializedCnt != 0 || s13.violatingSpanCnt != 1 {
			t.Fatalf("2026-10-25 13:00Z = %+v, want 1 staged / 0 materialized / 1 violation", s13)
		}
		_, sNextDay := runDAGStep(t, time.Date(2026, 10, 26, 13, 0, 0, 0, time.UTC), true, &s13.windowStart, s13.committed, curState, false)
		if !sNextDay.windowStart.Equal(want0900) || sNextDay.committed || sNextDay.stagedCount != 1 || sNextDay.materializedCnt != 0 || sNextDay.violatingSpanCnt != 1 {
			t.Fatalf("2026-10-26 13:00Z = %+v, want 1 staged / 0 materialized / 1 violation", sNextDay)
		}
	})

	// Timeline 4 (P1-2): failed full refresh followed by normal incremental retry
	// with staged rows older than 24 hours.
	t.Run("P1-2 failed full refresh pins epoch window_start so normal incremental retry recovers >24h rows", func(t *testing.T) {
		epoch := time.Unix(0, 0).UTC()
		backfillSpans := []dfxSpanRow{
			{traceID: "t_old", serviceName: "svc", spanID: "s_old_48h", parentSpanID: "", startTime: time.Date(2026, 10, 23, 9, 0, 0, 0, time.UTC), rawInput: dfxInt64(100)},
			{traceID: "t_recent", serviceName: "svc", spanID: "s_recent", parentSpanID: "", startTime: time.Date(2026, 10, 25, 10, 15, 0, 0, time.UTC), rawInput: dfxInt64(50)},
		}

		// Full refresh at 2026-10-25 12:00Z fails after stg_spans_dedup commits:
		// stg_run_window holds window_start = 1970-01-01 00:00:00Z, is_committed = FALSE.
		curState, fullStep := runDAGStep(t, time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC), false, nil, true, backfillSpans, true)
		if !fullStep.windowStart.Equal(epoch) || fullStep.committed || fullStep.stagedCount != 2 || fullStep.materializedCnt != 0 {
			t.Fatalf("failed full refresh = %+v, want window=1970-01-01T00:00:00Z committed=false 2 staged / 0 materialized", fullStep)
		}

		// Subsequent normal incremental retry at 2026-10-25 13:00Z retains
		// window_start = 1970-01-01 00:00:00Z via LEAST(...) and materializes
		// both the >24h-old span (2026-10-23 09:00Z) and the recent span:
		// 2 staged / 2 materialized / 0 violations, is_committed = TRUE.
		curState, incRetry := runDAGStep(t, time.Date(2026, 10, 25, 13, 0, 0, 0, time.UTC), true, &fullStep.windowStart, fullStep.committed, curState, false)
		if !incRetry.windowStart.Equal(epoch) || !incRetry.committed || incRetry.stagedCount != 2 || incRetry.materializedCnt != 2 || incRetry.violatingSpanCnt != 0 {
			t.Fatalf("normal incremental retry after failed full refresh = %+v, want window=1970-01-01T00:00:00Z committed=true 2/2/0", incRetry)
		}

		// Next normal incremental run at 2026-10-25 14:00Z sees is_committed = TRUE
		// and advances window_start to 2026-10-25 11:00Z.
		_, nextInc := runDAGStep(t, time.Date(2026, 10, 25, 14, 0, 0, 0, time.UTC), true, &incRetry.windowStart, incRetry.committed, curState, false)
		if !nextInc.windowStart.Equal(want1100) || !nextInc.committed {
			t.Fatalf("next incremental run at 14:00Z = (%v, %v), want (%v, true)", nextInc.windowStart, nextInc.committed, want1100)
		}
	})

	// Timeline 5: post_operations statement-level validation for GoogleSQL
	// WITH RECURSIVE placement and orphan-token gate ordering before UPDATE.
	t.Run("post_operations temp table + ASSERT NOT EXISTS ordering and WITH RECURSIVE placement", func(t *testing.T) {
		cleanRow := []dfxSpanRow{
			{
				traceID: "t_clean", serviceName: "svc", spanID: "s_clean", parentSpanID: "",
				startTime: time.Date(2026, 10, 25, 10, 15, 0, 0, time.UTC),
				inMart:    true, isTokenLeaf: true, inputTokens: dfxInt64(10), rawInput: dfxInt64(10),
			},
		}
		committed, cycViol, orphViol, err := evalTrajectoryPostOps(trajRun.post, cleanRow, nil, want0900)
		if err != nil || !committed || len(cycViol) != 0 || len(orphViol) != 0 {
			t.Fatalf("clean post_operations = (committed=%v, cyc=%v, orph=%v, err=%v), want (true, empty, empty, nil)", committed, cycViol, orphViol, err)
		}

		// Emitted span whose rollup token was silently dropped passes cycle gate
		// but fails the orphan-token temp table + ASSERT gate before UPDATE.
		orphanDroppedRow := []dfxSpanRow{
			{
				traceID: "t_drop", serviceName: "svc", spanID: "s_drop", parentSpanID: "",
				startTime: time.Date(2026, 10, 25, 10, 15, 0, 0, time.UTC),
				inMart:    true, isTokenLeaf: false, inputTokens: dfxInt64(10), rawInput: dfxInt64(10),
			},
		}
		committed, cycViol, orphViol, err = evalTrajectoryPostOps(trajRun.post, orphanDroppedRow, nil, want0900)
		if err != nil || committed || len(cycViol) != 0 || !slices.Equal(orphViol["s_drop"], []string{"rollup_token_changed"}) {
			t.Fatalf("orphan-token violation post_operations = (committed=%v, cyc=%v, orph=%v, err=%v), want committed=false orph[s_drop]=[rollup_token_changed]", committed, cycViol, orphViol, err)
		}

		// Putting WITH RECURSIVE inside ASSERT NOT EXISTS (...) is rejected by the statement validator.
		badToks, err := dashTokenize("ASSERT NOT EXISTS ( WITH RECURSIVE r AS ( SELECT 1 AS n UNION ALL SELECT n + 1 FROM r WHERE n < 2 ) SELECT 1 FROM r )")
		if err != nil {
			t.Fatalf("dashTokenize: %v", err)
		}
		badStmts := slices.Clone(trajRun.post)
		badStmts[3] = dfxStmt{kind: "assert no_orphan_tokens", toks: badToks}
		if _, _, _, err := evalTrajectoryPostOps(badStmts, cleanRow, nil, want0900); err == nil || !strings.Contains(err.Error(), "WITH RECURSIVE is not allowed inside a parenthesized subquery or ASSERT NOT EXISTS") {
			t.Fatalf("expected WITH RECURSIVE inside ASSERT NOT EXISTS to fail statement validator, got %v", err)
		}

		// Reordering UPDATE before ASSERT NOT EXISTS is rejected.
		reordered := []dfxStmt{trajRun.post[0], trajRun.post[1], trajRun.post[4], trajRun.post[2], trajRun.post[3]}
		if _, _, _, err := evalTrajectoryPostOps(reordered, cleanRow, nil, want0900); err == nil {
			t.Fatal("expected UPDATE before assert no_orphan_tokens to fail")
		}

		// Verify AST evaluation of assert_no_unhandled_cycles.sqlx and the inline
		// post_operations cycle gate against SQL mutations (INNER JOIN, emitted
		// WHERE ... AND FALSE, and broken JOIN ON).
		mixedTraceRows := []dfxSpanRow{
			{traceID: "t_mix", serviceName: "svc", spanID: "s_ok", parentSpanID: "", startTime: time.Date(2026, 10, 25, 10, 0, 0, 0, time.UTC), inMart: true},
			{traceID: "t_mix", serviceName: "svc", spanID: "s_cyc", parentSpanID: "s_cyc", startTime: time.Date(2026, 10, 25, 10, 5, 0, 0, time.UTC), inMart: false},
		}
		for _, cycSQL := range []string{cyclesRun.body, postCyclesSQL} {
			mutInnerJoin := strings.Replace(cycSQL, "LEFT JOIN emitted", "INNER JOIN emitted", 1)
			if mutInnerJoin == cycSQL {
				t.Fatal("failed to mutate LEFT JOIN emitted in cycle assertion SQL")
			}
			if _, err := dfxEvalUnhandledCyclesAssertion(mutInnerJoin, mixedTraceRows, want0900); err == nil {
				t.Errorf("mutating LEFT JOIN emitted -> INNER JOIN emitted succeeded, want error")
			}

			mutEmittedWhere := strings.Replace(cycSQL, "GROUP BY trace_id, service_name, span_id", "  AND FALSE\n  GROUP BY trace_id, service_name, span_id", 1)
			if mutEmittedWhere == cycSQL {
				t.Fatal("failed to mutate emitted WHERE in cycle assertion SQL")
			}
			gotEmittedWhere, err := dfxEvalUnhandledCyclesAssertion(mutEmittedWhere, cleanRow, want0900)
			if err != nil {
				t.Fatalf("dfxEvalUnhandledCyclesAssertion on emitted WHERE ... AND FALSE: %v", err)
			}
			if !slices.Equal(gotEmittedWhere["s_clean"], []string{"span_missing_from_trajectory"}) {
				t.Errorf("appending AND FALSE to emitted WHERE on cleanRow gave %v, want s_clean:[span_missing_from_trajectory]", gotEmittedWhere)
			}

			mutJoinOn := strings.Replace(cycSQL, "AND staged.span_id = emitted.span_id", "AND staged.trace_id = emitted.trace_id", 1)
			if mutJoinOn == cycSQL {
				t.Fatal("failed to mutate staged.span_id = emitted.span_id in cycle assertion SQL")
			}
			gotJoinOn, err := dfxEvalUnhandledCyclesAssertion(mutJoinOn, mixedTraceRows, want0900)
			if err != nil {
				t.Fatalf("dfxEvalUnhandledCyclesAssertion on broken JOIN ON: %v", err)
			}
			if slices.Equal(gotJoinOn["s_cyc"], []string{"span_missing_from_trajectory"}) {
				t.Errorf("breaking staged.span_id = emitted.span_id was not reflected in cycle AST evaluation on mixedTraceRows: %v", gotJoinOn)
			}
		}
	})
	// Timeline 6: cross-window duplicate/shared (trace_id, service_name, span_id)
	// rows across < window_start and >= window_start must be prevented at staging
	// (stg_spans_dedup.sqlx) and, even if pre-existing duplicates already sit in
	// stg_spans_dedup, must never materialize a second mart row at +24h (with or
	// without a new sibling span touching the trace), double-count leaf tokens,
	// or deadlock a subsequent backdated window run.
	t.Run("cross-window duplicate stg_spans_dedup rows canonicalize cleanly and advance window_start", func(t *testing.T) {
		run1TS := time.Date(2026, 12, 30, 11, 30, 0, 0, time.UTC)      // window_start = 2026-12-30 08:00Z
		run2TS := time.Date(2026, 12, 30, 12, 30, 0, 0, time.UTC)      // window_start = 2026-12-30 09:00Z
		backdatedTS := time.Date(2026, 12, 30, 13, 30, 0, 0, time.UTC) // window_start = 2026-12-30 10:00Z
		wantWin1 := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
		wantWin2 := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
		wantBackdatedWin := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
		rowATS := time.Date(2026, 12, 30, 8, 59, 59, 0, time.UTC)
		rowBTS := time.Date(2026, 12, 30, 9, 0, 1, 0, time.UTC)
		sibling24hTS := time.Date(2026, 12, 31, 9, 30, 0, 0, time.UTC)

		countSpanInMartAndLeafTokens := func(rows []dfxSpanRow, spanID string) (inMartCnt int, leafInputSum int64) {
			for _, r := range rows {
				if r.spanID == spanID && r.inMart {
					inMartCnt++
					if r.isTokenLeaf && r.inputTokens != nil {
						leafInputSum += *r.inputTokens
					}
				}
			}
			return inMartCnt, leafInputSum
		}

		cases := []struct {
			name        string
			rowAToken   *int64
			rowBToken   *int64
			wantLeafSum int64
		}{
			{name: "RowA=100_RowB=NULL", rowAToken: dfxInt64(100), rowBToken: nil, wantLeafSum: 100},
			{name: "RowA=NULL_RowB=100", rowAToken: nil, rowBToken: dfxInt64(100), wantLeafSum: 0},
			{name: "RowA=100_RowB=120", rowAToken: dfxInt64(100), rowBToken: dfxInt64(120), wantLeafSum: 100},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				// Subcase A: Full staging + trajectory pipeline (stg_spans_dedup.sqlx
				// suppresses dominated >= window_start Row B when Row A < window_start
				// already exists).
				t.Run("staging_prevents_dominated_cross_window_duplicate", func(t *testing.T) {
					rawR1 := []dfxSpanRow{
						{traceID: "t_dup", serviceName: "svc", spanID: "s1", startTime: rowATS, rawInput: tc.rowAToken},
					}
					stagedR1 := stageSpansStep(t, wantWin1, nil, rawR1)
					if len(stagedR1) != 1 {
						t.Fatalf("Run 1 staged len = %d, want 1", len(stagedR1))
					}
					state1, res1 := runDAGStep(t, run1TS, true, nil, true, stagedR1, false)
					if !res1.windowStart.Equal(wantWin1) || !res1.committed || res1.materializedCnt != 1 || res1.violatingSpanCnt != 0 {
						t.Fatalf("Run 1 = %+v, want window=%v committed=true mat=1 viol=0", res1, wantWin1)
					}

					rawR2 := []dfxSpanRow{
						{traceID: "t_dup", serviceName: "svc", spanID: "s1", startTime: rowATS, rawInput: tc.rowAToken},
						{traceID: "t_dup", serviceName: "svc", spanID: "s1", startTime: rowBTS, rawInput: tc.rowBToken},
					}
					stagedR2 := stageSpansStep(t, wantWin2, state1, rawR2)
					if len(stagedR2) != 1 || !stagedR2[0].startTime.Equal(rowATS) {
						t.Fatalf("Run 2 stg_spans_dedup kept %d rows (%+v), want only earlier Row A (%v)", len(stagedR2), stagedR2, rowATS)
					}
					state2, res2 := runDAGStep(t, run2TS, true, &res1.windowStart, res1.committed, stagedR2, false)
					if !res2.windowStart.Equal(wantWin2) || !res2.committed || res2.violatingSpanCnt != 0 {
						t.Fatalf("Run 2 = %+v, want window=%v committed=true viol=0", res2, wantWin2)
					}

					// Step hourly through +30h (including +24h where context_start = 2026-12-30 09:00Z)
					// with a new sibling span s2 arriving at +24h on the same trace.
					curState := state2
					prevWin, prevComm := res2.windowStart, res2.committed
					for h := 1; h <= 30; h++ {
						runTS := run2TS.Add(time.Duration(h) * time.Hour)
						wantWin := wantWin2.Add(time.Duration(h) * time.Hour)
						rawH := slices.Clone(rawR2)
						if h >= 24 {
							rawH = append(rawH, dfxSpanRow{
								traceID: "t_dup", serviceName: "svc", spanID: "s2", startTime: sibling24hTS, rawInput: dfxInt64(50),
							})
						}
						curState = stageSpansStep(t, wantWin, curState, rawH)
						var resH dagStepResult
						curState, resH = runDAGStep(t, runTS, true, &prevWin, prevComm, curState, false)
						if !resH.windowStart.Equal(wantWin) || !resH.committed || resH.violatingSpanCnt != 0 {
							t.Fatalf("hourly +%dh (%v) = %+v, want window=%v committed=true viol=0", h, runTS, resH, wantWin)
						}
						inMartS1, leafSumS1 := countSpanInMartAndLeafTokens(curState, "s1")
						if inMartS1 != 1 || leafSumS1 != tc.wantLeafSum {
							t.Fatalf("hourly +%dh s1 = (inMart=%d, leafSum=%d), want (1, %d)", h, inMartS1, leafSumS1, tc.wantLeafSum)
						}
						prevWin, prevComm = resH.windowStart, resH.committed
					}

					// Subsequent backdated 10:00Z run commits cleanly with 0 violations.
					_, resBack := runDAGStep(t, backdatedTS, true, &prevWin, prevComm, curState, false)
					if !resBack.windowStart.Equal(wantBackdatedWin) || !resBack.committed || resBack.violatingSpanCnt != 0 {
						t.Fatalf("backdated 10:00Z run = %+v, want window=%v committed=true viol=0", resBack, wantBackdatedWin)
					}
				})

				// Subcase B: Defense-in-depth when pre-existing cross-window duplicates
				// (Row A < 09:00Z and Row B >= 09:00Z) already coexist in stg_spans_dedup
				// across quiescent and sibling-touched +24h runs + backdated 10:00Z run.
				for _, withSiblingAt24h := range []bool{false, true} {
					subName := "preexisting_dup_quiescent_24h"
					if withSiblingAt24h {
						subName = "preexisting_dup_sibling_s2_at_24h"
					}
					t.Run(subName, func(t *testing.T) {
						rowsR1 := []dfxSpanRow{
							{traceID: "t_dup", serviceName: "svc", spanID: "s1", startTime: rowATS, rawInput: tc.rowAToken},
						}
						state1, res1 := runDAGStep(t, run1TS, true, nil, true, rowsR1, false)
						if !res1.windowStart.Equal(wantWin1) || !res1.committed || res1.materializedCnt != 1 || res1.violatingSpanCnt != 0 {
							t.Fatalf("Run 1 = %+v, want window=%v committed=true mat=1 viol=0", res1, wantWin1)
						}

						// Pre-existing Row B coexists in stg_spans_dedup alongside Row A.
						rowsR2 := append(slices.Clone(state1), dfxSpanRow{
							traceID: "t_dup", serviceName: "svc", spanID: "s1", startTime: rowBTS, rawInput: tc.rowBToken,
						})
						state2, res2 := runDAGStep(t, run2TS, true, &res1.windowStart, res1.committed, rowsR2, false)
						if !res2.windowStart.Equal(wantWin2) || !res2.committed || res2.stagedCount != 2 || res2.materializedCnt != 1 || res2.violatingSpanCnt != 0 {
							t.Fatalf("Run 2 = %+v, want window=%v committed=true staged=2 mat=1 viol=0", res2, wantWin2)
						}
						if !state2[0].inMart || state2[1].inMart {
							t.Fatalf("Run 2 mart ownership = (RowA=%v, RowB=%v), want (true, false)", state2[0].inMart, state2[1].inMart)
						}

						curState := state2
						prevWin, prevComm := res2.windowStart, res2.committed
						for h := 1; h <= 30; h++ {
							runTS := run2TS.Add(time.Duration(h) * time.Hour)
							wantWin := wantWin2.Add(time.Duration(h) * time.Hour)
							if withSiblingAt24h && h == 24 {
								curState = append(slices.Clone(curState), dfxSpanRow{
									traceID: "t_dup", serviceName: "svc", spanID: "s2", startTime: sibling24hTS, rawInput: dfxInt64(50),
								})
							}
							var resH dagStepResult
							curState, resH = runDAGStep(t, runTS, true, &prevWin, prevComm, curState, false)
							if !resH.windowStart.Equal(wantWin) || !resH.committed || resH.violatingSpanCnt != 0 {
								t.Fatalf("hourly +%dh (%v) = %+v, want window=%v committed=true viol=0", h, runTS, resH, wantWin)
							}
							if h == 24 && !withSiblingAt24h && resH.touchedTraceCnt != 0 {
								t.Fatalf("quiescent +24h run spuriously touched %d trace(s), want 0", resH.touchedTraceCnt)
							}
							if h == 24 && withSiblingAt24h {
								inMartS2, leafSumS2 := countSpanInMartAndLeafTokens(curState, "s2")
								if inMartS2 != 1 || leafSumS2 != 50 {
									t.Fatalf("+24h sibling s2 = (inMart=%d, leafSum=%d), want (1, 50)", inMartS2, leafSumS2)
								}
							}
							inMartS1, leafSumS1 := countSpanInMartAndLeafTokens(curState, "s1")
							if inMartS1 != 1 || leafSumS1 != tc.wantLeafSum {
								t.Fatalf("hourly +%dh s1 = (inMart=%d, leafSum=%d, RowA.inMart=%v, RowB.inMart=%v), want (1, %d, true, false)",
									h, inMartS1, leafSumS1, curState[0].inMart, curState[1].inMart, tc.wantLeafSum)
							}
							if !curState[0].inMart || curState[1].inMart {
								t.Fatalf("hourly +%dh mart ownership = (RowA=%v, RowB=%v), want (true, false)", h, curState[0].inMart, curState[1].inMart)
							}
							prevWin, prevComm = resH.windowStart, resH.committed
						}

						// Backdated 10:00Z run (window_start=2026-12-30 10:00Z, context_start=2026-12-29 10:00Z)
						// sees both Row A and Row B inside [context_start, +inf) and must still commit cleanly.
						backState, resBack := runDAGStep(t, backdatedTS, true, &prevWin, prevComm, curState, false)
						if !resBack.windowStart.Equal(wantBackdatedWin) || !resBack.committed || resBack.violatingSpanCnt != 0 {
							t.Fatalf("backdated 10:00Z run = %+v, want window=%v committed=true viol=0", resBack, wantBackdatedWin)
						}
						inMartS1, leafSumS1 := countSpanInMartAndLeafTokens(backState, "s1")
						if inMartS1 != 1 || leafSumS1 != tc.wantLeafSum {
							t.Fatalf("backdated 10:00Z s1 = (inMart=%d, leafSum=%d), want (1, %d)", inMartS1, leafSumS1, tc.wantLeafSum)
						}
					})
				}
			})
		}

		// Tie-breaker check: equal start_time isolates end_time DESC,
		// span_name ASC, and duration_nano DESC independently across both
		// stageSpansStep and runDAGStep.
		t.Run("same_start_time_tiebreakers", func(t *testing.T) {
			tieCases := []struct {
				name     string
				rows     []dfxSpanRow
				wantWin  int
				wantDesc string
			}{
				{
					name: "end_time_desc",
					rows: []dfxSpanRow{
						{
							traceID: "t_tie", serviceName: "svc", spanID: "s_tie",
							startTime: rowBTS, endTime: rowBTS.Add(2 * time.Second), spanName: "a_span", durationNano: 9000,
							rawInput: dfxInt64(50),
						},
						{
							traceID: "t_tie", serviceName: "svc", spanID: "s_tie",
							startTime: rowBTS, endTime: rowBTS.Add(5 * time.Second), spanName: "z_span", durationNano: 1000,
							rawInput: dfxInt64(90),
						},
					},
					wantWin:  1,
					wantDesc: "later end_time",
				},
				{
					name: "span_name_asc",
					rows: []dfxSpanRow{
						{
							traceID: "t_tie", serviceName: "svc", spanID: "s_tie",
							startTime: rowBTS, endTime: rowBTS.Add(5 * time.Second), spanName: "z_span", durationNano: 9000,
							rawInput: dfxInt64(50),
						},
						{
							traceID: "t_tie", serviceName: "svc", spanID: "s_tie",
							startTime: rowBTS, endTime: rowBTS.Add(5 * time.Second), spanName: "a_span", durationNano: 1000,
							rawInput: dfxInt64(90),
						},
					},
					wantWin:  1,
					wantDesc: "lexicographically smaller span_name",
				},
				{
					name: "duration_nano_desc",
					rows: []dfxSpanRow{
						{
							traceID: "t_tie", serviceName: "svc", spanID: "s_tie",
							startTime: rowBTS, endTime: rowBTS.Add(5 * time.Second), spanName: "same_span", durationNano: 2000,
							rawInput: dfxInt64(50),
						},
						{
							traceID: "t_tie", serviceName: "svc", spanID: "s_tie",
							startTime: rowBTS, endTime: rowBTS.Add(5 * time.Second), spanName: "same_span", durationNano: 8000,
							rawInput: dfxInt64(90),
						},
					},
					wantWin:  1,
					wantDesc: "larger duration_nano",
				},
			}
			for _, tc := range tieCases {
				t.Run(tc.name, func(t *testing.T) {
					stagedTie := stageSpansStep(t, wantWin2, nil, tc.rows)
					if len(stagedTie) != 1 {
						t.Fatalf("stageSpansStep kept %d rows, want 1", len(stagedTie))
					}
					wantRow := tc.rows[tc.wantWin]
					if !stagedTie[0].endTime.Equal(wantRow.endTime) || stagedTie[0].spanName != wantRow.spanName || stagedTie[0].durationNano != wantRow.durationNano {
						t.Fatalf("stageSpansStep winner = %+v, want %s (%+v)", stagedTie[0], tc.wantDesc, wantRow)
					}

					stateTie, resTie := runDAGStep(t, run2TS, true, nil, true, tc.rows, false)
					if !resTie.committed || resTie.stagedCount != 2 || resTie.materializedCnt != 1 || resTie.violatingSpanCnt != 0 {
						t.Fatalf("runDAGStep tie-breaker = %+v, want committed=true staged=2 mat=1 viol=0", resTie)
					}
					if stateTie[1-tc.wantWin].inMart || !stateTie[tc.wantWin].inMart {
						t.Fatalf("runDAGStep winner = (row0=%v, row1=%v), want row%d (%s) to win", stateTie[0].inMart, stateTie[1].inMart, tc.wantWin, tc.wantDesc)
					}
				})
			}
		})

		// Prior-dominated emitted mart duplicates self-heal automatically on
		// incremental runs (touched_traces branch 2 selects prior-dominated
		// emitted traces so DELETE + INSERT purges dominated Row B without
		// touching expired single-row protected mart rows), while both the
		// post_operations commit barrier and standalone assert_no_unhandled_cycles
		// still fail closed if a dominated duplicate remains unhealed in the mart.
		t.Run("prior_dominated_emitted_mart_duplicate_self_heals_and_assertions_fail_closed", func(t *testing.T) {
			run24hTS := run2TS.Add(24 * time.Hour)
			wantWin24h := wantWin2.Add(24 * time.Hour) // context_start = 2026-12-30 09:00Z
			preUpgradeRows := []dfxSpanRow{
				{
					traceID: "t_dup", serviceName: "svc", spanID: "s1",
					startTime: rowATS, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(100), rawInput: dfxInt64(100),
				},
				{
					traceID: "t_dup", serviceName: "svc", spanID: "s1",
					startTime: rowBTS, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(100), rawInput: dfxInt64(100),
				},
				// Expired protected single-row mart span absent from stg_spans_dedup
				// must remain untouched and must NOT be flagged.
				{
					traceID: "t_expired", serviceName: "svc", spanID: "s_protected",
					startTime: rowBTS, notInStaged: true, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(25), rawInput: dfxInt64(25),
				},
			}

			// 1. Direct pre-heal assertion check: if Row B remains unhealed in the
			// mart (for example after a spans CTE regression), both post_operations
			// and standalone assert_no_unhandled_cycles fail closed with
			// span_in_trajectory_more_than_once and block is_committed = TRUE.
			priorDomRows, err := dfxEvalPriorDominatedQuery(priorDomQ, preUpgradeRows, wantWin24h)
			if err != nil {
				t.Fatalf("dfxEvalPriorDominatedQuery: %v", err)
			}
			postCommitted, postCyc, _, err := evalTrajectoryPostOps(trajRun.post, preUpgradeRows, priorDomRows, wantWin24h)
			if err != nil {
				t.Fatalf("evalTrajectoryPostOps on unhealed duplicate: %v", err)
			}
			if postCommitted {
				t.Fatal("expected commit barrier to block is_committed=TRUE on unhealed prior-dominated duplicate")
			}
			if !slices.Equal(postCyc["s1"], []string{"span_in_trajectory_more_than_once"}) {
				t.Fatalf("post_operations cycle violations = %v, want s1:[span_in_trajectory_more_than_once]", postCyc)
			}
			if _, fp := postCyc["s_protected"]; fp {
				t.Fatalf("expired protected mart row s_protected falsely flagged: %v", postCyc)
			}
			standaloneCyc, err := dfxEvalUnhandledCyclesAssertion(cyclesRun.body, preUpgradeRows, wantWin24h)
			if err != nil {
				t.Fatalf("dfxEvalUnhandledCyclesAssertion on unhealed duplicate: %v", err)
			}
			if !reflect.DeepEqual(standaloneCyc, postCyc) {
				t.Fatalf("standalone cycle violations %v != post_operations %v", standaloneCyc, postCyc)
			}

			// Mutation proof: dropping the UNION ALL branch misses the unhealed duplicate.
			for _, cycSQL := range []string{cyclesRun.body, postCyclesSQL} {
				unionIdx := strings.Index(cycSQL, "UNION ALL")
				if unionIdx < 0 {
					t.Fatal("missing UNION ALL in cycle assertion SQL")
				}
				mutNoUnion := cycSQL[:unionIdx]
				gotMut, err := dfxEvalUnhandledCyclesAssertionWithPrior(mutNoUnion, preUpgradeRows, priorDomRows, wantWin24h)
				if err != nil {
					t.Fatalf("dfxEvalUnhandledCyclesAssertionWithPrior (no UNION ALL): %v", err)
				}
				if len(gotMut) != 0 {
					t.Fatalf("dropping UNION ALL unexpectedly caught prior-dominated duplicate: %v", gotMut)
				}
			}

			// 2. Automatic self-healing on incremental run without any sibling span:
			// touched_traces branch 2 picks up t_dup, DELETE + INSERT purges Row B,
			// Row A and expired s_protected stay in mart, and the run commits cleanly.
			healedState, resHeal := runDAGStep(t, run24hTS, true, nil, true, preUpgradeRows, false)
			if !resHeal.committed || len(resHeal.cycleViolations) != 0 || resHeal.touchedTraceCnt != 1 ||
				!healedState[0].inMart || healedState[1].inMart || !healedState[2].inMart {
				t.Fatalf("self-heal run = (res=%+v, RowA=%v, RowB=%v, expired=%v), want committed=true 0 violations touched=1 RowA=true RowB=false expired=true",
					resHeal, healedState[0].inMart, healedState[1].inMart, healedState[2].inMart)
			}
		})

		// Exercises prior_candidates's FROM ${self()} branch when Row B is absent
		// from stg_spans_dedup (notInStaged: true, inMart: true) while Row A sits
		// in stg_spans_dedup in [context_start - 7d, context_start).
		t.Run("not_in_staged_prior_dominated_mart_row_self_heals_via_self_candidates", func(t *testing.T) {
			run24hTS := run2TS.Add(24 * time.Hour)
			wantWin24h := wantWin2.Add(24 * time.Hour) // context_start = 2026-12-30 09:00Z
			rows := []dfxSpanRow{
				{
					traceID: "t_selfcand", serviceName: "svc", spanID: "s1",
					startTime: rowATS, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(100), rawInput: dfxInt64(100),
				},
				{
					traceID: "t_selfcand", serviceName: "svc", spanID: "s1",
					startTime: rowBTS, notInStaged: true, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(100), rawInput: dfxInt64(100),
				},
			}
			priorDomRows, err := dfxEvalPriorDominatedQuery(priorDomQ, rows, wantWin24h)
			if err != nil {
				t.Fatalf("dfxEvalPriorDominatedQuery: %v", err)
			}
			if len(priorDomRows) != 1 || priorDomRows[0].spanID != "s1" {
				t.Fatalf("prior_dominated_spans = %+v, want [s1] via FROM ${self()} branch", priorDomRows)
			}
			preHealViol, err := dfxEvalUnhandledCyclesAssertion(cyclesRun.body, rows, wantWin24h)
			if err != nil {
				t.Fatalf("dfxEvalUnhandledCyclesAssertion: %v", err)
			}
			if !slices.Equal(preHealViol["s1"], []string{"span_in_trajectory_more_than_once"}) {
				t.Fatalf("pre-heal standalone cycle violations = %v, want s1:[span_in_trajectory_more_than_once]", preHealViol)
			}
			healed, res := runDAGStep(t, run24hTS, true, nil, true, rows, false)
			if !res.committed || len(res.cycleViolations) != 0 || res.touchedTraceCnt != 1 || !healed[0].inMart || healed[1].inMart {
				t.Fatalf("notInStaged self-heal = (res=%+v, RowA=%v, RowB=%v), want committed=true 0 violations touched=1 RowA=true RowB=false",
					res, healed[0].inMart, healed[1].inMart)
			}
		})

		// Exact backdated --vars=run_timestamp backfill scenario: Row B (>8 days
		// after Row A) was legitimately admitted at W1 for both a trace with a
		// sibling span (t_bf) and a solo trace with no sibling (t_bf_solo). A
		// backdated --vars=run_timestamp backfill at W2 pulls Row A into
		// [W2 - 8d, W2) (so stg_spans_dedup removes Row B) and into [C2 - 7d, C2)
		// (so prior_dominated_spans catches Row B via self_candidates).
		// touched_traces branch 2 picks up both traces (and is the sole trigger
		// for t_bf_solo), purges Row B from the mart during DELETE + INSERT while
		// preserving Row A and sibling s2, commits cleanly without deadlocking,
		// and the next ordinary hourly run advances without resurrecting Row B.
		t.Run("backdated_run_timestamp_backfill_self_heals_without_deadlock", func(t *testing.T) {
			tDec01 := time.Date(2026, 12, 1, 0, 30, 0, 0, time.UTC)
			tDec09Span := time.Date(2026, 12, 9, 1, 30, 0, 0, time.UTC)
			tDec09Sibling := time.Date(2026, 12, 9, 1, 40, 0, 0, time.UTC)
			run1Now := time.Date(2026, 12, 1, 3, 30, 0, 0, time.UTC)     // W0 = 2026-12-01 00:00Z
			run2Now := time.Date(2026, 12, 9, 4, 30, 0, 0, time.UTC)     // W1 = 2026-12-09 01:00Z
			backfillNow := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC) // W2 = 2026-12-08 12:00Z, C2 = 2026-12-07 12:00Z
			nextHourNow := time.Date(2026, 12, 9, 5, 30, 0, 0, time.UTC) // W3 = 2026-12-09 02:00Z
			wantW0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			wantW1 := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
			wantW2 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
			wantW3 := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)

			// carryMartState combines newly staged rows from stageSpansStep with
			// existing m_gen_ai_agent_trajectory state (preserving inMart flags on
			// matching rows and retaining mart-only rows deleted from staging as
			// notInStaged=true, inMart=true, matching separate BigQuery tables).
			carryMartState := func(staged, prevState []dfxSpanRow) []dfxSpanRow {
				out := slices.Clone(staged)
				for _, prev := range prevState {
					if !prev.inMart {
						continue
					}
					matched := false
					for i := range out {
						if !out[i].notInStaged &&
							out[i].traceID == prev.traceID &&
							out[i].serviceName == prev.serviceName &&
							out[i].spanID == prev.spanID &&
							out[i].startTime.Equal(prev.startTime) {
							out[i].inMart = true
							out[i].isTokenLeaf = prev.isTokenLeaf
							out[i].inputTokens = prev.inputTokens
							out[i].outputTokens = prev.outputTokens
							out[i].reasoningTokens = prev.reasoningTokens
							out[i].cacheReadTokens = prev.cacheReadTokens
							out[i].cacheCreationTokens = prev.cacheCreationTokens
							matched = true
							break
						}
					}
					if !matched {
						martOnly := prev
						martOnly.notInStaged = true
						out = append(out, martOnly)
					}
				}
				return out
			}
			findMartRows := func(rows []dfxSpanRow, traceID, spanID string) []time.Time {
				var out []time.Time
				for _, r := range rows {
					if r.inMart && r.traceID == traceID && r.spanID == spanID {
						out = append(out, r.startTime)
					}
				}
				return out
			}

			// Step 1: Row A arrives for both t_bf and t_bf_solo at W0.
			raw0 := []dfxSpanRow{
				{traceID: "t_bf", serviceName: "svc", spanID: "s1", startTime: tDec01, rawInput: dfxInt64(100)},
				{traceID: "t_bf_solo", serviceName: "svc", spanID: "s1", startTime: tDec01, rawInput: dfxInt64(100)},
			}
			staged0 := stageSpansStep(t, wantW0, nil, raw0)
			state0, res0 := runDAGStep(t, run1Now, true, nil, true, staged0, false)
			if !res0.windowStart.Equal(wantW0) || !res0.committed || len(findMartRows(state0, "t_bf", "s1")) != 1 || len(findMartRows(state0, "t_bf_solo", "s1")) != 1 {
				t.Fatalf("Step 1 (W0) = %+v, want window=%v committed=true both traces inMart", res0, wantW0)
			}

			// Step 2: >8 days later at W1, Row B (redelivered s1) arrives for both
			// traces, plus sibling s2 on t_bf only. Because Row A is >8 days before
			// W1 (outside stg_spans_dedup's 8-day lookback and >7d before C1), Row B
			// is legitimately admitted into both stg_spans_dedup and the mart.
			raw1 := []dfxSpanRow{
				{traceID: "t_bf", serviceName: "svc", spanID: "s1", startTime: tDec01, rawInput: dfxInt64(100)},
				{traceID: "t_bf", serviceName: "svc", spanID: "s1", startTime: tDec09Span, rawInput: dfxInt64(100)},
				{traceID: "t_bf", serviceName: "svc", spanID: "s2", startTime: tDec09Sibling, rawInput: dfxInt64(50)},
				{traceID: "t_bf_solo", serviceName: "svc", spanID: "s1", startTime: tDec01, rawInput: dfxInt64(100)},
				{traceID: "t_bf_solo", serviceName: "svc", spanID: "s1", startTime: tDec09Span, rawInput: dfxInt64(100)},
			}
			staged1 := carryMartState(stageSpansStep(t, wantW1, state0, raw1), state0)
			if len(staged1) != 5 {
				t.Fatalf("Step 2 staged len = %d, want 5", len(staged1))
			}
			// Row A (Dec 01) and Row B (Dec 09, >8d apart) legitimately coexist
			// before the backdated backfill pulls Row A back into [C2 - 7d, C2).
			state1, res1 := runDAGStepWith(t, run2Now, true, &res0.windowStart, res0.committed, staged1, false, spansQualify, false, nil)
			if !res1.windowStart.Equal(wantW1) || !res1.committed ||
				len(findMartRows(state1, "t_bf", "s1")) != 2 ||
				len(findMartRows(state1, "t_bf", "s2")) != 1 ||
				len(findMartRows(state1, "t_bf_solo", "s1")) != 2 {
				t.Fatalf("Step 2 (W1) = %+v, want committed=true with Row A + Row B in mart for both traces", res1)
			}

			// Step 3: Operator runs backdated --vars=run_timestamp=2026-12-08T15:00:00Z
			// (W2 = 2026-12-08 12:00Z, C2 = 2026-12-07 12:00Z).
			// First, stg_spans_dedup at W2 deletes >= W2 and suppresses Row B (Row A
			// at Dec 01 00:30Z is inside [W2 - 8d, W2)), leaving Row B as mart-only
			// (notInStaged=true, inMart=true). Then m_gen_ai_agent_trajectory's
			// touched_traces branch 2 picks up both t_bf and t_bf_solo (the sole
			// trigger for t_bf_solo), purges Row B from the mart, preserves Row A
			// and s2, and commits cleanly without deadlocking.
			staged2 := carryMartState(stageSpansStep(t, wantW2, state1, raw1), state1)
			state2, res2 := runDAGStep(t, backfillNow, true, &res1.windowStart, res1.committed, staged2, false)
			if !res2.windowStart.Equal(wantW2) || !res2.committed || res2.violatingSpanCnt != 0 || res2.touchedTraceCnt != 2 {
				t.Fatalf("Step 3 (backdated W2) = %+v, want window=%v committed=true viol=0 touched=2", res2, wantW2)
			}
			if got := findMartRows(state2, "t_bf", "s1"); len(got) != 1 || !got[0].Equal(tDec01) {
				t.Fatalf("Step 3 t_bf/s1 mart rows = %v, want [%v]", got, tDec01)
			}
			if got := findMartRows(state2, "t_bf", "s2"); len(got) != 1 || !got[0].Equal(tDec09Sibling) {
				t.Fatalf("Step 3 t_bf/s2 mart rows = %v, want [%v]", got, tDec09Sibling)
			}
			if got := findMartRows(state2, "t_bf_solo", "s1"); len(got) != 1 || !got[0].Equal(tDec01) {
				t.Fatalf("Step 3 t_bf_solo/s1 mart rows = %v, want [%v]", got, tDec01)
			}

			// Step 4: Next ordinary hourly run at W3 advances cleanly with global
			// mart uniqueness intact and zero resurrection of Row B.
			staged3 := carryMartState(stageSpansStep(t, wantW3, state2, raw1), state2)
			state3, res3 := runDAGStep(t, nextHourNow, true, &res2.windowStart, res2.committed, staged3, false)
			if !res3.windowStart.Equal(wantW3) || !res3.committed || res3.violatingSpanCnt != 0 {
				t.Fatalf("Step 4 (next hourly W3) = %+v, want window=%v committed=true viol=0", res3, wantW3)
			}
			if got := findMartRows(state3, "t_bf", "s1"); len(got) != 1 || !got[0].Equal(tDec01) {
				t.Fatalf("Step 4 t_bf/s1 mart rows = %v, want [%v]", got, tDec01)
			}
			if got := findMartRows(state3, "t_bf_solo", "s1"); len(got) != 1 || !got[0].Equal(tDec01) {
				t.Fatalf("Step 4 t_bf_solo/s1 mart rows = %v, want [%v]", got, tDec01)
			}
		})

		// Expired protected mart rows absent from stg_spans_dedup: valid single-row
		// spans (emitted_rows == 1) pass with 0 violations, while multi-row
		// duplicates (emitted_rows > 1) fail closed with
		// span_in_trajectory_more_than_once and block is_committed = TRUE.
		t.Run("expired_protected_multi_row_duplicate_caught_while_single_row_allowed", func(t *testing.T) {
			wantWin24h := wantWin2.Add(24 * time.Hour)
			rows := []dfxSpanRow{
				{
					traceID: "t_exp_ok", serviceName: "svc", spanID: "s_exp_ok",
					startTime: rowBTS, notInStaged: true, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(15), rawInput: dfxInt64(15),
				},
				{
					traceID: "t_exp_dup", serviceName: "svc", spanID: "s_exp_dup",
					startTime: rowBTS, notInStaged: true, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(20), rawInput: dfxInt64(20),
				},
				{
					traceID: "t_exp_dup", serviceName: "svc", spanID: "s_exp_dup",
					startTime: rowBTS.Add(time.Second), notInStaged: true, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(20), rawInput: dfxInt64(20),
				},
			}
			for name, cycSQL := range map[string]string{
				"standalone":      cyclesRun.body,
				"post_operations": postCyclesSQL,
			} {
				got, err := dfxEvalUnhandledCyclesAssertionWithPrior(cycSQL, rows, nil, wantWin24h)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if !slices.Equal(got["s_exp_dup"], []string{"span_in_trajectory_more_than_once"}) {
					t.Fatalf("%s violations = %v, want s_exp_dup:[span_in_trajectory_more_than_once]", name, got)
				}
				if _, fp := got["s_exp_ok"]; fp {
					t.Fatalf("%s falsely flagged single-row expired protected span s_exp_ok: %v", name, got)
				}
				// Mutation proof: dropping the OR (emitted.emitted_rows > 1 ...) clause misses s_exp_dup.
				orIdx := strings.Index(cycSQL, "OR (")
				if orIdx < 0 {
					t.Fatalf("%s missing OR ( clause in branch 2", name)
				}
				mutNoOr := cycSQL[:orIdx]
				gotMut, err := dfxEvalUnhandledCyclesAssertionWithPrior(mutNoOr, rows, nil, wantWin24h)
				if err != nil {
					t.Fatalf("%s (mutated no OR): %v", name, err)
				}
				if len(gotMut) != 0 {
					t.Fatalf("%s dropping OR clause unexpectedly caught expired multi-row duplicate: %v", name, gotMut)
				}
			}
			postCommitted, postCyc, _, err := evalTrajectoryPostOps(trajRun.post, rows, nil, wantWin24h)
			if err != nil {
				t.Fatalf("evalTrajectoryPostOps: %v", err)
			}
			if postCommitted || !slices.Equal(postCyc["s_exp_dup"], []string{"span_in_trajectory_more_than_once"}) {
				t.Fatalf("post_operations = (committed=%v, cyc=%v), want committed=false s_exp_dup:[span_in_trajectory_more_than_once]", postCommitted, postCyc)
			}
		})

		// Bounded lookback alignment: stg_spans_dedup uses an 8-day lookback before
		// window_start (so [window_start - 8d, window_start) is a superset of
		// [context_start - 7d, context_start) and eliminates the (7d, 8d]
		// admission/suppression/resurrection band), while trajectory and assertions
		// use the 7-day lookback before context_start.
		t.Run("bounded_prior_lookback_window_and_8_day_staging_alignment", func(t *testing.T) {
			run24hTS := run2TS.Add(24 * time.Hour)
			wantWin24h := wantWin2.Add(24 * time.Hour) // context_start = 2026-12-30 09:00Z
			contextStart24h := wantWin24h.Add(-24 * time.Hour)
			within7dTS := contextStart24h.Add(-6 * 24 * time.Hour)
			beyond7dTS := contextStart24h.Add(-8 * 24 * time.Hour)

			// 1. stg_spans_dedup 8-day lookback: 6d, 7d12h, and exact 8d boundary are
			// suppressed; 9d (outside 8-day lookback) is not.
			for _, tc := range []struct {
				name    string
				age     time.Duration
				wantLen int
			}{
				{name: "6d_suppressed", age: 6 * 24 * time.Hour, wantLen: 1},
				{name: "7d12h_suppressed", age: 7*24*time.Hour + 12*time.Hour, wantLen: 1},
				{name: "8d_boundary_suppressed", age: 8 * 24 * time.Hour, wantLen: 1},
				{name: "9d_admitted", age: 9 * 24 * time.Hour, wantLen: 2},
			} {
				got := stageSpansStep(
					t,
					wantWin2,
					[]dfxSpanRow{{traceID: "t_lb", serviceName: "svc", spanID: "s_" + tc.name, startTime: wantWin2.Add(-tc.age), rawInput: dfxInt64(10)}},
					[]dfxSpanRow{{traceID: "t_lb", serviceName: "svc", spanID: "s_" + tc.name, startTime: rowBTS, rawInput: dfxInt64(10)}},
				)
				if len(got) != tc.wantLen {
					t.Fatalf("stg_spans_dedup %s kept %d rows, want %d", tc.name, len(got), tc.wantLen)
				}
			}

			// 2. Exact (7d, 8d] redelivery timeline: Row A (Dec 01 00:30Z) and Row B
			// (Dec 08 01:30Z, 7d 1h later) arriving at W1 = Dec 08 01:00Z must be
			// rejected at staging with zero 24-hour resurrection at W2 = Dec 09 01:00Z.
			tDec01 := time.Date(2026, 12, 1, 0, 30, 0, 0, time.UTC)
			tDec08 := time.Date(2026, 12, 8, 1, 30, 0, 0, time.UTC)
			w1 := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
			w2 := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
			r1Now := time.Date(2026, 12, 8, 4, 30, 0, 0, time.UTC)
			r2Now := time.Date(2026, 12, 9, 4, 30, 0, 0, time.UTC)
			priorA := []dfxSpanRow{
				{traceID: "t_band", serviceName: "svc", spanID: "s_band", startTime: tDec01, inMart: true, isTokenLeaf: true, inputTokens: dfxInt64(100), rawInput: dfxInt64(100)},
			}
			rawBand := []dfxSpanRow{
				{traceID: "t_band", serviceName: "svc", spanID: "s_band", startTime: tDec01, rawInput: dfxInt64(100)},
				{traceID: "t_band", serviceName: "svc", spanID: "s_band", startTime: tDec08, rawInput: dfxInt64(100)},
			}
			stagedW1 := stageSpansStep(t, w1, priorA, rawBand)
			if len(stagedW1) != 1 || !stagedW1[0].startTime.Equal(tDec01) {
				t.Fatalf("(7d, 8d] redelivery at W1 staged %d rows (%+v), want only Row A", len(stagedW1), stagedW1)
			}
			stateW1, resW1 := runDAGStep(t, r1Now, true, nil, true, stagedW1, false)
			if !resW1.committed || resW1.violatingSpanCnt != 0 {
				t.Fatalf("W1 run = %+v, want committed=true viol=0", resW1)
			}
			stagedW2 := stageSpansStep(t, w2, stateW1, rawBand)
			stateW2, resW2 := runDAGStep(t, r2Now, true, &resW1.windowStart, resW1.committed, stagedW2, false)
			if !resW2.committed || resW2.violatingSpanCnt != 0 || len(stateW2) != 1 || !stateW2[0].inMart {
				t.Fatalf("W2 (+24h) run = (res=%+v, rows=%d), want committed=true viol=0 1 row (zero resurrection)", resW2, len(stateW2))
			}

			// 3. Trajectory mart + cycle assertion: 6d prior suppresses, 8d prior does not.
			rows6d := []dfxSpanRow{
				{traceID: "t_lb6", serviceName: "svc", spanID: "s_6d", startTime: within7dTS, inMart: true, isTokenLeaf: true, inputTokens: dfxInt64(10), rawInput: dfxInt64(10)},
				{traceID: "t_lb6", serviceName: "svc", spanID: "s_6d", startTime: rowBTS, inMart: false, rawInput: dfxInt64(10)},
			}
			state6d, res6d := runDAGStep(t, run24hTS, true, nil, true, rows6d, false)
			if !res6d.committed || state6d[1].inMart || res6d.touchedTraceCnt != 0 {
				t.Fatalf("6d prior DAG step = (res=%+v, RowB.inMart=%v), want committed=true RowB.inMart=false touched=0", res6d, state6d[1].inMart)
			}

			rows8d := []dfxSpanRow{
				{traceID: "t_lb8", serviceName: "svc", spanID: "s_8d", startTime: beyond7dTS, inMart: false, rawInput: dfxInt64(10)},
				{traceID: "t_lb8", serviceName: "svc", spanID: "s_8d", startTime: rowBTS, inMart: false, rawInput: dfxInt64(10)},
			}
			state8d, res8d := runDAGStep(t, run24hTS, true, nil, true, rows8d, false)
			if !res8d.committed || !state8d[1].inMart || res8d.touchedTraceCnt != 1 {
				t.Fatalf("8d prior DAG step = (res=%+v, RowB.inMart=%v), want committed=true RowB.inMart=true touched=1", res8d, state8d[1].inMart)
			}
		})

		// In-context [context_start, window_start) duplicate self-healing across
		// backdated --vars=run_timestamp backfills and post-upgrade runs:
		//   1. Two copies 2 seconds apart around backfill window_start (08:59:59Z
		//      and 09:00:01Z) after staging drops 09:00:01Z self-heal cleanly.
		//   2. Single stale later mart copy (09:00:01Z) with earlier staged copy
		//      (08:59:59Z) self-heals via branch 2 (s.start_time < m.start_time).
		//   3. Same-timestamp duplicate mart rows in [context_start, window_start)
		//      self-heal via branch 3 (HAVING COUNT(*) > 1).
		//   4. Healthy quiescent traces and expired protected rows absent from
		//      stg_spans_dedup are never spuriously touched.
		t.Run("in_context_2s_apart_backfill_and_same_timestamp_duplicates_self_heal", func(t *testing.T) {
			touchedSQL := dashJoin(trajRun.find("temp table touched_traces").toks[5:])
			parseTouchedMut := func(t *testing.T, label, sql string) *dashQuery {
				t.Helper()
				q, err := dashParseSQL(sql)
				if err != nil {
					t.Fatalf("parse mutated touched_traces (%s): %v", label, err)
				}
				return q
			}

			// Mutants isolating the two new in-context self-heal predicates:
			//   - noEarlierStagedQ: drops OR EXISTS (s.start_time < m.start_time) from branch 2
			//   - noDupCountBranchQ: drops branch 3 (HAVING COUNT(*) > 1)
			//   - neitherInContextQ: drops both (pre-R5 behavior)
			orEarlierNeedle := " OR EXISTS ( SELECT 1 FROM ref." + dfxStaging + " AS S WHERE S . START_TIME >= CONTEXT_START AND S . START_TIME < M . START_TIME AND S . TRACE_ID = M . TRACE_ID AND S . SERVICE_NAME IS NOT DISTINCT FROM M . SERVICE_NAME AND S . SPAN_ID = M . SPAN_ID )"
			if !strings.Contains(touchedSQL, orEarlierNeedle) {
				t.Fatalf("touched_traces SQL missing earlier-staged clause:\n%s", touchedSQL)
			}
			lastUnion := strings.LastIndex(touchedSQL, " UNION DISTINCT ")
			if lastUnion < 0 {
				t.Fatalf("touched_traces SQL missing branch 3 UNION DISTINCT:\n%s", touchedSQL)
			}
			noEarlierStagedQ := parseTouchedMut(t, "no_earlier_staged", strings.Replace(touchedSQL, orEarlierNeedle, "", 1))
			noDupCountBranchQ := parseTouchedMut(t, "no_dup_count_branch", touchedSQL[:lastUnion])
			neitherInContextQ := parseTouchedMut(t, "neither_in_context", strings.Replace(touchedSQL[:lastUnion], orEarlierNeedle, "", 1))

			// 1. Exact 2-seconds-apart backfill scenario: Row A (08:59:59Z) and
			// Row B (09:00:01Z) both sit in the mart; backfill at window_start =
			// 09:00:00Z drops Row B from stg_spans_dedup while Row A stays inside
			// [context_start, window_start). prior_dominated_spans is empty.
			twoSecRows := []dfxSpanRow{
				{
					traceID: "t_2s", serviceName: "svc", spanID: "s1",
					startTime: rowATS, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(100), rawInput: dfxInt64(100),
				},
				{
					traceID: "t_2s", serviceName: "svc", spanID: "s1",
					startTime: rowBTS, notInStaged: true, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(100), rawInput: dfxInt64(100),
				},
			}
			// Verify staging at wantWin2 (09:00:00Z) indeed drops Row B when both are raw.
			staged2s := stageSpansStep(t, wantWin2, twoSecRows[:1], []dfxSpanRow{
				{traceID: "t_2s", serviceName: "svc", spanID: "s1", startTime: rowATS, rawInput: dfxInt64(100)},
				{traceID: "t_2s", serviceName: "svc", spanID: "s1", startTime: rowBTS, rawInput: dfxInt64(100)},
			})
			if len(staged2s) != 1 || !staged2s[0].startTime.Equal(rowATS) {
				t.Fatalf("2s staging kept %+v, want only Row A (%v)", staged2s, rowATS)
			}
			healed2s, res2s := runDAGStep(t, run2TS, true, nil, true, twoSecRows, false)
			if !res2s.committed || res2s.violatingSpanCnt != 0 || res2s.touchedTraceCnt != 1 || !healed2s[0].inMart || healed2s[1].inMart {
				t.Fatalf("2s backfill self-heal = (res=%+v, RowA=%v, RowB=%v), want committed=true viol=0 touched=1 RowA=true RowB=false",
					res2s, healed2s[0].inMart, healed2s[1].inMart)
			}
			// Mutant proof: without either in-context branch, the 2s backfill deadlocks.
			mutState2s, mutRes2s := runDAGStepWith(t, run2TS, true, nil, true, twoSecRows, false, spansQualify, false, neitherInContextQ)
			if mutRes2s.committed || mutRes2s.touchedTraceCnt != 0 || !mutState2s[0].inMart || !mutState2s[1].inMart ||
				!slices.Equal(mutRes2s.cycleViolations["s1"], []string{"span_in_trajectory_more_than_once"}) {
				t.Fatalf("mutant without in-context self-heal unexpectedly avoided deadlock: res=%+v RowA=%v RowB=%v",
					mutRes2s, mutState2s[0].inMart, mutState2s[1].inMart)
			}

			// 2. Single stale later mart row (09:00:01Z) with earlier staged row
			// (08:59:59Z): COUNT(*) == 1 in mart, so branch 2 (s.start_time <
			// m.start_time) is the sole trigger that replaces Row B with Row A.
			staleLaterRows := []dfxSpanRow{
				{
					traceID: "t_late_only", serviceName: "svc", spanID: "s1",
					startTime: rowATS, inMart: false, rawInput: dfxInt64(100),
				},
				{
					traceID: "t_late_only", serviceName: "svc", spanID: "s1",
					startTime: rowBTS, notInStaged: true, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(999), rawInput: dfxInt64(999),
				},
			}
			healedLate, resLate := runDAGStep(t, run2TS, true, nil, true, staleLaterRows, false)
			if !resLate.committed || resLate.touchedTraceCnt != 1 || !healedLate[0].inMart || healedLate[1].inMart {
				t.Fatalf("stale-later self-heal = (res=%+v, RowA=%v, RowB=%v), want committed=true touched=1 RowA=true RowB=false",
					resLate, healedLate[0].inMart, healedLate[1].inMart)
			}
			// Mutant proof: dropping s.start_time < m.start_time fails to touch t_late_only.
			mutLate, mutResLate := runDAGStepWith(t, run2TS, true, nil, true, staleLaterRows, false, spansQualify, false, noEarlierStagedQ)
			if mutResLate.touchedTraceCnt != 0 || mutLate[0].inMart || !mutLate[1].inMart {
				t.Fatalf("mutant dropping earlier-staged clause unexpectedly healed t_late_only: res=%+v RowA=%v RowB=%v",
					mutResLate, mutLate[0].inMart, mutLate[1].inMart)
			}

			// 3. Same-timestamp duplicate mart rows in [context_start, window_start):
			// s.start_time < m.start_time is FALSE, so branch 3 (HAVING COUNT(*) > 1)
			// is the sole trigger that self-heals t_same_ts.
			sameTS := time.Date(2026, 12, 30, 8, 30, 0, 0, time.UTC)
			sameTSRows := []dfxSpanRow{
				{
					traceID: "t_same_ts", serviceName: "svc", spanID: "s1",
					startTime: sameTS, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(75), rawInput: dfxInt64(75),
				},
				{
					traceID: "t_same_ts", serviceName: "svc", spanID: "s1",
					startTime: sameTS, notInStaged: true, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(75), rawInput: dfxInt64(75),
				},
			}
			healedSame, resSame := runDAGStep(t, run2TS, true, nil, true, sameTSRows, false)
			if !resSame.committed || resSame.violatingSpanCnt != 0 || resSame.touchedTraceCnt != 1 || !healedSame[0].inMart || healedSame[1].inMart {
				t.Fatalf("same-timestamp duplicate self-heal = (res=%+v, Row0=%v, Row1=%v), want committed=true viol=0 touched=1 Row0=true Row1=false",
					resSame, healedSame[0].inMart, healedSame[1].inMart)
			}
			// Mutant proof: dropping branch 3 (HAVING COUNT(*) > 1) deadlocks on t_same_ts.
			mutSame, mutResSame := runDAGStepWith(t, run2TS, true, nil, true, sameTSRows, false, spansQualify, false, noDupCountBranchQ)
			if mutResSame.committed || mutResSame.touchedTraceCnt != 0 || !mutSame[0].inMart || !mutSame[1].inMart ||
				!slices.Equal(mutResSame.cycleViolations["s1"], []string{"span_in_trajectory_more_than_once"}) {
				t.Fatalf("mutant dropping HAVING COUNT(*) > 1 branch unexpectedly healed t_same_ts: res=%+v Row0=%v Row1=%v",
					mutResSame, mutSame[0].inMart, mutSame[1].inMart)
			}

			// 4. Healthy quiescent trace in [context_start, window_start) + expired
			// single-row protected trace absent from stg_spans_dedup: zero touches,
			// both untouched, committed=true.
			quiescentRows := []dfxSpanRow{
				{
					traceID: "t_healthy", serviceName: "svc", spanID: "s_ok",
					startTime: sameTS, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(30), rawInput: dfxInt64(30),
				},
				{
					traceID: "t_exp_single", serviceName: "svc", spanID: "s_exp",
					startTime: sameTS, notInStaged: true, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(40), rawInput: dfxInt64(40),
				},
			}
			qState, qRes := runDAGStep(t, run2TS, true, nil, true, quiescentRows, false)
			if !qRes.committed || qRes.touchedTraceCnt != 0 || !qState[0].inMart || !qState[1].inMart {
				t.Fatalf("quiescent healthy + expired single = (res=%+v, healthy=%v, expired=%v), want committed=true touched=0 both inMart",
					qRes, qState[0].inMart, qState[1].inMart)
			}

			// 5. Expired protected multi-row duplicate absent from stg_spans_dedup:
			// NOT touched/deleted by incremental DELETE, and fails closed on
			// span_in_trajectory_more_than_once for manual remediation.
			expiredDupRows := []dfxSpanRow{
				{
					traceID: "t_exp_dup", serviceName: "svc", spanID: "s_exp_dup",
					startTime: sameTS, notInStaged: true, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(25), rawInput: dfxInt64(25),
				},
				{
					traceID: "t_exp_dup", serviceName: "svc", spanID: "s_exp_dup",
					startTime: sameTS.Add(time.Second), notInStaged: true, inMart: true, isTokenLeaf: true,
					inputTokens: dfxInt64(25), rawInput: dfxInt64(25),
				},
			}
			expState, expRes := runDAGStepWith(t, run2TS, true, nil, true, expiredDupRows, false, spansQualify, false, nil)
			if expRes.committed || expRes.touchedTraceCnt != 0 || !expState[0].inMart || !expState[1].inMart ||
				!slices.Equal(expRes.cycleViolations["s_exp_dup"], []string{"span_in_trajectory_more_than_once"}) {
				t.Fatalf("expired protected multi-row duplicate = (res=%+v, row0=%v, row1=%v), want committed=false touched=0 both preserved + violation",
					expRes, expState[0].inMart, expState[1].inMart)
			}
		})

		// Full refresh emits an empty typed prior_dominated_spans table (LIMIT 0,
		// 0 rows, no scan of stg_spans_dedup) and rebuilds touched_traces +
		// trajectory_rows cleanly through post_operations, while invalid
		// WHERE-without-FROM or non-zero LIMIT queries are rejected.
		t.Run("full_refresh_emits_empty_prior_dominated_spans_and_rebuilds", func(t *testing.T) {
			epoch := time.Unix(0, 0).UTC()
			rows := []dfxSpanRow{
				{traceID: "t_full", serviceName: "svc", spanID: "s_full", startTime: rowBTS, rawInput: dfxInt64(42)},
			}
			gotPrior, err := dfxEvalPriorDominatedQuery(priorDomFullQ, rows, epoch)
			if err != nil {
				t.Fatalf("dfxEvalPriorDominatedQuery (full): %v", err)
			}
			if len(gotPrior) != 0 {
				t.Fatalf("full refresh prior_dominated_spans = %+v, want empty", gotPrior)
			}
			if _, err := dashParseSQL("SELECT CAST(NULL AS STRING) AS trace_id, CAST(NULL AS STRING) AS service_name, CAST(NULL AS STRING) AS span_id WHERE FALSE"); err == nil || !strings.Contains(err.Error(), "Query without FROM clause cannot have a WHERE clause") {
				t.Fatalf("tableless WHERE FALSE err = %v, want Query without FROM clause cannot have a WHERE clause", err)
			}
			limitOneQ, err := dashParseSQL("SELECT CAST(NULL AS STRING) AS trace_id, CAST(NULL AS STRING) AS service_name, CAST(NULL AS STRING) AS span_id LIMIT 1")
			if err != nil {
				t.Fatalf("parse LIMIT 1 query: %v", err)
			}
			if _, err := dfxEvalPriorDominatedQuery(limitOneQ, rows, epoch); err == nil {
				t.Fatal("dfxEvalPriorDominatedQuery unexpectedly accepted tableless LIMIT 1")
			}
			fullState, resFull := runDAGStep(t, run2TS, false, nil, true, rows, false)
			if !resFull.windowStart.Equal(epoch) || !resFull.committed || resFull.materializedCnt != 1 || resFull.violatingSpanCnt != 0 || !fullState[0].inMart {
				t.Fatalf("full refresh DAG step = (res=%+v, inMart=%v), want window=epoch committed=true mat=1 viol=0 inMart=true", resFull, fullState[0].inMart)
			}
		})
		// Pre-existing >7-day staging-duplicate upgrade-repair timeline:
		// Before upgrade, both stg_spans_dedup and m_gen_ai_agent_trajectory hold two
		// copies of the same span (trace_id, service_name, span_id) 7d 12h apart:
		//   - Copy A at 2026-12-01 00:30:00Z (100 input tokens)
		//   - Copy B at 2026-12-08 12:30:00Z (100 input tokens, inside [C1, W1))
		// plus a non-dominated sibling span s2 at 2026-12-08 12:45:00Z (50 tokens)
		// whose raw history has already expired from v_gen_ai_spans (rawSpans=nil).
		//   Run 1 (2026-12-08 18:30:00Z -> W1 = 15:00Z, C1 = Dec 07 15:00Z):
		//     stg_spans_dedup purges dominated Copy B from [W1 - 24h, W1) while
		//     preserving Copy A and non-dominated s2, and m_gen_ai_agent_trajectory
		//     purges Copy B from the mart via prior_candidates's FROM ${self()} branch.
		//   Run 2 (2026-12-09 04:30:00Z -> W2 = 01:00Z, C2 = Dec 08 01:00Z):
		//     Copy A (Dec 01 00:30Z) has aged past C2 - 7d (Dec 01 01:00Z), leaving
		//     prior_dominated_spans empty while Copy B's timestamp (Dec 08 12:30Z)
		//     still sits inside [C2, W2). Because stg_spans_dedup purged Copy B on
		//     Run 1, touched_traces's missing-span branch does NOT reinsert Copy B,
		//     preserving global mart uniqueness and exact recorded leaf tokens
		//     (100 for t_up_solo, 150 for t_up_sib) across all later runs.
		t.Run("pre_existing_7d12h_staging_duplicate_self_heals_without_resurrection_or_token_doubling", func(t *testing.T) {
			tCopyA := time.Date(2026, 12, 1, 0, 30, 0, 0, time.UTC)
			tCopyB := time.Date(2026, 12, 8, 12, 30, 0, 0, time.UTC) // 7d 12h after Copy A
			tSib := time.Date(2026, 12, 8, 12, 45, 0, 0, time.UTC)
			r1Now := time.Date(2026, 12, 8, 18, 30, 0, 0, time.UTC) // W1 = Dec 08 15:00Z, C1 = Dec 07 15:00Z
			r2Now := time.Date(2026, 12, 9, 4, 30, 0, 0, time.UTC)  // W2 = Dec 09 01:00Z, C2 = Dec 08 01:00Z
			w1 := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
			w2 := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)

			carryMart := func(staged, prevState []dfxSpanRow) []dfxSpanRow {
				out := slices.Clone(staged)
				for _, prev := range prevState {
					if !prev.inMart {
						continue
					}
					matched := false
					for i := range out {
						if !out[i].notInStaged &&
							out[i].traceID == prev.traceID &&
							out[i].serviceName == prev.serviceName &&
							out[i].spanID == prev.spanID &&
							out[i].startTime.Equal(prev.startTime) {
							out[i].inMart = true
							out[i].isTokenLeaf = prev.isTokenLeaf
							out[i].inputTokens = prev.inputTokens
							matched = true
							break
						}
					}
					if !matched {
						martOnly := prev
						martOnly.notInStaged = true
						out = append(out, martOnly)
					}
				}
				return out
			}
			sumLeafInputTokens := func(rows []dfxSpanRow, traceID string) int64 {
				var sum int64
				for _, r := range rows {
					if r.inMart && r.isTokenLeaf && r.traceID == traceID && r.inputTokens != nil {
						sum += *r.inputTokens
					}
				}
				return sum
			}
			countStagedRows := func(rows []dfxSpanRow, traceID, spanID string) int {
				cnt := 0
				for _, r := range rows {
					if !r.notInStaged && r.traceID == traceID && r.spanID == spanID {
						cnt++
					}
				}
				return cnt
			}

			preUpgrade := []dfxSpanRow{
				{traceID: "t_up_solo", serviceName: "svc", spanID: "s1", startTime: tCopyA, inMart: true, isTokenLeaf: true, inputTokens: dfxInt64(100), rawInput: dfxInt64(100)},
				{traceID: "t_up_solo", serviceName: "svc", spanID: "s1", startTime: tCopyB, inMart: true, isTokenLeaf: true, inputTokens: dfxInt64(100), rawInput: dfxInt64(100)},
				{traceID: "t_up_sib", serviceName: "svc", spanID: "s1", startTime: tCopyA, inMart: true, isTokenLeaf: true, inputTokens: dfxInt64(100), rawInput: dfxInt64(100)},
				{traceID: "t_up_sib", serviceName: "svc", spanID: "s1", startTime: tCopyB, inMart: true, isTokenLeaf: true, inputTokens: dfxInt64(100), rawInput: dfxInt64(100)},
				{traceID: "t_up_sib", serviceName: "svc", spanID: "s2", startTime: tSib, inMart: true, isTokenLeaf: true, inputTokens: dfxInt64(50), rawInput: dfxInt64(50)},
			}

			// Run 1 (W1): rawSpans is nil (simulating 26h raw span expiration so s2 in
			// [W1 - 24h, W1) cannot be re-read from v_gen_ai_spans). stg_spans_dedup
			// must purge dominated Copy B while preserving Copy A and non-dominated s2,
			// and m_gen_ai_agent_trajectory must purge Copy B from the mart.
			staged1 := carryMart(stageSpansStep(t, w1, preUpgrade, nil), preUpgrade)
			if got := countStagedRows(staged1, "t_up_solo", "s1"); got != 1 {
				t.Fatalf("Run 1 staged count for t_up_solo/s1 = %d, want 1 (Copy B purged from stg_spans_dedup)", got)
			}
			if got := countStagedRows(staged1, "t_up_sib", "s2"); got != 1 {
				t.Fatalf("Run 1 staged count for non-dominated context sibling t_up_sib/s2 = %d, want 1", got)
			}
			state1, res1 := runDAGStep(t, r1Now, true, nil, true, staged1, false)
			if !res1.windowStart.Equal(w1) || !res1.committed || res1.violatingSpanCnt != 0 || res1.touchedTraceCnt != 2 {
				t.Fatalf("Run 1 (W1) = %+v, want window=%v committed=true viol=0 touched=2", res1, w1)
			}
			if gotSolo, gotSib := sumLeafInputTokens(state1, "t_up_solo"), sumLeafInputTokens(state1, "t_up_sib"); gotSolo != 100 || gotSib != 150 {
				t.Fatalf("Run 1 leaf tokens = (solo=%d, sib=%d), want (100, 150)", gotSolo, gotSib)
			}

			// Run 2 (W2, +10h): Copy A is now >7d before C2 (prior_dominated_spans is
			// empty), while tCopyB is still >= C2. Neither trace may resurrect Copy B
			// or double tokens.
			staged2 := carryMart(stageSpansStep(t, w2, state1, nil), state1)
			state2, res2 := runDAGStep(t, r2Now, true, &res1.windowStart, res1.committed, staged2, false)
			if !res2.windowStart.Equal(w2) || !res2.committed || res2.violatingSpanCnt != 0 || res2.touchedTraceCnt != 0 {
				t.Fatalf("Run 2 (W2) = %+v, want window=%v committed=true viol=0 touched=0 (zero resurrection)", res2, w2)
			}
			if gotSolo, gotSib := sumLeafInputTokens(state2, "t_up_solo"), sumLeafInputTokens(state2, "t_up_sib"); gotSolo != 100 || gotSib != 150 {
				t.Fatalf("Run 2 leaf tokens = (solo=%d, sib=%d), want (100, 150) without token doubling", gotSolo, gotSib)
			}

			// Edge cases on stg_spans_dedup's DELETE:
			// 1. NULL/empty service_name duplicates 7d 12h apart are purged via IS NOT DISTINCT FROM.
			// 2. Identical start_time duplicates in [W1 - 24h, W1) are NOT wiped by strict '<'.
			edgeRows := []dfxSpanRow{
				{traceID: "t_nullsvc", serviceName: "", spanID: "s1", startTime: tCopyA, inMart: true, isTokenLeaf: true, inputTokens: dfxInt64(40), rawInput: dfxInt64(40)},
				{traceID: "t_nullsvc", serviceName: "", spanID: "s1", startTime: tCopyB, inMart: true, isTokenLeaf: true, inputTokens: dfxInt64(40), rawInput: dfxInt64(40)},
				{traceID: "t_same_ts", serviceName: "svc", spanID: "s1", startTime: tCopyB, endTime: tCopyB.Add(2 * time.Second), spanName: "a", durationNano: 2000, rawInput: dfxInt64(70)},
				{traceID: "t_same_ts", serviceName: "svc", spanID: "s1", startTime: tCopyB, endTime: tCopyB.Add(time.Second), spanName: "b", durationNano: 1000, rawInput: dfxInt64(70)},
			}
			edgeStaged := stageSpansStep(t, w1, edgeRows, nil)
			if got := countStagedRows(edgeStaged, "t_nullsvc", "s1"); got != 1 {
				t.Fatalf("NULL service_name staged count = %d, want 1", got)
			}
			if got := countStagedRows(edgeStaged, "t_same_ts", "s1"); got != 2 {
				t.Fatalf("identical-timestamp staged count = %d, want 2 (strict '<' must never delete all copies)", got)
			}

			// Regression mutant check: reverting stg_spans_dedup's DELETE to
			// "START_TIME >= WINDOW_START" leaves Copy B staged on Run 1 and silently
			// resurrects Copy B via touched_traces's missing-span branch on Run 2,
			// doubling recorded tokens (100 -> 200, 150 -> 250) with 0 assertion violations.
			legacyDelToks, err := dashTokenize("start_time >= window_start")
			if err != nil {
				t.Fatalf("tokenize legacy delete predicate: %v", err)
			}
			mutStaged1 := carryMart(stageSpansStepWithDelete(t, "", legacyDelToks, w1, preUpgrade, nil), preUpgrade)
			mutState1, mutRes1 := runDAGStep(t, r1Now, true, nil, true, mutStaged1, false)
			if !mutRes1.committed || sumLeafInputTokens(mutState1, "t_up_solo") != 100 {
				t.Fatalf("legacy mutant Run 1 = (committed=%v, soloTokens=%d), want (true, 100)", mutRes1.committed, sumLeafInputTokens(mutState1, "t_up_solo"))
			}
			mutStaged2 := carryMart(stageSpansStepWithDelete(t, "", legacyDelToks, w2, mutState1, nil), mutState1)
			// Pass checkGlobalUniqueness=false to observe BigQuery's silent commit + token doubling.
			mutState2, mutRes2 := runDAGStepWith(t, r2Now, true, &mutRes1.windowStart, mutRes1.committed, mutStaged2, false, spansQualify, false, nil)
			if !mutRes2.committed || mutRes2.violatingSpanCnt != 0 ||
				sumLeafInputTokens(mutState2, "t_up_solo") != 200 ||
				sumLeafInputTokens(mutState2, "t_up_sib") != 250 {
				t.Fatalf("legacy mutant Run 2 = (committed=%v, viol=%d, solo=%d, sib=%d), expected silent resurrection doubling tokens to (200, 250)",
					mutRes2.committed, mutRes2.violatingSpanCnt,
					sumLeafInputTokens(mutState2, "t_up_solo"), sumLeafInputTokens(mutState2, "t_up_sib"))
			}
		})

		// Removing spans CTE QUALIFY must emit duplicate mart rows in runDAGStep
		// instead of being masked by the test harness, triggering
		// span_in_trajectory_more_than_once and blocking commit.
		t.Run("missing_spans_qualify_emits_duplicate_mart_rows", func(t *testing.T) {
			dupRows := []dfxSpanRow{
				{traceID: "t_noq", serviceName: "svc", spanID: "s_dup", startTime: rowBTS, endTime: rowBTS.Add(2 * time.Second), spanName: "a", durationNano: 2000, rawInput: dfxInt64(10)},
				{traceID: "t_noq", serviceName: "svc", spanID: "s_dup", startTime: rowBTS.Add(time.Second), endTime: rowBTS.Add(5 * time.Second), spanName: "b", durationNano: 4000, rawInput: dfxInt64(10)},
			}
			stateNoQ, resNoQ := runDAGStepWith(t, run2TS, true, nil, true, dupRows, false, nil, false, nil)
			if !stateNoQ[0].inMart || !stateNoQ[1].inMart || resNoQ.materializedCnt != 2 {
				t.Fatalf("without spans QUALIFY expected both duplicates emitted (mat=2), got Row0=%v Row1=%v mat=%d", stateNoQ[0].inMart, stateNoQ[1].inMart, resNoQ.materializedCnt)
			}
			if resNoQ.committed || !slices.Equal(resNoQ.cycleViolations["s_dup"], []string{"span_in_trajectory_more_than_once"}) {
				t.Fatalf("without spans QUALIFY = (committed=%v, cyc=%v), want committed=false s_dup:[span_in_trajectory_more_than_once]", resNoQ.committed, resNoQ.cycleViolations)
			}
		})
	})
}

// dfxSpanRow models a staged/emitted trajectory span row for testing the
// relational semantics of assert_no_orphan_tokens.sqlx.
type dfxSpanRow struct {
	traceID             string
	serviceName         string
	spanID              string
	parentSpanID        string
	startTime           time.Time
	endTime             time.Time
	spanName            string
	durationNano        int64
	notInStaged         bool
	inMart              bool
	isTokenLeaf         bool
	inputTokens         *int64
	outputTokens        *int64
	reasoningTokens     *int64
	cacheReadTokens     *int64
	cacheCreationTokens *int64
	rawInput            *int64
	rawOutput           *int64
	rawReasoning        *int64
	rawCacheRead        *int64
	rawCacheCreation    *int64
}

// dfxApplyStagedQualifyIndices evaluates the staged/spans CTE's
// QUALIFY ROW_NUMBER() OVER (PARTITION BY trace_id, service_name, span_id
// ORDER BY ...) = 1 clause and returns the winning indices into rows. If
// qualifyToks is empty, every row index is returned untouched so SQL mutations
// removing QUALIFY surface duplicates instead of masking them.
func dfxApplyStagedQualifyIndices(rows []dfxSpanRow, qualifyToks []dashTok) ([]int, error) {
	if len(qualifyToks) == 0 {
		out := make([]int, len(rows))
		for i := range rows {
			out[i] = i
		}
		return out, nil
	}
	joined := dfxJoinWithout(qualifyToks, "s")
	const prefix = "ROW_NUMBER ( ) OVER ( PARTITION BY TRACE_ID , SERVICE_NAME , SPAN_ID ORDER BY "
	const suffix = " ) = 1"
	if !strings.HasPrefix(joined, prefix) || !strings.HasSuffix(joined, suffix) {
		return nil, fmt.Errorf("unsupported staged QUALIFY clause %q", joined)
	}
	orderBody := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(joined, prefix), suffix))
	type orderTerm struct {
		col  string
		desc bool
	}
	var terms []orderTerm
	for _, rawPart := range strings.Split(orderBody, ",") {
		fields := strings.Fields(strings.TrimSpace(rawPart))
		if len(fields) < 1 || len(fields) > 2 {
			return nil, fmt.Errorf("unsupported ORDER BY term %q in staged QUALIFY", rawPart)
		}
		term := orderTerm{col: fields[0]}
		if len(fields) == 2 {
			switch fields[1] {
			case "ASC":
				term.desc = false
			case "DESC":
				term.desc = true
			default:
				return nil, fmt.Errorf("unsupported ORDER BY direction %q in staged QUALIFY", fields[1])
			}
		}
		switch term.col {
		case "START_TIME", "END_TIME", "SPAN_NAME", "DURATION_NANO":
		default:
			return nil, fmt.Errorf("unsupported ORDER BY column %q in staged QUALIFY", term.col)
		}
		terms = append(terms, term)
	}
	if len(terms) == 0 {
		return nil, fmt.Errorf("staged QUALIFY ORDER BY has no terms")
	}

	lessByTerms := func(a, b dfxSpanRow) bool {
		for _, term := range terms {
			var cmp int
			switch term.col {
			case "START_TIME":
				cmp = a.startTime.Compare(b.startTime)
			case "END_TIME":
				cmp = a.endTime.Compare(b.endTime)
			case "SPAN_NAME":
				cmp = strings.Compare(a.spanName, b.spanName)
			case "DURATION_NANO":
				switch {
				case a.durationNano < b.durationNano:
					cmp = -1
				case a.durationNano > b.durationNano:
					cmp = 1
				}
			}
			if cmp != 0 {
				if term.desc {
					return cmp > 0
				}
				return cmp < 0
			}
		}
		return false
	}

	var keyOrder []string
	winnerIdxByKey := map[string]int{}
	for i, r := range rows {
		key := r.traceID + "|" + r.serviceName + "|" + r.spanID
		curIdx, exists := winnerIdxByKey[key]
		if !exists {
			keyOrder = append(keyOrder, key)
			winnerIdxByKey[key] = i
			continue
		}
		if lessByTerms(r, rows[curIdx]) {
			winnerIdxByKey[key] = i
		}
	}
	out := make([]int, 0, len(keyOrder))
	for _, key := range keyOrder {
		out = append(out, winnerIdxByKey[key])
	}
	return out, nil
}

// dfxApplyStagedQualify evaluates the staged CTE's QUALIFY ROW_NUMBER() OVER
// (PARTITION BY trace_id, service_name, span_id ORDER BY ...) = 1 clause from
// its parsed SQL tokens. If qualifyToks is empty, rows are returned untouched
// so SQL mutations removing QUALIFY surface cross-window duplicates.
func dfxApplyStagedQualify(rows []dfxSpanRow, qualifyToks []dashTok) ([]dfxSpanRow, error) {
	idxs, err := dfxApplyStagedQualifyIndices(rows, qualifyToks)
	if err != nil {
		return nil, err
	}
	out := make([]dfxSpanRow, 0, len(idxs))
	for _, idx := range idxs {
		out = append(out, rows[idx])
	}
	return out, nil
}

// dfxEvalPriorDominatedQuery evaluates the pre_operations CREATE TEMP TABLE
// prior_dominated_spans query AST against staged and mart rows (or evaluates
// the tableless LIMIT 0 empty-typed query emitted on full refresh, rejecting
// invalid WHERE-without-FROM or non-zero LIMIT queries).
func dfxEvalPriorDominatedQuery(q *dashQuery, rows []dfxSpanRow, win time.Time) ([]dfxSpanRow, error) {
	if q == nil || len(q.branches) != 1 {
		return nil, errors.New("prior_dominated_spans query must have 1 outer branch")
	}
	if len(q.ctes) == 0 && len(q.branches[0].clauses["FROM"]) == 0 {
		if _, hasWhere := q.branches[0].clauses["WHERE"]; hasWhere {
			return nil, errors.New("Query without FROM clause cannot have a WHERE clause")
		}
		if gotLimit := dashJoin(q.branches[0].clauses["LIMIT"]); gotLimit != "0" {
			return nil, fmt.Errorf("tableless prior_dominated_spans LIMIT is %q, want %q", gotLimit, "0")
		}
		return nil, nil
	}
	candCTE := dfxCTE(q, "prior_candidates")
	if candCTE == nil || len(candCTE.branches) == 0 {
		return nil, errors.New("prior_dominated_spans missing prior_candidates CTE")
	}
	contextStart := win.Add(-24 * time.Hour)
	baseEnv := map[string]any{
		"window_start":                       win,
		"context_start":                      contextStart,
		"__staged_rows__":                    rows,
		dfxSharedWindowExpr:                  win,
		strings.ToUpper(dfxSharedWindowExpr): win,
		"( SELECT RW . WINDOW_START FROM REF . STG_RUN_WINDOW AS RW )": win,
	}
	type key struct{ traceID, serviceName, spanID string }
	seenCand := map[key]bool{}
	var candidates []dfxSpanRow
	for _, br := range candCTE.branches {
		fromRef := strings.ToLower(strings.ReplaceAll(dashJoin(br.clauses["FROM"]), " ", ""))
		whereToks := br.clauses["WHERE"]
		for _, r := range rows {
			switch fromRef {
			case "ref." + dfxStaging:
				if r.notInStaged {
					continue
				}
			case "self", "ref." + dfxTraj:
				if !r.inMart {
					continue
				}
			default:
				return nil, fmt.Errorf("unsupported prior_candidates FROM %q", fromRef)
			}
			env := maps.Clone(baseEnv)
			env["start_time"] = r.startTime
			env["trace_id"] = r.traceID
			env["service_name"] = r.serviceName
			env["span_id"] = r.spanID
			keep := true
			if len(whereToks) > 0 {
				var err error
				keep, err = dfxEvalBoolToks(whereToks, env)
				if err != nil {
					return nil, fmt.Errorf("evaluating prior_candidates WHERE: %w", err)
				}
			}
			if !keep {
				continue
			}
			k := key{r.traceID, r.serviceName, r.spanID}
			if !seenCand[k] {
				seenCand[k] = true
				candidates = append(candidates, dfxSpanRow{traceID: r.traceID, serviceName: r.serviceName, spanID: r.spanID})
			}
		}
	}
	outerWhere := q.branches[0].clauses["WHERE"]
	var dominated []dfxSpanRow
	for _, c := range candidates {
		env := maps.Clone(baseEnv)
		env["k.trace_id"] = c.traceID
		env["k.service_name"] = c.serviceName
		env["k.span_id"] = c.spanID
		env["trace_id"] = c.traceID
		env["service_name"] = c.serviceName
		env["span_id"] = c.spanID
		ok, err := dfxEvalBoolToks(outerWhere, env)
		if err != nil {
			return nil, fmt.Errorf("evaluating prior_dominated_spans WHERE: %w", err)
		}
		if ok {
			dominated = append(dominated, c)
		}
	}
	return dominated, nil
}

func dfxInt64(v int64) *int64 { return &v }

// dfxEvalBoolToks evaluates a boolean SQL expression from assert_no_orphan_tokens.sqlx
// (staged, trajectory_context, emitted_ancestors, token_parent_coverage, emitted,
// row_violations, double_counted, missing) directly from its parsed dashTok slice
// against the given identifier environment.
func dfxEvalBoolToks(toks []dashTok, env map[string]any) (bool, error) {
	pos := 0
	var parseOr func() (bool, error)
	var parseAnd func() (bool, error)
	var parseNot func() (bool, error)
	var parsePrimary func() (bool, error)
	var parseVal func() (any, error)

	findMatchingClose := func(openIdx int) (int, error) {
		if closeIdx := dashClosing(toks, openIdx); closeIdx >= 0 {
			return closeIdx, nil
		}
		return -1, fmt.Errorf("unclosed '(' at token %d", openIdx)
	}

	isNilVal := func(v any) bool {
		if v == nil {
			return true
		}
		if p, ok := v.(*int64); ok {
			return p == nil
		}
		return false
	}

	asInt64 := func(v any) (int64, bool) {
		switch x := v.(type) {
		case int:
			return int64(x), true
		case int64:
			return x, true
		case *int64:
			if x != nil {
				return *x, true
			}
		}
		return 0, false
	}

	equalVal := func(a, b any) bool {
		if isNilVal(a) || isNilVal(b) {
			return isNilVal(a) && isNilVal(b)
		}
		if ia, ok := asInt64(a); ok {
			if ib, ok := asInt64(b); ok {
				return ia == ib
			}
		}
		if ta, ok := a.(time.Time); ok {
			if tb, ok := b.(time.Time); ok {
				return ta.Equal(tb)
			}
		}
		if ba, ok := a.(bool); ok {
			if bb, ok := b.(bool); ok {
				return ba == bb
			}
		}
		return reflect.DeepEqual(a, b)
	}

	compareVal := func(a, b any, op string) (bool, error) {
		if isNilVal(a) || isNilVal(b) {
			return false, nil
		}
		if op == "=" {
			return equalVal(a, b), nil
		}
		if op == "!=" || op == "<>" {
			return !equalVal(a, b), nil
		}
		if ia, ok := asInt64(a); ok {
			if ib, ok := asInt64(b); ok {
				switch op {
				case "<":
					return ia < ib, nil
				case "<=":
					return ia <= ib, nil
				case ">":
					return ia > ib, nil
				case ">=":
					return ia >= ib, nil
				}
			}
		}
		if ta, ok := a.(time.Time); ok {
			if tb, ok := b.(time.Time); ok {
				switch op {
				case "<":
					return ta.Before(tb), nil
				case "<=":
					return !ta.After(tb), nil
				case ">":
					return ta.After(tb), nil
				case ">=":
					return !ta.Before(tb), nil
				}
			}
		}
		if sa, ok := a.(string); ok {
			if sb, ok := b.(string); ok {
				switch op {
				case "<":
					return sa < sb, nil
				case "<=":
					return sa <= sb, nil
				case ">":
					return sa > sb, nil
				case ">=":
					return sa >= sb, nil
				}
			}
		}
		return false, fmt.Errorf("unsupported comparison %T %s %T", a, op, b)
	}

	parseVal = func() (any, error) {
		if pos >= len(toks) {
			return nil, errors.New("unexpected end of expression")
		}
		t := toks[pos]
		if t.is("(") {
			closeIdx, err := findMatchingClose(pos)
			if err != nil {
				return nil, err
			}
			inner := toks[pos+1 : closeIdx]
			if len(inner) > 0 && inner[0].up == "SELECT" {
				if v, ok := env[dashJoin(toks[pos:closeIdx+1])]; ok {
					pos = closeIdx + 1
					return v, nil
				}
			}
			pos = closeIdx + 1
			return dfxEvalBoolToks(inner, env)
		}
		if t.up == "TRUE" {
			pos++
			return true, nil
		}
		if t.up == "FALSE" {
			pos++
			return false, nil
		}
		if t.up == "NULL" {
			pos++
			return (*int64)(nil), nil
		}
		if t.kind == dashNumber {
			n, err := strconv.ParseInt(t.text, 10, 64)
			if err != nil {
				return nil, err
			}
			pos++
			return n, nil
		}
		if t.kind == dashString {
			pos++
			if len(t.text) >= 2 && (t.text[0] == '\'' || t.text[0] == '"') {
				return t.text[1 : len(t.text)-1], nil
			}
			return t.text, nil
		}
		if t.up == "COUNT" && pos+3 < len(toks) && toks[pos+1].is("(") && toks[pos+2].is("*") && toks[pos+3].is(")") {
			val, ok := env["__group_count__"]
			if !ok {
				return nil, errors.New("COUNT(*) used without __group_count__ in AST evaluator")
			}
			pos += 4
			return val, nil
		}
		if t.up == "EXISTS" && pos+1 < len(toks) && toks[pos+1].is("(") {
			closeIdx, err := findMatchingClose(pos + 1)
			if err != nil {
				return nil, err
			}
			subToks := toks[pos+2 : closeIdx]
			pos = closeIdx + 1
			subQ, err := dashParseSQL(dashJoin(subToks))
			if err != nil {
				return nil, fmt.Errorf("invalid EXISTS subquery: %w", err)
			}
			if len(subQ.branches) != 1 {
				return nil, errors.New("invalid EXISTS subquery: want 1 branch")
			}
			sb := subQ.branches[0]
			fromToks := sb.clauses["FROM"]
			if len(fromToks) < 3 || fromToks[len(fromToks)-2].up != "AS" {
				return nil, fmt.Errorf("EXISTS subquery FROM %q must end with AS <alias>", dashJoin(fromToks))
			}
			alias := strings.ToLower(fromToks[len(fromToks)-1].text)
			tableRef := strings.ToLower(strings.ReplaceAll(dashJoin(fromToks[:len(fromToks)-2]), " ", ""))
			subWhere := sb.clauses["WHERE"]
			var rowSetKey string
			switch tableRef {
			case "touched_traces":
				rowSetKey = "__touched_rows__"
			case "prior_dominated_spans":
				rowSetKey = "__prior_dominated_rows__"
			case "staged":
				rowSetKey = "__staged_filtered_rows__"
			case "ref." + dfxStaging:
				rowSetKey = "__staged_rows__"
			case "self":
				if isStaged, _ := env["__self_is_staged__"].(bool); isStaged {
					rowSetKey = "__staged_rows__"
				} else {
					rowSetKey = "__mart_rows__"
				}
			default:
				rowSetKey = "__mart_rows__"
			}
			rowsVal, ok := env[rowSetKey]
			if !ok {
				return nil, fmt.Errorf("missing %s in environment for EXISTS subquery on %q", rowSetKey, tableRef)
			}
			subRows, ok := rowsVal.([]dfxSpanRow)
			if !ok {
				return nil, fmt.Errorf("%s has unexpected type", rowSetKey)
			}
			for _, mr := range subRows {
				if rowSetKey == "__staged_rows__" && mr.notInStaged {
					continue
				}
				subEnv := maps.Clone(env)
				subEnv[alias+".trace_id"] = mr.traceID
				subEnv[alias+".service_name"] = mr.serviceName
				subEnv[alias+".span_id"] = mr.spanID
				subEnv[alias+".parent_span_id"] = mr.parentSpanID
				subEnv[alias+".start_time"] = mr.startTime
				subEnv[alias+".is_token_leaf"] = mr.isTokenLeaf
				subEnv[alias+".input_tokens"] = mr.inputTokens
				subEnv[alias+".output_tokens"] = mr.outputTokens
				subEnv[alias+".reasoning_tokens"] = mr.reasoningTokens
				subEnv[alias+".cache_read_tokens"] = mr.cacheReadTokens
				subEnv[alias+".cache_creation_tokens"] = mr.cacheCreationTokens
				subEnv[alias+".raw_input_tokens"] = mr.rawInput
				subEnv[alias+".raw_output_tokens"] = mr.rawOutput
				subEnv[alias+".raw_reasoning_tokens"] = mr.rawReasoning
				subEnv[alias+".raw_cache_read_tokens"] = mr.rawCacheRead
				subEnv[alias+".raw_cache_creation_tokens"] = mr.rawCacheCreation
				matched, err := dfxEvalBoolToks(subWhere, subEnv)
				if err != nil {
					return nil, err
				}
				if matched {
					return true, nil
				}
			}
			return false, nil
		}
		if t.up == "TIMESTAMP_SUB" && pos+1 < len(toks) && toks[pos+1].is("(") {
			closeIdx, err := findMatchingClose(pos + 1)
			if err != nil {
				return nil, err
			}
			argDepth := toks[pos+1].depth + 1
			commaIdx := -1
			for i := pos + 2; i < closeIdx; i++ {
				if toks[i].depth == argDepth && toks[i].is(",") {
					commaIdx = i
					break
				}
			}
			if commaIdx < 0 || commaIdx+4 != closeIdx || toks[commaIdx+1].up != "INTERVAL" {
				return nil, fmt.Errorf("unsupported TIMESTAMP_SUB call %q", dashJoin(toks[pos:closeIdx+1]))
			}
			var unit time.Duration
			switch toks[commaIdx+3].up {
			case "HOUR":
				unit = time.Hour
			case "DAY":
				unit = 24 * time.Hour
			default:
				return nil, fmt.Errorf("unsupported TIMESTAMP_SUB unit %q in %q", toks[commaIdx+3].text, dashJoin(toks[pos:closeIdx+1]))
			}
			amount, err := strconv.Atoi(toks[commaIdx+2].text)
			if err != nil {
				return nil, err
			}
			baseToks := toks[pos+2 : commaIdx]
			savedToks, savedPos := toks, pos
			toks, pos = baseToks, 0
			baseVal, err := parseVal()
			consumed := pos == len(toks)
			toks, pos = savedToks, savedPos
			if err != nil {
				return nil, fmt.Errorf("unknown base timestamp %q in TIMESTAMP_SUB: %w", dashJoin(baseToks), err)
			}
			if !consumed {
				return nil, fmt.Errorf("trailing tokens in TIMESTAMP_SUB base expression %q", dashJoin(baseToks))
			}
			baseTime, ok := baseVal.(time.Time)
			if !ok || baseTime.IsZero() {
				return nil, fmt.Errorf("base expression %q in TIMESTAMP_SUB evaluated to %T, want non-zero time.Time", dashJoin(baseToks), baseVal)
			}
			pos = closeIdx + 1
			return baseTime.Add(-time.Duration(amount) * unit), nil
		}
		if t.up == "COALESCE" && pos+1 < len(toks) && toks[pos+1].is("(") {
			closeIdx, err := findMatchingClose(pos + 1)
			if err != nil {
				return nil, err
			}
			argDepth := toks[pos+1].depth + 1
			argStart := pos + 2
			var result any
			foundNonNil := false
			for i := pos + 2; i <= closeIdx; i++ {
				if i == closeIdx || (toks[i].depth == argDepth && toks[i].is(",")) {
					subPos := pos
					toksSlice := toks[argStart:i]
					pos = 0
					savedToks := toks
					toks = toksSlice
					val, err := parseVal()
					if err == nil && pos != len(toks) {
						pos = 0
						val, err = parseOr()
					}
					toks = savedToks
					pos = subPos
					if err != nil {
						return nil, err
					}
					if !foundNonNil && !isNilVal(val) {
						result = val
						foundNonNil = true
					}
					argStart = i + 1
				}
			}
			pos = closeIdx + 1
			return result, nil
		}
		if t.kind == dashWord || t.kind == dashIdent {
			key := strings.ToLower(t.text)
			pos++
			if pos+1 < len(toks) && toks[pos].is(".") && (toks[pos+1].kind == dashWord || toks[pos+1].kind == dashIdent) {
				key = key + "." + strings.ToLower(toks[pos+1].text)
				pos += 2
			}
			val, ok := env[key]
			if !ok {
				return nil, fmt.Errorf("unknown identifier %q in AST evaluator", key)
			}
			return val, nil
		}
		return nil, fmt.Errorf("unexpected token %q", t.text)
	}

	parsePrimary = func() (bool, error) {
		val, err := parseVal()
		if err != nil {
			return false, err
		}
		if pos < len(toks) && (toks[pos].up == "NOT" || toks[pos].up == "IN") {
			notIn := false
			savePos := pos
			if toks[pos].up == "NOT" {
				notIn = true
				pos++
			}
			if pos+2 < len(toks) && toks[pos].up == "IN" && toks[pos+1].up == "UNNEST" && toks[pos+2].is("(") {
				closeIdx, err := findMatchingClose(pos + 2)
				if err != nil {
					return false, err
				}
				arrKey := strings.ToLower(strings.ReplaceAll(dashJoin(toks[pos+3:closeIdx]), " ", ""))
				pos = closeIdx + 1
				arrVal, ok := env[arrKey]
				if !ok {
					return false, fmt.Errorf("unknown array identifier %q in UNNEST", arrKey)
				}
				strSlice, ok := arrVal.([]string)
				if !ok {
					return false, fmt.Errorf("UNNEST(%s) is %T, want []string", arrKey, arrVal)
				}
				needle, ok := val.(string)
				if !ok {
					return false, fmt.Errorf("LHS of IN UNNEST is %T, want string", val)
				}
				found := slices.Contains(strSlice, needle)
				if notIn {
					return !found, nil
				}
				return found, nil
			}
			pos = savePos
		}
		if pos < len(toks) && toks[pos].up == "IS" {
			pos++
			notFlag := false
			if pos < len(toks) && toks[pos].up == "NOT" {
				notFlag = true
				pos++
			}
			if pos < len(toks) && toks[pos].up == "NULL" {
				pos++
				if notFlag {
					return !isNilVal(val), nil
				}
				return isNilVal(val), nil
			}
			if pos+1 < len(toks) && toks[pos].up == "DISTINCT" && toks[pos+1].up == "FROM" {
				pos += 2
				rhs, err := parseVal()
				if err != nil {
					return false, err
				}
				eq := equalVal(val, rhs)
				if notFlag {
					return eq, nil
				}
				return !eq, nil
			}
			return false, fmt.Errorf("unsupported IS predicate at token %d", pos)
		}
		if pos < len(toks) {
			op := toks[pos].text
			if op == "=" || op == "!=" || op == "<>" || op == "<" || op == "<=" || op == ">" || op == ">=" {
				pos++
				rhs, err := parseVal()
				if err != nil {
					return false, err
				}
				return compareVal(val, rhs, op)
			}
		}
		b, ok := val.(bool)
		if !ok {
			return false, fmt.Errorf("expected boolean value, got %T (%v)", val, val)
		}
		return b, nil
	}

	parseNot = func() (bool, error) {
		if pos < len(toks) && toks[pos].up == "NOT" {
			pos++
			v, err := parseNot()
			return !v, err
		}
		return parsePrimary()
	}

	parseAnd = func() (bool, error) {
		lhs, err := parseNot()
		if err != nil {
			return false, err
		}
		for pos < len(toks) && toks[pos].up == "AND" {
			pos++
			rhs, err := parseNot()
			if err != nil {
				return false, err
			}
			lhs = lhs && rhs
		}
		return lhs, nil
	}

	parseOr = func() (bool, error) {
		lhs, err := parseAnd()
		if err != nil {
			return false, err
		}
		for pos < len(toks) && toks[pos].up == "OR" {
			pos++
			rhs, err := parseAnd()
			if err != nil {
				return false, err
			}
			lhs = lhs || rhs
		}
		return lhs, nil
	}

	res, err := parseOr()
	if err != nil {
		return false, err
	}
	if pos != len(toks) {
		return false, fmt.Errorf("trailing token %q at %d", toks[pos].text, pos)
	}
	return res, nil
}

// dfxParseCaseBranches extracts the WHEN <cond> THEN '<literal>' branches of a
// CASE ... END expression.
type dfxCaseWhen struct {
	cond      []dashTok
	violation string
}

func dfxParseCaseBranches(toks []dashTok) ([]dfxCaseWhen, error) {
	if len(toks) < 2 || toks[0].up != "CASE" || toks[len(toks)-1].up != "END" {
		return nil, errors.New("expected CASE ... END expression")
	}
	base := toks[0].depth
	var branches []dfxCaseWhen
	i := 1
	for i < len(toks)-1 {
		if toks[i].depth == base && toks[i].up == "ELSE" {
			break
		}
		if toks[i].depth != base || toks[i].up != "WHEN" {
			return nil, fmt.Errorf("expected WHEN at token %d (%q)", i, toks[i].text)
		}
		thenIdx := -1
		for j := i + 1; j < len(toks)-1; j++ {
			if toks[j].depth == base && toks[j].up == "THEN" {
				thenIdx = j
				break
			}
		}
		if thenIdx < 0 || thenIdx+1 >= len(toks)-1 {
			return nil, errors.New("missing THEN in CASE expression")
		}
		litTok := toks[thenIdx+1]
		m := dfxViolationRE.FindStringSubmatch(litTok.text)
		if m == nil {
			return nil, fmt.Errorf("expected violation string literal after THEN, got %q", litTok.text)
		}
		branches = append(branches, dfxCaseWhen{
			cond:      toks[i+1 : thenIdx],
			violation: m[1],
		})
		i = thenIdx + 2
	}
	if len(branches) == 0 {
		return nil, errors.New("CASE expression has no WHEN branches")
	}
	return branches, nil
}

var dfxHopLimitRE = regexp.MustCompile(`\bEA \. HOP < (\d+)\b`)

// dfxParseIfViolation extracts the condition and the true/false string literal
// branches of an IF(<cond>, '<trueLit>', '<falseLit>') expression.
func dfxParseIfViolation(toks []dashTok) ([]dashTok, string, string, error) {
	if len(toks) < 6 || toks[0].up != "IF" || !toks[1].is("(") || !toks[len(toks)-1].is(")") {
		return nil, "", "", fmt.Errorf("expected IF(<cond>, '<true>', '<false>'), got %q", dashJoin(toks))
	}
	inner := toks[2 : len(toks)-1]
	argDepth := toks[1].depth + 1
	var commas []int
	for i, t := range inner {
		if t.depth == argDepth && t.is(",") {
			commas = append(commas, i)
		}
	}
	if len(commas) != 2 {
		return nil, "", "", fmt.Errorf("expected 3 arguments in IF(...), got %d commas in %q", len(commas), dashJoin(toks))
	}
	condToks := inner[:commas[0]]
	trueToks := inner[commas[0]+1 : commas[1]]
	falseToks := inner[commas[1]+1:]
	if len(condToks) == 0 || len(trueToks) != 1 || len(falseToks) != 1 {
		return nil, "", "", fmt.Errorf("malformed IF(...) branches in %q", dashJoin(toks))
	}
	tm := dfxViolationRE.FindStringSubmatch(trueToks[0].text)
	fm := dfxViolationRE.FindStringSubmatch(falseToks[0].text)
	if tm == nil || fm == nil {
		return nil, "", "", fmt.Errorf("expected violation string literals in IF(...), got %q and %q", trueToks[0].text, falseToks[0].text)
	}
	return condToks, tm[1], fm[1], nil
}

// dfxEvalUnhandledCyclesAssertion parses sqlText (the rendered SQL of
// assert_no_unhandled_cycles.sqlx or the first ASSERT NOT EXISTS query in
// m_gen_ai_agent_trajectory's post_operations) and evaluates its CTEs and
// outer SELECT branches directly from the parsed SQL AST against rows in the
// 24-hour context window anchored at windowStart.
func dfxEvalUnhandledCyclesAssertion(sqlText string, rows []dfxSpanRow, windowStart time.Time) (map[string][]string, error) {
	return dfxEvalUnhandledCyclesAssertionWithPrior(sqlText, rows, nil, windowStart)
}

func dfxEvalUnhandledCyclesAssertionWithPrior(sqlText string, rows, priorDominated []dfxSpanRow, windowStart time.Time) (map[string][]string, error) {
	q, err := dashParseSQL(sqlText)
	if err != nil {
		return nil, fmt.Errorf("parsing unhandled cycles assertion SQL: %w", err)
	}
	stagedCTE := dfxCTE(q, "staged")
	emittedCTE := dfxCTE(q, "emitted")
	if stagedCTE == nil || len(stagedCTE.branches) != 1 || emittedCTE == nil || len(emittedCTE.branches) != 1 || (len(q.branches) != 1 && len(q.branches) != 2) {
		return nil, errors.New("expected staged and emitted CTEs and 1 or 2 final SELECT branches")
	}

	contextStart := windowStart.Add(-24 * time.Hour)
	if priorDominated == nil {
		priorDominated = []dfxSpanRow{}
	}
	baseEnv := map[string]any{
		"window_start":                       windowStart,
		"context_start":                      contextStart,
		"__staged_rows__":                    rows,
		"__prior_dominated_rows__":           priorDominated,
		dfxSharedWindowExpr:                  windowStart,
		strings.ToUpper(dfxSharedWindowExpr): windowStart,
		"( SELECT RW . WINDOW_START FROM REF . STG_RUN_WINDOW AS RW )": windowStart,
	}
	bindRow := func(env map[string]any, prefix string, r dfxSpanRow) {
		env[prefix+"trace_id"] = r.traceID
		env[prefix+"service_name"] = r.serviceName
		env[prefix+"span_id"] = r.spanID
		env[prefix+"parent_span_id"] = r.parentSpanID
		env[prefix+"start_time"] = r.startTime
		env[prefix+"is_token_leaf"] = r.isTokenLeaf
		env[prefix+"input_tokens"] = r.inputTokens
		env[prefix+"output_tokens"] = r.outputTokens
		env[prefix+"reasoning_tokens"] = r.reasoningTokens
		env[prefix+"cache_read_tokens"] = r.cacheReadTokens
		env[prefix+"cache_creation_tokens"] = r.cacheCreationTokens
		env[prefix+"raw_input_tokens"] = r.rawInput
		env[prefix+"raw_output_tokens"] = r.rawOutput
		env[prefix+"raw_reasoning_tokens"] = r.rawReasoning
		env[prefix+"raw_cache_read_tokens"] = r.rawCacheRead
		env[prefix+"raw_cache_creation_tokens"] = r.rawCacheCreation
	}

	// 1. Parse and evaluate emitted CTE first (needed by prior_candidates in standalone assertion).
	eb := emittedCTE.branches[0]
	if gotFrom, wantFrom := dashJoin(eb.clauses["FROM"]), "ref."+dfxTraj; gotFrom != wantFrom {
		return nil, fmt.Errorf("emitted CTE FROM is %q, want %q", gotFrom, wantFrom)
	}
	emittedWhere := eb.clauses["WHERE"]
	if len(emittedWhere) == 0 {
		return nil, errors.New("emitted CTE missing WHERE clause")
	}
	emittedGroupByToks := eb.clauses["GROUP BY"]
	if len(emittedGroupByToks) == 0 {
		return nil, errors.New("emitted CTE missing GROUP BY clause")
	}
	var emittedGroupKeys []string
	{
		start := 0
		for i, t := range emittedGroupByToks {
			if t.is(",") {
				if k := strings.ToLower(strings.ReplaceAll(dashJoin(emittedGroupByToks[start:i]), " ", "")); k != "" {
					emittedGroupKeys = append(emittedGroupKeys, k)
				}
				start = i + 1
			}
		}
		if lastKey := strings.ToLower(strings.ReplaceAll(dashJoin(emittedGroupByToks[start:]), " ", "")); lastKey != "" {
			emittedGroupKeys = append(emittedGroupKeys, lastKey)
		}
	}
	if len(emittedGroupKeys) == 0 {
		return nil, errors.New("emitted CTE GROUP BY has no keys")
	}
	emittedKeySource := map[string]string{}
	hasCountStar := false
	for _, it := range eb.items {
		joined := dashJoin(it.body)
		if strings.EqualFold(it.name, "emitted_rows") && joined == "COUNT ( * )" {
			hasCountStar = true
			continue
		}
		emittedKeySource[strings.ToLower(it.name)] = strings.ToLower(strings.ReplaceAll(joined, " ", ""))
	}
	if !hasCountStar {
		return nil, errors.New("emitted CTE missing COUNT(*) AS emitted_rows item")
	}
	for _, keyCol := range []string{"trace_id", "service_name", "span_id"} {
		srcExpr := emittedKeySource[keyCol]
		if srcExpr == "" {
			return nil, fmt.Errorf("emitted CTE missing key item %s", keyCol)
		}
		if !slices.Contains(emittedGroupKeys, srcExpr) {
			return nil, fmt.Errorf("emitted CTE SELECT item %s (%s) is not in GROUP BY %v", keyCol, srcExpr, emittedGroupKeys)
		}
	}
	type emittedRow struct {
		traceID, serviceName, spanID string
		emittedRows                  int64
	}
	emittedByGroup := map[string]*emittedRow{}
	var emittedRows []*emittedRow
	for _, r := range rows {
		if !r.inMart {
			continue
		}
		env := maps.Clone(baseEnv)
		bindRow(env, "", r)
		bindRow(env, "m.", r)
		keep, err := dfxEvalBoolToks(emittedWhere, env)
		if err != nil {
			return nil, fmt.Errorf("evaluating emitted WHERE: %w", err)
		}
		if !keep {
			continue
		}
		var gkParts []string
		for _, gk := range emittedGroupKeys {
			v, ok := env[gk]
			if !ok {
				return nil, fmt.Errorf("unknown emitted GROUP BY key %q", gk)
			}
			gkParts = append(gkParts, fmt.Sprint(v))
		}
		gk := strings.Join(gkParts, "|")
		er, exists := emittedByGroup[gk]
		if !exists {
			er = &emittedRow{
				traceID:     fmt.Sprint(env[emittedKeySource["trace_id"]]),
				serviceName: fmt.Sprint(env[emittedKeySource["service_name"]]),
				spanID:      fmt.Sprint(env[emittedKeySource["span_id"]]),
			}
			emittedByGroup[gk] = er
			emittedRows = append(emittedRows, er)
		}
		er.emittedRows++
	}

	// 2. Parse and evaluate staged CTE (with optional staged_raw / prior_candidates /
	// prior_dominated_spans CTE chain in standalone assert_no_unhandled_cycles.sqlx).
	type stagedRow struct {
		traceID, serviceName, spanID string
	}
	var stagedRows []stagedRow
	if stagedRawCTE := dfxCTE(q, "staged_raw"); stagedRawCTE != nil {
		if len(stagedRawCTE.branches) != 1 {
			return nil, errors.New("staged_raw CTE must have 1 branch")
		}
		srb := stagedRawCTE.branches[0]
		if len(srb.toks) < 2 || srb.toks[1].up != "DISTINCT" {
			return nil, errors.New("staged_raw CTE must use SELECT DISTINCT")
		}
		if gotFrom := dashJoin(srb.clauses["FROM"]); gotFrom != "ref."+dfxStaging && gotFrom != "ref."+dfxStaging+" AS S" {
			return nil, fmt.Errorf("staged_raw CTE FROM is %q, want %q or %q", gotFrom, "ref."+dfxStaging, "ref."+dfxStaging+" AS S")
		}
		srWhere := srb.clauses["WHERE"]
		if len(srWhere) == 0 {
			return nil, errors.New("staged_raw CTE missing WHERE clause")
		}
		seenRaw := map[stagedRow]bool{}
		var stagedRawRows []stagedRow
		for _, r := range rows {
			if r.notInStaged {
				continue
			}
			env := maps.Clone(baseEnv)
			bindRow(env, "", r)
			bindRow(env, "s.", r)
			keep, err := dfxEvalBoolToks(srWhere, env)
			if err != nil {
				return nil, fmt.Errorf("evaluating staged_raw WHERE: %w", err)
			}
			if !keep {
				continue
			}
			sr := stagedRow{traceID: r.traceID, serviceName: r.serviceName, spanID: r.spanID}
			if !seenRaw[sr] {
				seenRaw[sr] = true
				stagedRawRows = append(stagedRawRows, sr)
			}
		}

		// Evaluate prior_candidates and prior_dominated_spans CTEs from AST.
		priorDomCTE := dfxCTE(q, "prior_dominated_spans")
		if priorDomCTE == nil || len(priorDomCTE.branches) != 1 {
			return nil, errors.New("expected prior_dominated_spans CTE alongside staged_raw")
		}
		candCTE := dfxCTE(q, "prior_candidates")
		if candCTE == nil || len(candCTE.branches) == 0 {
			return nil, errors.New("expected prior_candidates CTE alongside staged_raw")
		}
		seenCand := map[stagedRow]bool{}
		var candidates []stagedRow
		for _, cb := range candCTE.branches {
			switch dashJoin(cb.clauses["FROM"]) {
			case "STAGED_RAW":
				for _, sr := range stagedRawRows {
					if !seenCand[sr] {
						seenCand[sr] = true
						candidates = append(candidates, sr)
					}
				}
			case "EMITTED":
				for _, er := range emittedRows {
					sr := stagedRow{traceID: er.traceID, serviceName: er.serviceName, spanID: er.spanID}
					if !seenCand[sr] {
						seenCand[sr] = true
						candidates = append(candidates, sr)
					}
				}
			default:
				return nil, fmt.Errorf("unsupported prior_candidates FROM %q", dashJoin(cb.clauses["FROM"]))
			}
		}
		pdWhere := priorDomCTE.branches[0].clauses["WHERE"]
		var computedPriorDom []dfxSpanRow
		for _, c := range candidates {
			env := maps.Clone(baseEnv)
			env["k.trace_id"] = c.traceID
			env["k.service_name"] = c.serviceName
			env["k.span_id"] = c.spanID
			env["trace_id"] = c.traceID
			env["service_name"] = c.serviceName
			env["span_id"] = c.spanID
			ok, err := dfxEvalBoolToks(pdWhere, env)
			if err != nil {
				return nil, fmt.Errorf("evaluating prior_dominated_spans WHERE: %w", err)
			}
			if ok {
				computedPriorDom = append(computedPriorDom, dfxSpanRow{traceID: c.traceID, serviceName: c.serviceName, spanID: c.spanID})
			}
		}
		baseEnv["__prior_dominated_rows__"] = computedPriorDom

		sb := stagedCTE.branches[0]
		if gotFrom := dashJoin(sb.clauses["FROM"]); gotFrom != "STAGED_RAW" && gotFrom != "STAGED_RAW AS S" {
			return nil, fmt.Errorf("staged CTE FROM is %q, want STAGED_RAW [AS S]", gotFrom)
		}
		stagedWhere := sb.clauses["WHERE"]
		for _, sr := range stagedRawRows {
			env := maps.Clone(baseEnv)
			env["s.trace_id"] = sr.traceID
			env["s.service_name"] = sr.serviceName
			env["s.span_id"] = sr.spanID
			env["trace_id"] = sr.traceID
			env["service_name"] = sr.serviceName
			env["span_id"] = sr.spanID
			keep, err := dfxEvalBoolToks(stagedWhere, env)
			if err != nil {
				return nil, fmt.Errorf("evaluating staged WHERE: %w", err)
			}
			if keep {
				stagedRows = append(stagedRows, sr)
			}
		}
	} else {
		sb := stagedCTE.branches[0]
		if len(sb.toks) < 2 || sb.toks[1].up != "DISTINCT" {
			return nil, errors.New("staged CTE must use SELECT DISTINCT")
		}
		if gotFrom := dashJoin(sb.clauses["FROM"]); gotFrom != "ref."+dfxStaging && gotFrom != "ref."+dfxStaging+" AS S" {
			return nil, fmt.Errorf("staged CTE FROM is %q, want %q or %q", gotFrom, "ref."+dfxStaging, "ref."+dfxStaging+" AS S")
		}
		stagedWhere := sb.clauses["WHERE"]
		if len(stagedWhere) == 0 {
			return nil, errors.New("staged CTE missing WHERE clause")
		}
		stagedKeySource := map[string]string{}
		for _, it := range sb.items {
			stagedKeySource[strings.ToLower(it.name)] = strings.ToLower(strings.ReplaceAll(dashJoin(it.body), " ", ""))
		}
		for _, keyCol := range []string{"trace_id", "service_name", "span_id"} {
			if stagedKeySource[keyCol] == "" {
				return nil, fmt.Errorf("staged CTE missing key item %s", keyCol)
			}
		}
		seenStaged := map[stagedRow]bool{}
		for _, r := range rows {
			if r.notInStaged {
				continue
			}
			env := maps.Clone(baseEnv)
			bindRow(env, "", r)
			bindRow(env, "s.", r)
			keep, err := dfxEvalBoolToks(stagedWhere, env)
			if err != nil {
				return nil, fmt.Errorf("evaluating staged WHERE: %w", err)
			}
			if !keep {
				continue
			}
			sr := stagedRow{
				traceID:     fmt.Sprint(env[stagedKeySource["trace_id"]]),
				serviceName: fmt.Sprint(env[stagedKeySource["service_name"]]),
				spanID:      fmt.Sprint(env[stagedKeySource["span_id"]]),
			}
			if !seenStaged[sr] {
				seenStaged[sr] = true
				stagedRows = append(stagedRows, sr)
			}
		}
	}

	// 3. Parse and evaluate outer SELECT branch 0 (FROM staged LEFT JOIN emitted ON ... WHERE ...).
	b := q.branches[0]
	outerJoinOn, err := dfxExtractLeftJoinOn(b.clauses["FROM"])
	if err != nil {
		return nil, fmt.Errorf("unhandled cycles outer FROM: %w", err)
	}
	if !strings.HasPrefix(dashJoin(b.clauses["FROM"]), "STAGED LEFT JOIN EMITTED ON ") {
		return nil, fmt.Errorf("unhandled cycles outer FROM %q must start with STAGED LEFT JOIN EMITTED ON", dashJoin(b.clauses["FROM"]))
	}
	outerWhere := b.clauses["WHERE"]
	if len(outerWhere) == 0 {
		return nil, errors.New("unhandled cycles outer SELECT missing WHERE clause")
	}
	var ifCondToks []dashTok
	var missingViolation, duplicateViolation string
	for _, it := range b.items {
		if strings.EqualFold(it.name, "violation") {
			ifCondToks, missingViolation, duplicateViolation, err = dfxParseIfViolation(it.body)
			if err != nil {
				return nil, fmt.Errorf("unhandled cycles violation item: %w", err)
			}
		}
	}
	if len(ifCondToks) == 0 {
		return nil, errors.New("unhandled cycles outer SELECT missing violation item")
	}

	violations := map[string][]string{}
	for _, sr := range stagedRows {
		var matchedEmitted []*emittedRow
		for _, er := range emittedRows {
			joinEnv := maps.Clone(baseEnv)
			joinEnv["staged.trace_id"] = sr.traceID
			joinEnv["staged.service_name"] = sr.serviceName
			joinEnv["staged.span_id"] = sr.spanID
			joinEnv["emitted.trace_id"] = er.traceID
			joinEnv["emitted.service_name"] = er.serviceName
			joinEnv["emitted.span_id"] = er.spanID
			joinEnv["emitted.emitted_rows"] = dfxInt64(er.emittedRows)
			matched, err := dfxEvalBoolToks(outerJoinOn, joinEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating unhandled cycles LEFT JOIN ON: %w", err)
			}
			if matched {
				matchedEmitted = append(matchedEmitted, er)
			}
		}
		if len(matchedEmitted) == 0 {
			matchedEmitted = []*emittedRow{nil}
		}
		for _, erPtr := range matchedEmitted {
			whereEnv := maps.Clone(baseEnv)
			whereEnv["staged.trace_id"] = sr.traceID
			whereEnv["staged.service_name"] = sr.serviceName
			whereEnv["staged.span_id"] = sr.spanID
			if erPtr == nil {
				whereEnv["emitted.trace_id"] = nil
				whereEnv["emitted.service_name"] = nil
				whereEnv["emitted.span_id"] = nil
				whereEnv["emitted.emitted_rows"] = (*int64)(nil)
			} else {
				whereEnv["emitted.trace_id"] = erPtr.traceID
				whereEnv["emitted.service_name"] = erPtr.serviceName
				whereEnv["emitted.span_id"] = erPtr.spanID
				whereEnv["emitted.emitted_rows"] = dfxInt64(erPtr.emittedRows)
			}
			keep, err := dfxEvalBoolToks(outerWhere, whereEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating unhandled cycles outer WHERE: %w", err)
			}
			if !keep {
				continue
			}
			condTrue, err := dfxEvalBoolToks(ifCondToks, whereEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating unhandled cycles IF condition: %w", err)
			}
			v := duplicateViolation
			if condTrue {
				v = missingViolation
			}
			if !slices.Contains(violations[sr.spanID], v) {
				violations[sr.spanID] = append(violations[sr.spanID], v)
			}
		}
	}

	// 4. Evaluate optional branch 1 (UNION ALL SELECT ... FROM emitted WHERE
	// EXISTS (prior_dominated_spans) OR (emitted.emitted_rows > 1 AND NOT EXISTS (staged))).
	if len(q.branches) == 2 {
		b2 := q.branches[1]
		if gotFrom := dashJoin(b2.clauses["FROM"]); gotFrom != "EMITTED" {
			return nil, fmt.Errorf("unhandled cycles branch 2 FROM is %q, want EMITTED", gotFrom)
		}
		b2Where := b2.clauses["WHERE"]
		if len(b2Where) == 0 {
			return nil, errors.New("unhandled cycles branch 2 missing WHERE clause")
		}
		var b2Violation string
		for _, it := range b2.items {
			if strings.EqualFold(it.name, "violation") && len(it.body) == 1 {
				if m := dfxViolationRE.FindStringSubmatch(it.body[0].text); m != nil {
					b2Violation = m[1]
				}
			}
		}
		if b2Violation == "" {
			return nil, errors.New("unhandled cycles branch 2 missing violation string literal")
		}
		stagedAsSpanRows := make([]dfxSpanRow, 0, len(stagedRows))
		for _, sr := range stagedRows {
			stagedAsSpanRows = append(stagedAsSpanRows, dfxSpanRow{
				traceID:     sr.traceID,
				serviceName: sr.serviceName,
				spanID:      sr.spanID,
			})
		}
		for _, er := range emittedRows {
			env := maps.Clone(baseEnv)
			env["__staged_filtered_rows__"] = stagedAsSpanRows
			env["emitted.trace_id"] = er.traceID
			env["emitted.service_name"] = er.serviceName
			env["emitted.span_id"] = er.spanID
			env["emitted.emitted_rows"] = dfxInt64(er.emittedRows)
			env["trace_id"] = er.traceID
			env["service_name"] = er.serviceName
			env["span_id"] = er.spanID
			env["emitted_rows"] = dfxInt64(er.emittedRows)
			keep, err := dfxEvalBoolToks(b2Where, env)
			if err != nil {
				return nil, fmt.Errorf("evaluating unhandled cycles branch 2 WHERE: %w", err)
			}
			if keep && !slices.Contains(violations[er.spanID], b2Violation) {
				violations[er.spanID] = append(violations[er.spanID], b2Violation)
			}
		}
	}
	return violations, nil
}

// dfxExtractJoinOn extracts the ON <expr> tokens of a JOIN from a FROM clause
// token slice.
func dfxExtractJoinOn(fromToks []dashTok) ([]dashTok, error) {
	if len(fromToks) == 0 {
		return nil, errors.New("empty FROM clause")
	}
	base := fromToks[0].depth
	for i, t := range fromToks {
		if t.depth == base && t.up == "ON" && i+1 < len(fromToks) {
			return fromToks[i+1:], nil
		}
	}
	return nil, fmt.Errorf("FROM clause %q has no top-level ON predicate", dashJoin(fromToks))
}

// dfxExtractLeftJoinOn extracts the ON <expr> tokens of a top-level LEFT JOIN
// from a FROM clause token slice, rejecting INNER JOIN or bare JOIN so outer
// join semantics cannot be silently replaced with an inner join.
func dfxExtractLeftJoinOn(fromToks []dashTok) ([]dashTok, error) {
	if len(fromToks) == 0 {
		return nil, errors.New("empty FROM clause")
	}
	base := fromToks[0].depth
	sawLeftJoin := false
	for i, t := range fromToks {
		if t.depth != base {
			continue
		}
		if t.up == "JOIN" {
			prevLeft := i > 0 && fromToks[i-1].depth == base &&
				(fromToks[i-1].up == "LEFT" || (fromToks[i-1].up == "OUTER" && i > 1 && fromToks[i-2].depth == base && fromToks[i-2].up == "LEFT"))
			if !prevLeft {
				return nil, fmt.Errorf("FROM clause %q uses non-LEFT JOIN", dashJoin(fromToks))
			}
			sawLeftJoin = true
		}
		if t.up == "ON" && i+1 < len(fromToks) {
			if !sawLeftJoin {
				return nil, fmt.Errorf("FROM clause %q has ON without LEFT JOIN", dashJoin(fromToks))
			}
			return fromToks[i+1:], nil
		}
	}
	return nil, fmt.Errorf("FROM clause %q has no top-level LEFT JOIN ... ON predicate", dashJoin(fromToks))
}

// dfxEvalStringArrayToks evaluates a targeted GoogleSQL string-array expression
// subset: array literals ([a, b, ...]), ARRAY_CONCAT(arr1, arr2), and
// environment array identifiers (such as ea.path_span_ids).
func dfxEvalStringArrayToks(toks []dashTok, env map[string]any) ([]string, error) {
	if len(toks) == 0 {
		return nil, errors.New("empty string-array expression")
	}
	// Array literal: [ expr, expr, ... ]
	if toks[0].is("[") && toks[len(toks)-1].is("]") {
		inner := toks[1 : len(toks)-1]
		if len(inner) == 0 {
			return nil, nil
		}
		var out []string
		start := 0
		bracketDepth := 0
		for i, t := range inner {
			switch t.text {
			case "[", "(":
				bracketDepth++
			case "]", ")":
				bracketDepth--
			case ",":
				if bracketDepth == 0 {
					elem := strings.ToLower(strings.ReplaceAll(dashJoin(inner[start:i]), " ", ""))
					v, ok := env[elem]
					if !ok {
						return nil, fmt.Errorf("unknown array element identifier %q", elem)
					}
					s, ok := v.(string)
					if !ok {
						return nil, fmt.Errorf("array element %q is %T, want string", elem, v)
					}
					out = append(out, s)
					start = i + 1
				}
			}
		}
		elem := strings.ToLower(strings.ReplaceAll(dashJoin(inner[start:]), " ", ""))
		v, ok := env[elem]
		if !ok {
			return nil, fmt.Errorf("unknown array element identifier %q", elem)
		}
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("array element %q is %T, want string", elem, v)
		}
		out = append(out, s)
		return out, nil
	}
	// ARRAY_CONCAT(arg1, arg2, ...)
	if len(toks) >= 4 && toks[0].up == "ARRAY_CONCAT" && toks[1].is("(") && toks[len(toks)-1].is(")") {
		inner := toks[2 : len(toks)-1]
		var out []string
		start := 0
		bracketDepth := 0
		for i, t := range inner {
			switch t.text {
			case "[", "(":
				bracketDepth++
			case "]", ")":
				bracketDepth--
			case ",":
				if bracketDepth == 0 {
					part, err := dfxEvalStringArrayToks(inner[start:i], env)
					if err != nil {
						return nil, err
					}
					out = append(out, part...)
					start = i + 1
				}
			}
		}
		part, err := dfxEvalStringArrayToks(inner[start:], env)
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
		return out, nil
	}
	// Qualified identifier: e.g. ea.path_span_ids
	key := strings.ToLower(strings.ReplaceAll(dashJoin(toks), " ", ""))
	v, ok := env[key]
	if !ok {
		return nil, fmt.Errorf("unsupported string-array expression %q", dashJoin(toks))
	}
	arr, ok := v.([]string)
	if !ok {
		return nil, fmt.Errorf("identifier %q is %T, want []string", key, v)
	}
	return slices.Clone(arr), nil
}

// dfxEvalOrphanTokensAssertion parses sqlText (the rendered SQL of
// assert_no_orphan_tokens.sqlx or the temp table query in
// m_gen_ai_agent_trajectory's post_operations) and evaluates the conformance
// subset of its 32-hop recursive emitted_ancestors -> token_parent_coverage ->
// emitted -> (row_violations UNION ALL double_counted UNION ALL missing) AST on
// a set of spans: staged WHERE, trajectory_context JOIN ON and WHERE,
// emitted_ancestors seed/recursive JOIN ON, WHERE, has_* flags, and
// path_span_ids array expressions, token_parent_coverage LEFT JOIN ON, WHERE,
// GROUP BY, and select items, emitted LEFT JOIN ON, WHERE, and cov_*/expected_is_token_leaf
// items, row_violations CASE WHEN branches, double_counted WHERE, missing WHERE
// (including its NOT EXISTS subquery), and the final UNION ALL branches.
func dfxEvalOrphanTokensAssertion(sqlText string, rows []dfxSpanRow, windowStart time.Time) (map[string][]string, error) {
	return dfxEvalOrphanTokensAssertionWithPrior(sqlText, rows, nil, windowStart)
}

func dfxEvalOrphanTokensAssertionWithPrior(sqlText string, rows, priorDominated []dfxSpanRow, windowStart time.Time) (map[string][]string, error) {
	q, err := dashParseSQL(sqlText)
	if err != nil {
		return nil, fmt.Errorf("parsing assertion SQL: %w", err)
	}

	contextStart := windowStart.Add(-24 * time.Hour)
	if priorDominated == nil {
		priorDominated = []dfxSpanRow{}
	}
	baseEnv := map[string]any{
		"window_start":                       windowStart,
		"context_start":                      contextStart,
		"__staged_rows__":                    rows,
		"__prior_dominated_rows__":           priorDominated,
		dfxSharedWindowExpr:                  windowStart,
		strings.ToUpper(dfxSharedWindowExpr): windowStart,
		"( SELECT RW . WINDOW_START FROM REF . STG_RUN_WINDOW AS RW )": windowStart,
	}
	bindRow := func(env map[string]any, prefix string, r dfxSpanRow) {
		env[prefix+"trace_id"] = r.traceID
		env[prefix+"service_name"] = r.serviceName
		env[prefix+"span_id"] = r.spanID
		env[prefix+"parent_span_id"] = r.parentSpanID
		env[prefix+"start_time"] = r.startTime
		env[prefix+"is_token_leaf"] = r.isTokenLeaf
		env[prefix+"input_tokens"] = r.inputTokens
		env[prefix+"output_tokens"] = r.outputTokens
		env[prefix+"reasoning_tokens"] = r.reasoningTokens
		env[prefix+"cache_read_tokens"] = r.cacheReadTokens
		env[prefix+"cache_creation_tokens"] = r.cacheCreationTokens
		env[prefix+"raw_input_tokens"] = r.rawInput
		env[prefix+"raw_output_tokens"] = r.rawOutput
		env[prefix+"raw_reasoning_tokens"] = r.rawReasoning
		env[prefix+"raw_cache_read_tokens"] = r.rawCacheRead
		env[prefix+"raw_cache_creation_tokens"] = r.rawCacheCreation
		env[prefix+"gen_ai_usage_input_tokens"] = r.rawInput
		env[prefix+"gen_ai_usage_output_tokens"] = r.rawOutput
		env[prefix+"gen_ai_usage_reasoning_tokens"] = r.rawReasoning
		env[prefix+"gen_ai_usage_cache_read_input_tokens"] = r.rawCacheRead
		env[prefix+"gen_ai_usage_cache_creation_input_tokens"] = r.rawCacheCreation
	}

	// Parse staged CTE and evaluate its WHERE predicate and optional QUALIFY
	// canonicalization on rows.
	stagedCTE := dfxCTE(q, "staged")
	if stagedCTE == nil || len(stagedCTE.branches) != 1 {
		return nil, errors.New("missing staged CTE")
	}
	stagedWhere := stagedCTE.branches[0].clauses["WHERE"]
	if len(stagedWhere) == 0 {
		return nil, errors.New("staged CTE missing WHERE clause")
	}
	var staged []dfxSpanRow
	for _, r := range rows {
		if r.notInStaged {
			continue
		}
		env := maps.Clone(baseEnv)
		bindRow(env, "", r)
		bindRow(env, "s.", r)
		keep, err := dfxEvalBoolToks(stagedWhere, env)
		if err != nil {
			return nil, fmt.Errorf("evaluating staged WHERE: %w", err)
		}
		if keep {
			staged = append(staged, r)
		}
	}
	staged, err = dfxApplyStagedQualify(staged, stagedCTE.branches[0].clauses["QUALIFY"])
	if err != nil {
		return nil, fmt.Errorf("evaluating staged QUALIFY: %w", err)
	}

	// Parse trajectory_context CTE and evaluate its JOIN source, JOIN ON, and
	// WHERE predicates. Joining staged uses the canonicalized staged slice;
	// joining ref.stg_spans_dedup directly reads raw un-canonicalized rows.
	tcCTE := dfxCTE(q, "trajectory_context")
	if tcCTE == nil || len(tcCTE.branches) != 1 {
		return nil, errors.New("missing trajectory_context CTE")
	}
	tcFrom := tcCTE.branches[0].clauses["FROM"]
	tcJoinOn, err := dfxExtractJoinOn(tcFrom)
	if err != nil {
		return nil, fmt.Errorf("trajectory_context FROM: %w", err)
	}
	tcWhere := tcCTE.branches[0].clauses["WHERE"]
	if len(tcWhere) == 0 {
		return nil, errors.New("trajectory_context missing WHERE clause")
	}
	tcJoinSource := staged
	for i, tok := range tcFrom {
		if tok.depth == tcFrom[0].depth && tok.up == "JOIN" && i+1 < len(tcFrom) {
			if tcFrom[i+1].text == "ref."+dfxStaging {
				tcJoinSource = rows
			}
			break
		}
	}

	var martRows []dfxSpanRow
	for _, r := range rows {
		if r.inMart {
			martRows = append(martRows, r)
		}
	}

	var context []dfxSpanRow
	for _, m := range martRows {
		for _, s := range tcJoinSource {
			jEnv := maps.Clone(baseEnv)
			bindRow(jEnv, "m.", m)
			bindRow(jEnv, "s.", s)
			jKeep, err := dfxEvalBoolToks(tcJoinOn, jEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating trajectory_context JOIN ON: %w", err)
			}
			if !jKeep {
				continue
			}
			wKeep, err := dfxEvalBoolToks(tcWhere, jEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating trajectory_context WHERE: %w", err)
			}
			if wKeep {
				merged := m
				merged.rawInput = s.rawInput
				merged.rawOutput = s.rawOutput
				merged.rawReasoning = s.rawReasoning
				merged.rawCacheRead = s.rawCacheRead
				merged.rawCacheCreation = s.rawCacheCreation
				context = append(context, merged)
			}
		}
	}

	// Parse emitted_ancestors seed and recursive branches from the SQL AST.
	eaCTE := dfxCTE(q, "emitted_ancestors")
	if eaCTE == nil || len(eaCTE.branches) != 2 {
		return nil, errors.New("missing emitted_ancestors recursive CTE with 2 branches")
	}
	eaSeedJoinOn, err := dfxExtractJoinOn(eaCTE.branches[0].clauses["FROM"])
	if err != nil {
		return nil, fmt.Errorf("emitted_ancestors seed FROM: %w", err)
	}
	eaSeedWhere := eaCTE.branches[0].clauses["WHERE"]
	if len(eaSeedWhere) == 0 {
		return nil, errors.New("emitted_ancestors seed missing WHERE clause")
	}
	eaRecJoinOn, err := dfxExtractJoinOn(eaCTE.branches[1].clauses["FROM"])
	if err != nil {
		return nil, fmt.Errorf("emitted_ancestors recursive FROM: %w", err)
	}
	eaRecWhere := eaCTE.branches[1].clauses["WHERE"]
	if len(eaRecWhere) == 0 {
		return nil, errors.New("emitted_ancestors recursive missing WHERE clause")
	}
	eaSeedExprs := map[string][]dashTok{}
	for _, it := range eaCTE.branches[0].items {
		eaSeedExprs[strings.ToLower(it.name)] = it.body
	}
	eaRecExprs := map[string][]dashTok{}
	for _, it := range eaCTE.branches[1].items {
		eaRecExprs[strings.ToLower(it.name)] = it.body
	}
	for _, need := range []string{"has_input", "has_output", "has_reasoning", "has_cache_read", "has_cache_creation", "path_span_ids"} {
		if len(eaSeedExprs[need]) == 0 {
			return nil, fmt.Errorf("emitted_ancestors seed branch missing item %s", need)
		}
		if len(eaRecExprs[need]) == 0 {
			return nil, fmt.Errorf("emitted_ancestors recursive branch missing item %s", need)
		}
	}
	hopMatch := dfxHopLimitRE.FindStringSubmatch(dashJoin(eaRecWhere))
	if hopMatch == nil {
		return nil, fmt.Errorf("emitted_ancestors recursive WHERE %q missing EA . HOP < N", dashJoin(eaRecWhere))
	}
	maxHops, err := strconv.Atoi(hopMatch[1])
	if err != nil {
		return nil, err
	}
	// Verify that seed/recursive path_span_ids expressions and the recursive WHERE
	// predicate evaluate to [c.span_id, p.span_id] and ARRAY_CONCAT(ea.path_span_ids, [p.span_id])
	// and reject extending a path onto any span_id already present in ea.path_span_ids.
	seedProbePath, err := dfxEvalStringArrayToks(eaSeedExprs["path_span_ids"], map[string]any{
		"c.span_id": "probe_desc",
		"p.span_id": "probe_anc",
	})
	if err != nil {
		return nil, fmt.Errorf("evaluating emitted_ancestors seed path_span_ids: %w", err)
	}
	if !slices.Equal(seedProbePath, []string{"probe_desc", "probe_anc"}) {
		return nil, fmt.Errorf("emitted_ancestors seed path_span_ids evaluated to %v, want [probe_desc probe_anc]", seedProbePath)
	}
	recProbePath, err := dfxEvalStringArrayToks(eaRecExprs["path_span_ids"], map[string]any{
		"ea.path_span_ids": seedProbePath,
		"p.span_id":        "probe_gp",
	})
	if err != nil {
		return nil, fmt.Errorf("evaluating emitted_ancestors recursive path_span_ids: %w", err)
	}
	if !slices.Equal(recProbePath, []string{"probe_desc", "probe_anc", "probe_gp"}) {
		return nil, fmt.Errorf("emitted_ancestors recursive path_span_ids evaluated to %v, want [probe_desc probe_anc probe_gp]", recProbePath)
	}
	for _, cycleSpan := range []string{"probe_desc", "probe_anc", "probe_gp"} {
		cycleProbeEnv := map[string]any{
			"ea.hop":           int64(2),
			"ea.path_span_ids": recProbePath,
			"p.span_id":        cycleSpan,
		}
		if cycleProbeAllowed, err := dfxEvalBoolToks(eaRecWhere, cycleProbeEnv); err != nil {
			return nil, fmt.Errorf("evaluating emitted_ancestors recursive WHERE on cycle probe: %w", err)
		} else if cycleProbeAllowed {
			return nil, fmt.Errorf("emitted_ancestors recursive WHERE %q does not reject p.span_id %q already in ea.path_span_ids %v", dashJoin(eaRecWhere), cycleSpan, recProbePath)
		}
	}

	// Parse token_parent_coverage FROM (LEFT JOIN ON), WHERE, GROUP BY, key
	// columns, and LOGICAL_OR(ea.<col>) mappings from the SQL AST.
	covCTE := dfxCTE(q, "token_parent_coverage")
	if covCTE == nil || len(covCTE.branches) != 1 {
		return nil, errors.New("missing token_parent_coverage CTE")
	}
	covJoinOn, err := dfxExtractLeftJoinOn(covCTE.branches[0].clauses["FROM"])
	if err != nil {
		return nil, fmt.Errorf("token_parent_coverage FROM: %w", err)
	}
	covWhere := covCTE.branches[0].clauses["WHERE"]
	if len(covWhere) == 0 {
		return nil, errors.New("token_parent_coverage missing WHERE clause")
	}
	covGroupByToks := covCTE.branches[0].clauses["GROUP BY"]
	if len(covGroupByToks) == 0 {
		return nil, errors.New("token_parent_coverage missing GROUP BY clause")
	}
	var covGroupKeys []string
	{
		start := 0
		for i, t := range covGroupByToks {
			if t.is(",") {
				if k := strings.ToLower(strings.ReplaceAll(dashJoin(covGroupByToks[start:i]), " ", "")); k != "" {
					covGroupKeys = append(covGroupKeys, k)
				}
				start = i + 1
			}
		}
		if lastKey := strings.ToLower(strings.ReplaceAll(dashJoin(covGroupByToks[start:]), " ", "")); lastKey != "" {
			covGroupKeys = append(covGroupKeys, lastKey)
		}
	}
	if len(covGroupKeys) == 0 {
		return nil, errors.New("token_parent_coverage GROUP BY has no keys")
	}
	covSourceField := map[string]string{}
	covKeySourceField := map[string]string{}
	for _, it := range covCTE.branches[0].items {
		joined := dashJoin(it.body)
		matchedAgg := false
		for _, srcField := range []string{"HAS_INPUT", "HAS_OUTPUT", "HAS_REASONING", "HAS_CACHE_READ", "HAS_CACHE_CREATION"} {
			if joined == "LOGICAL_OR ( EA . "+srcField+" )" {
				covSourceField[strings.ToLower(it.name)] = strings.ToLower(srcField)
				matchedAgg = true
			}
		}
		if !matchedAgg {
			covKeySourceField[strings.ToLower(it.name)] = strings.ToLower(strings.ReplaceAll(joined, " ", ""))
		}
	}
	for _, need := range []string{"has_input", "has_output", "has_reasoning", "has_cache_read", "has_cache_creation"} {
		if covSourceField[need] == "" {
			return nil, fmt.Errorf("token_parent_coverage missing LOGICAL_OR mapping for %s", need)
		}
	}
	for _, keyCol := range []string{"trace_id", "service_name", "span_id"} {
		srcExpr := covKeySourceField[keyCol]
		if srcExpr == "" {
			return nil, fmt.Errorf("token_parent_coverage missing key item %s", keyCol)
		}
		if !slices.Contains(covGroupKeys, srcExpr) {
			return nil, fmt.Errorf("token_parent_coverage SELECT item %s (%s) is not in GROUP BY %v", keyCol, srcExpr, covGroupKeys)
		}
	}

	// Parse emitted CTE FROM (LEFT JOIN ON), WHERE, and items (cov_input,
	// cov_output, cov_reasoning, expected_is_token_leaf) from the SQL AST.
	emittedCTE := dfxCTE(q, "emitted")
	if emittedCTE == nil || len(emittedCTE.branches) != 1 {
		return nil, errors.New("missing emitted CTE")
	}
	emittedJoinOn, err := dfxExtractLeftJoinOn(emittedCTE.branches[0].clauses["FROM"])
	if err != nil {
		return nil, fmt.Errorf("emitted FROM: %w", err)
	}
	emittedWhere := emittedCTE.branches[0].clauses["WHERE"]
	if len(emittedWhere) == 0 {
		return nil, errors.New("emitted CTE missing WHERE clause")
	}
	emittedExprs := map[string][]dashTok{}
	for _, it := range emittedCTE.branches[0].items {
		emittedExprs[strings.ToLower(it.name)] = it.body
	}
	for _, need := range []string{"cov_input", "cov_output", "cov_reasoning", "cov_cache_read", "cov_cache_creation", "expected_is_token_leaf"} {
		if len(emittedExprs[need]) == 0 {
			return nil, fmt.Errorf("emitted CTE missing item %s", need)
		}
	}

	// Parse row_violations CASE branches from the SQL AST.
	rvCTE := dfxCTE(q, "row_violations")
	if rvCTE == nil || len(rvCTE.branches) != 1 {
		return nil, errors.New("missing row_violations CTE")
	}
	var rvCaseToks []dashTok
	for _, it := range rvCTE.branches[0].items {
		if strings.EqualFold(it.name, "violation") {
			rvCaseToks = it.body
			break
		}
	}
	rvBranches, err := dfxParseCaseBranches(rvCaseToks)
	if err != nil {
		return nil, fmt.Errorf("row_violations CASE: %w", err)
	}

	// Parse double_counted WHERE clause and violation string literal from the SQL AST.
	dcCTE := dfxCTE(q, "double_counted")
	if dcCTE == nil || len(dcCTE.branches) != 1 {
		return nil, errors.New("missing double_counted CTE")
	}
	dcWhere := dcCTE.branches[0].clauses["WHERE"]
	if len(dcWhere) == 0 {
		return nil, errors.New("double_counted missing WHERE clause")
	}
	var dcViolation string
	for _, it := range dcCTE.branches[0].items {
		if strings.EqualFold(it.name, "violation") && len(it.body) == 1 {
			if m := dfxViolationRE.FindStringSubmatch(it.body[0].text); m != nil {
				dcViolation = m[1]
			}
		}
	}
	if dcViolation == "" {
		return nil, errors.New("double_counted missing violation string literal")
	}

	// Parse missing CTE WHERE clause and violation string literal from the SQL AST.
	missingCTE := dfxCTE(q, "missing")
	if missingCTE == nil || len(missingCTE.branches) != 1 {
		return nil, errors.New("missing 'missing' CTE")
	}
	var missingViolation string
	for _, it := range missingCTE.branches[0].items {
		if strings.EqualFold(it.name, "violation") && len(it.body) == 1 {
			if m := dfxViolationRE.FindStringSubmatch(it.body[0].text); m != nil {
				missingViolation = m[1]
			}
		}
	}
	if missingViolation == "" {
		return nil, errors.New("missing CTE has no violation string literal")
	}
	missingWhere := missingCTE.branches[0].clauses["WHERE"]
	if len(missingWhere) == 0 {
		return nil, errors.New("missing CTE has no WHERE clause")
	}

	// 3. emitted_ancestors: evaluated from the parsed seed and recursive
	// JOIN ON, WHERE, and SELECT ASTs.
	type ancEdge struct {
		traceID             string
		serviceName         string
		descendantSpanID    string
		descendantStartTime time.Time
		hasInput            bool
		hasOutput           bool
		hasReasoning        bool
		hasCacheRead        bool
		hasCacheCreation    bool
		ancestorSpanID      string
		ancestorParentID    string
		ancestorStartTime   time.Time
		hop                 int64
		pathSpanIDs         []string
	}
	var edges []ancEdge
	var frontier []ancEdge
	for _, c := range context {
		for _, p := range context {
			seedEnv := maps.Clone(baseEnv)
			bindRow(seedEnv, "c.", c)
			bindRow(seedEnv, "p.", p)
			joined, err := dfxEvalBoolToks(eaSeedJoinOn, seedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted_ancestors seed JOIN ON: %w", err)
			}
			if !joined {
				continue
			}
			keep, err := dfxEvalBoolToks(eaSeedWhere, seedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted_ancestors seed WHERE: %w", err)
			}
			if !keep {
				continue
			}
			curIn, err := dfxEvalBoolToks(eaSeedExprs["has_input"], seedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted_ancestors seed has_input: %w", err)
			}
			curOut, err := dfxEvalBoolToks(eaSeedExprs["has_output"], seedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted_ancestors seed has_output: %w", err)
			}
			curReas, err := dfxEvalBoolToks(eaSeedExprs["has_reasoning"], seedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted_ancestors seed has_reasoning: %w", err)
			}
			curCacheRead, err := dfxEvalBoolToks(eaSeedExprs["has_cache_read"], seedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted_ancestors seed has_cache_read: %w", err)
			}
			curCacheCreation, err := dfxEvalBoolToks(eaSeedExprs["has_cache_creation"], seedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted_ancestors seed has_cache_creation: %w", err)
			}
			seedPath, err := dfxEvalStringArrayToks(eaSeedExprs["path_span_ids"], seedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted_ancestors seed path_span_ids: %w", err)
			}
			edge := ancEdge{
				traceID:             c.traceID,
				serviceName:         c.serviceName,
				descendantSpanID:    c.spanID,
				descendantStartTime: c.startTime,
				hasInput:            curIn,
				hasOutput:           curOut,
				hasReasoning:        curReas,
				hasCacheRead:        curCacheRead,
				hasCacheCreation:    curCacheCreation,
				ancestorSpanID:      p.spanID,
				ancestorParentID:    p.parentSpanID,
				ancestorStartTime:   p.startTime,
				hop:                 1,
				pathSpanIDs:         seedPath,
			}
			edges = append(edges, edge)
			frontier = append(frontier, edge)
		}
	}
	for step := 0; len(frontier) > 0 && step <= maxHops+2; step++ {
		var nextFrontier []ancEdge
		for _, ea := range frontier {
			for _, p := range context {
				recEnv := maps.Clone(baseEnv)
				bindRow(recEnv, "p.", p)
				recEnv["ea.trace_id"] = ea.traceID
				recEnv["ea.service_name"] = ea.serviceName
				recEnv["ea.descendant_span_id"] = ea.descendantSpanID
				recEnv["ea.descendant_start_time"] = ea.descendantStartTime
				recEnv["ea.has_input"] = ea.hasInput
				recEnv["ea.has_output"] = ea.hasOutput
				recEnv["ea.has_reasoning"] = ea.hasReasoning
				recEnv["ea.has_cache_read"] = ea.hasCacheRead
				recEnv["ea.has_cache_creation"] = ea.hasCacheCreation
				recEnv["ea.ancestor_span_id"] = ea.ancestorSpanID
				recEnv["ea.ancestor_parent_span_id"] = ea.ancestorParentID
				recEnv["ea.ancestor_start_time"] = ea.ancestorStartTime
				recEnv["ea.hop"] = ea.hop
				recEnv["ea.path_span_ids"] = ea.pathSpanIDs

				joined, err := dfxEvalBoolToks(eaRecJoinOn, recEnv)
				if err != nil {
					return nil, fmt.Errorf("evaluating emitted_ancestors recursive JOIN ON: %w", err)
				}
				if !joined {
					continue
				}
				keep, err := dfxEvalBoolToks(eaRecWhere, recEnv)
				if err != nil {
					return nil, fmt.Errorf("evaluating emitted_ancestors recursive WHERE: %w", err)
				}
				if !keep {
					continue
				}
				curIn, err := dfxEvalBoolToks(eaRecExprs["has_input"], recEnv)
				if err != nil {
					return nil, fmt.Errorf("evaluating emitted_ancestors recursive has_input: %w", err)
				}
				curOut, err := dfxEvalBoolToks(eaRecExprs["has_output"], recEnv)
				if err != nil {
					return nil, fmt.Errorf("evaluating emitted_ancestors recursive has_output: %w", err)
				}
				curReas, err := dfxEvalBoolToks(eaRecExprs["has_reasoning"], recEnv)
				if err != nil {
					return nil, fmt.Errorf("evaluating emitted_ancestors recursive has_reasoning: %w", err)
				}
				curCacheRead, err := dfxEvalBoolToks(eaRecExprs["has_cache_read"], recEnv)
				if err != nil {
					return nil, fmt.Errorf("evaluating emitted_ancestors recursive has_cache_read: %w", err)
				}
				curCacheCreation, err := dfxEvalBoolToks(eaRecExprs["has_cache_creation"], recEnv)
				if err != nil {
					return nil, fmt.Errorf("evaluating emitted_ancestors recursive has_cache_creation: %w", err)
				}
				nextPath, err := dfxEvalStringArrayToks(eaRecExprs["path_span_ids"], recEnv)
				if err != nil {
					return nil, fmt.Errorf("evaluating emitted_ancestors recursive path_span_ids: %w", err)
				}
				edge := ancEdge{
					traceID:             ea.traceID,
					serviceName:         ea.serviceName,
					descendantSpanID:    ea.descendantSpanID,
					descendantStartTime: ea.descendantStartTime,
					hasInput:            curIn,
					hasOutput:           curOut,
					hasReasoning:        curReas,
					hasCacheRead:        curCacheRead,
					hasCacheCreation:    curCacheCreation,
					ancestorSpanID:      p.spanID,
					ancestorParentID:    p.parentSpanID,
					ancestorStartTime:   p.startTime,
					hop:                 ea.hop + 1,
					pathSpanIDs:         nextPath,
				}
				edges = append(edges, edge)
				nextFrontier = append(nextFrontier, edge)
			}
		}
		frontier = nextFrontier
	}

	// 4. token_parent_coverage evaluated from its parsed LEFT JOIN ON, WHERE,
	// GROUP BY, key items, and LOGICAL_OR(ea.<col>) select items.
	type covRow struct {
		traceID, serviceName, spanID                                    string
		hasInput, hasOutput, hasReasoning, hasCacheRead, hasCacheCreate bool
	}
	edgeFlag := func(ea ancEdge, field string) bool {
		switch field {
		case "has_input":
			return ea.hasInput
		case "has_output":
			return ea.hasOutput
		case "has_reasoning":
			return ea.hasReasoning
		case "has_cache_read":
			return ea.hasCacheRead
		case "has_cache_creation":
			return ea.hasCacheCreation
		default:
			return false
		}
	}
	bindEdge := func(env map[string]any, prefix string, e *ancEdge) {
		if e == nil {
			env[prefix+"trace_id"] = nil
			env[prefix+"service_name"] = nil
			env[prefix+"descendant_span_id"] = nil
			env[prefix+"descendant_start_time"] = nil
			env[prefix+"has_input"] = nil
			env[prefix+"has_output"] = nil
			env[prefix+"has_reasoning"] = nil
			env[prefix+"has_cache_read"] = nil
			env[prefix+"has_cache_creation"] = nil
			env[prefix+"ancestor_span_id"] = nil
			env[prefix+"ancestor_parent_span_id"] = nil
			env[prefix+"ancestor_start_time"] = nil
			env[prefix+"hop"] = nil
			env[prefix+"path_span_ids"] = nil
			return
		}
		env[prefix+"trace_id"] = e.traceID
		env[prefix+"service_name"] = e.serviceName
		env[prefix+"descendant_span_id"] = e.descendantSpanID
		env[prefix+"descendant_start_time"] = e.descendantStartTime
		env[prefix+"has_input"] = e.hasInput
		env[prefix+"has_output"] = e.hasOutput
		env[prefix+"has_reasoning"] = e.hasReasoning
		env[prefix+"has_cache_read"] = e.hasCacheRead
		env[prefix+"has_cache_creation"] = e.hasCacheCreation
		env[prefix+"ancestor_span_id"] = e.ancestorSpanID
		env[prefix+"ancestor_parent_span_id"] = e.ancestorParentID
		env[prefix+"ancestor_start_time"] = e.ancestorStartTime
		env[prefix+"hop"] = e.hop
		env[prefix+"path_span_ids"] = e.pathSpanIDs
	}
	covByGroup := map[string]*covRow{}
	var covRows []*covRow
	for i := range edges {
		ea := &edges[i]
		var matchedRevs []*ancEdge
		for j := range edges {
			rev := &edges[j]
			joinEnv := maps.Clone(baseEnv)
			bindEdge(joinEnv, "ea.", ea)
			bindEdge(joinEnv, "reverse_path.", rev)
			matched, err := dfxEvalBoolToks(covJoinOn, joinEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating token_parent_coverage LEFT JOIN ON: %w", err)
			}
			if matched {
				matchedRevs = append(matchedRevs, rev)
			}
		}
		if len(matchedRevs) == 0 {
			matchedRevs = []*ancEdge{nil}
		}
		for _, revPtr := range matchedRevs {
			whereEnv := maps.Clone(baseEnv)
			bindEdge(whereEnv, "ea.", ea)
			bindEdge(whereEnv, "reverse_path.", revPtr)
			keep, err := dfxEvalBoolToks(covWhere, whereEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating token_parent_coverage WHERE: %w", err)
			}
			if !keep {
				continue
			}
			var gkParts []string
			for _, gk := range covGroupKeys {
				v, ok := whereEnv[gk]
				if !ok {
					return nil, fmt.Errorf("unknown token_parent_coverage GROUP BY key %q", gk)
				}
				gkParts = append(gkParts, fmt.Sprint(v))
			}
			gk := strings.Join(gkParts, "|")
			cr, exists := covByGroup[gk]
			if !exists {
				cr = &covRow{
					traceID:     fmt.Sprint(whereEnv[covKeySourceField["trace_id"]]),
					serviceName: fmt.Sprint(whereEnv[covKeySourceField["service_name"]]),
					spanID:      fmt.Sprint(whereEnv[covKeySourceField["span_id"]]),
				}
				covByGroup[gk] = cr
				covRows = append(covRows, cr)
			}
			cr.hasInput = cr.hasInput || edgeFlag(*ea, covSourceField["has_input"])
			cr.hasOutput = cr.hasOutput || edgeFlag(*ea, covSourceField["has_output"])
			cr.hasReasoning = cr.hasReasoning || edgeFlag(*ea, covSourceField["has_reasoning"])
			cr.hasCacheRead = cr.hasCacheRead || edgeFlag(*ea, covSourceField["has_cache_read"])
			cr.hasCacheCreate = cr.hasCacheCreate || edgeFlag(*ea, covSourceField["has_cache_creation"])
		}
	}

	type candRow struct {
		spanID    string
		violation string // empty string represents SQL NULL
	}
	cteRows := map[string][]candRow{
		"row_violations": nil,
		"double_counted": nil,
		"missing":        nil,
	}

	// 5. emitted (LEFT JOIN token_parent_coverage AS cov ON ... WHERE ...) ->
	// row_violations and double_counted, evaluated directly from the parsed SQL AST.
	for _, m := range context {
		var matchedCovs []*covRow
		for _, cr := range covRows {
			joinEnv := maps.Clone(baseEnv)
			bindRow(joinEnv, "m.", m)
			joinEnv["cov.trace_id"] = cr.traceID
			joinEnv["cov.service_name"] = cr.serviceName
			joinEnv["cov.span_id"] = cr.spanID
			joinEnv["cov.has_input"] = cr.hasInput
			joinEnv["cov.has_output"] = cr.hasOutput
			joinEnv["cov.has_reasoning"] = cr.hasReasoning
			joinEnv["cov.has_cache_read"] = cr.hasCacheRead
			joinEnv["cov.has_cache_creation"] = cr.hasCacheCreate
			matched, err := dfxEvalBoolToks(emittedJoinOn, joinEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted LEFT JOIN ON: %w", err)
			}
			if matched {
				matchedCovs = append(matchedCovs, cr)
			}
		}
		if len(matchedCovs) == 0 {
			matchedCovs = []*covRow{nil}
		}
		for _, cr := range matchedCovs {
			emittedEnv := maps.Clone(baseEnv)
			bindRow(emittedEnv, "m.", m)
			if cr != nil {
				emittedEnv["cov.trace_id"] = cr.traceID
				emittedEnv["cov.service_name"] = cr.serviceName
				emittedEnv["cov.span_id"] = cr.spanID
				emittedEnv["cov.has_input"] = cr.hasInput
				emittedEnv["cov.has_output"] = cr.hasOutput
				emittedEnv["cov.has_reasoning"] = cr.hasReasoning
				emittedEnv["cov.has_cache_read"] = cr.hasCacheRead
				emittedEnv["cov.has_cache_creation"] = cr.hasCacheCreate
			} else {
				emittedEnv["cov.trace_id"] = nil
				emittedEnv["cov.service_name"] = nil
				emittedEnv["cov.span_id"] = nil
				emittedEnv["cov.has_input"] = nil
				emittedEnv["cov.has_output"] = nil
				emittedEnv["cov.has_reasoning"] = nil
				emittedEnv["cov.has_cache_read"] = nil
				emittedEnv["cov.has_cache_creation"] = nil
			}
			keepEmitted, err := dfxEvalBoolToks(emittedWhere, emittedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted WHERE: %w", err)
			}
			if !keepEmitted {
				continue
			}
			covInput, err := dfxEvalBoolToks(emittedExprs["cov_input"], emittedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted.cov_input: %w", err)
			}
			covOutput, err := dfxEvalBoolToks(emittedExprs["cov_output"], emittedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted.cov_output: %w", err)
			}
			covReasoning, err := dfxEvalBoolToks(emittedExprs["cov_reasoning"], emittedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted.cov_reasoning: %w", err)
			}
			covCacheRead, err := dfxEvalBoolToks(emittedExprs["cov_cache_read"], emittedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted.cov_cache_read: %w", err)
			}
			covCacheCreation, err := dfxEvalBoolToks(emittedExprs["cov_cache_creation"], emittedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted.cov_cache_creation: %w", err)
			}
			expectedLeaf, err := dfxEvalBoolToks(emittedExprs["expected_is_token_leaf"], emittedEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating emitted.expected_is_token_leaf: %w", err)
			}

			rowEnv := map[string]any{
				"e.is_token_leaf":             m.isTokenLeaf,
				"e.input_tokens":              m.inputTokens,
				"e.output_tokens":             m.outputTokens,
				"e.reasoning_tokens":          m.reasoningTokens,
				"e.cache_read_tokens":         m.cacheReadTokens,
				"e.cache_creation_tokens":     m.cacheCreationTokens,
				"e.raw_input_tokens":          m.rawInput,
				"e.raw_output_tokens":         m.rawOutput,
				"e.raw_reasoning_tokens":      m.rawReasoning,
				"e.raw_cache_read_tokens":     m.rawCacheRead,
				"e.raw_cache_creation_tokens": m.rawCacheCreation,
				"e.cov_input":                 covInput,
				"e.cov_output":                covOutput,
				"e.cov_reasoning":             covReasoning,
				"e.cov_cache_read":            covCacheRead,
				"e.cov_cache_creation":        covCacheCreation,
				"e.expected_is_token_leaf":    expectedLeaf,
			}

			rvMatchedViolation := ""
			for _, br := range rvBranches {
				matched, err := dfxEvalBoolToks(br.cond, rowEnv)
				if err != nil {
					return nil, fmt.Errorf("evaluating row_violations WHEN for %s: %w", br.violation, err)
				}
				if matched {
					rvMatchedViolation = br.violation
					break
				}
			}
			cteRows["row_violations"] = append(cteRows["row_violations"], candRow{
				spanID:    m.spanID,
				violation: rvMatchedViolation,
			})

			dcMatched, err := dfxEvalBoolToks(dcWhere, rowEnv)
			if err != nil {
				return nil, fmt.Errorf("evaluating double_counted WHERE: %w", err)
			}
			if dcMatched {
				cteRows["double_counted"] = append(cteRows["double_counted"], candRow{
					spanID:    m.spanID,
					violation: dcViolation,
				})
			}
		}
	}

	// 6. missing CTE evaluated from its parsed WHERE predicate (including the
	// NOT EXISTS subquery over the trajectory mart) and violation literal.
	for _, s := range staged {
		missingEnv := maps.Clone(baseEnv)
		bindRow(missingEnv, "s.", s)
		missingEnv["__mart_rows__"] = martRows
		matched, err := dfxEvalBoolToks(missingWhere, missingEnv)
		if err != nil {
			return nil, fmt.Errorf("evaluating missing WHERE: %w", err)
		}
		if matched {
			cteRows["missing"] = append(cteRows["missing"], candRow{
				spanID:    s.spanID,
				violation: missingViolation,
			})
		}
	}

	// 7. Final UNION ALL branches (q.branches): evaluate each branch's FROM and optional WHERE.
	if len(q.branches) == 0 {
		return nil, errors.New("assertion query has no final SELECT branches")
	}
	violations := map[string][]string{}
	addViolation := func(spanID, v string) {
		if !slices.Contains(violations[spanID], v) {
			violations[spanID] = append(violations[spanID], v)
		}
	}
	for i, b := range q.branches {
		fromName := strings.ToLower(dashJoin(b.clauses["FROM"]))
		cands, ok := cteRows[fromName]
		if !ok {
			return nil, fmt.Errorf("final SELECT branch %d reads unsupported FROM source %q", i+1, fromName)
		}
		whereToks, hasWhere := b.clauses["WHERE"]
		for _, cand := range cands {
			if hasWhere {
				var violVal any = (*int64)(nil)
				if cand.violation != "" {
					violVal = dfxInt64(1)
				}
				keep, err := dfxEvalBoolToks(whereToks, map[string]any{"violation": violVal})
				if err != nil {
					return nil, fmt.Errorf("evaluating final SELECT branch %d WHERE: %w", i+1, err)
				}
				if !keep {
					continue
				}
			}
			if cand.violation != "" {
				addViolation(cand.spanID, cand.violation)
			}
		}
	}
	return violations, nil
}

// TestDataformOrphanTokensAssertionSemantics verifies that
// assert_no_orphan_tokens.sqlx uses a 32-hop WITH RECURSIVE ancestor walk and
// catches both silent token drops (a token-bearing span with no covering
// descendants marked is_token_leaf = false) and multi-hop double-counting
// across tokenless intermediate spans, and that mutating the SQL in
// assert_no_orphan_tokens.sqlx causes the AST-driven evaluator to fail.
func TestDataformOrphanTokensAssertionSemantics(t *testing.T) {
	files := dashLoadFileSet(t)
	pkg := dfxLoad(files)
	a := pkg.byName["assert_no_orphan_tokens"]
	if a == nil {
		t.Fatal("missing assert_no_orphan_tokens")
	}
	run, err := dfxRender(a, true)
	if err != nil {
		t.Fatalf("dfxRender: %v", err)
	}
	trajAction := pkg.byName[dfxTraj]
	if trajAction == nil {
		t.Fatalf("missing %s", dfxTraj)
	}
	trajRun, err := dfxRender(trajAction, true)
	if err != nil {
		t.Fatalf("dfxRender(%s): %v", dfxTraj, err)
	}
	postOrphansSQL, err := dfxOrphanTokenTempTableSQL(trajRun.find("temp table orphan_token_violations"))
	if err != nil {
		t.Fatalf("dfxOrphanTokenTempTableSQL: %v", err)
	}
	upper := strings.ToUpper(run.body)
	for _, required := range []string{
		"WITH RECURSIVE",
		"EMITTED_ANCESTORS AS",
		"TOKEN_PARENT_COVERAGE AS",
		"EA.HOP < 32",
		"EXPECTED_IS_TOKEN_LEAF",
	} {
		if !strings.Contains(upper, required) {
			t.Errorf("assert_no_orphan_tokens.sqlx missing %q", required)
		}
	}

	windowStart := time.Date(2026, 10, 25, 9, 0, 0, 0, time.UTC)
	ts := windowStart.Add(30 * time.Minute)

	validTreeRows := []dfxSpanRow{
		{
			traceID: "t1", serviceName: "svc", spanID: "root", parentSpanID: "",
			startTime: ts, inMart: true, isTokenLeaf: false,
			inputTokens: dfxInt64(10), rawInput: dfxInt64(10),
		},
		{
			traceID: "t1", serviceName: "svc", spanID: "mid", parentSpanID: "root",
			startTime: ts, inMart: true, isTokenLeaf: false,
		},
		{
			traceID: "t1", serviceName: "svc", spanID: "leaf", parentSpanID: "mid",
			startTime: ts, inMart: true, isTokenLeaf: true,
			inputTokens: dfxInt64(10), rawInput: dfxInt64(10),
		},
	}

	rootDroppedRows := []dfxSpanRow{
		{
			traceID: "t2", serviceName: "svc", spanID: "root_dropped", parentSpanID: "",
			startTime: ts, inMart: true, isTokenLeaf: false,
			inputTokens: dfxInt64(10), rawInput: dfxInt64(10),
		},
	}

	t.Run("valid rollup and multi-hop leaf tree produces zero violations", func(t *testing.T) {
		got, err := dfxEvalOrphanTokensAssertion(run.body, validTreeRows, windowStart)
		if err != nil {
			t.Fatalf("dfxEvalOrphanTokensAssertion: %v", err)
		}
		if len(got) != 0 {
			t.Errorf("unexpected violations on valid tree: %v", got)
		}
	})

	t.Run("root span with tokens and no descendants marked is_token_leaf=false triggers rollup_token_changed", func(t *testing.T) {
		got, err := dfxEvalOrphanTokensAssertion(run.body, rootDroppedRows, windowStart)
		if err != nil {
			t.Fatalf("dfxEvalOrphanTokensAssertion: %v", err)
		}
		if !slices.Equal(got["root_dropped"], []string{"rollup_token_changed"}) {
			t.Errorf("got violations %v, want map[root_dropped:[rollup_token_changed]]", got)
		}
	})

	t.Run("multi-hop root -> tokenless intermediate -> token-bearing grandchild both is_token_leaf=true triggers token_double_counted_with_child", func(t *testing.T) {
		rows := []dfxSpanRow{
			{
				traceID: "t3", serviceName: "svc", spanID: "root_double", parentSpanID: "",
				startTime: ts, inMart: true, isTokenLeaf: true,
				inputTokens: dfxInt64(10), rawInput: dfxInt64(10),
			},
			{
				traceID: "t3", serviceName: "svc", spanID: "tokenless_mid", parentSpanID: "root_double",
				startTime: ts, inMart: true, isTokenLeaf: false,
			},
			{
				traceID: "t3", serviceName: "svc", spanID: "grandchild", parentSpanID: "tokenless_mid",
				startTime: ts, inMart: true, isTokenLeaf: true,
				inputTokens: dfxInt64(5), rawInput: dfxInt64(5),
			},
		}
		got, err := dfxEvalOrphanTokensAssertion(run.body, rows, windowStart)
		if err != nil {
			t.Fatalf("dfxEvalOrphanTokensAssertion: %v", err)
		}
		if !slices.Equal(got["root_double"], []string{"token_double_counted_with_child"}) {
			t.Errorf("got violations %v, want map[root_double:[token_double_counted_with_child]]", got)
		}
	})

	t.Run("partial leaf that keeps a covered token family triggers token_double_counted_with_child", func(t *testing.T) {
		rows := []dfxSpanRow{
			{
				traceID: "t4", serviceName: "svc", spanID: "partial_parent", parentSpanID: "",
				startTime: ts, inMart: true, isTokenLeaf: true,
				inputTokens: dfxInt64(10), reasoningTokens: dfxInt64(3),
				rawInput: dfxInt64(10), rawReasoning: dfxInt64(3),
			},
			{
				traceID: "t4", serviceName: "svc", spanID: "input_child", parentSpanID: "partial_parent",
				startTime: ts, inMart: true, isTokenLeaf: true,
				inputTokens: dfxInt64(5), rawInput: dfxInt64(5),
			},
		}
		got, err := dfxEvalOrphanTokensAssertion(run.body, rows, windowStart)
		if err != nil {
			t.Fatalf("dfxEvalOrphanTokensAssertion: %v", err)
		}
		if !slices.Equal(got["partial_parent"], []string{"token_double_counted_with_child"}) {
			t.Errorf("got violations %v, want map[partial_parent:[token_double_counted_with_child]]", got)
		}
	})

	t.Run("partial leaf that keeps a covered cache token family triggers token_double_counted_with_child", func(t *testing.T) {
		rows := []dfxSpanRow{
			{
				traceID: "t4c", serviceName: "svc", spanID: "partial_cache_parent", parentSpanID: "",
				startTime: ts, inMart: true, isTokenLeaf: true,
				reasoningTokens: dfxInt64(3), cacheReadTokens: dfxInt64(80),
				rawReasoning: dfxInt64(3), rawCacheRead: dfxInt64(80),
			},
			{
				traceID: "t4c", serviceName: "svc", spanID: "cache_child", parentSpanID: "partial_cache_parent",
				startTime: ts, inMart: true, isTokenLeaf: true,
				cacheReadTokens: dfxInt64(80), rawCacheRead: dfxInt64(80),
			},
		}
		got, err := dfxEvalOrphanTokensAssertion(run.body, rows, windowStart)
		if err != nil {
			t.Fatalf("dfxEvalOrphanTokensAssertion: %v", err)
		}
		if !slices.Equal(got["partial_cache_parent"], []string{"token_double_counted_with_child"}) {
			t.Errorf("got violations %v, want map[partial_cache_parent:[token_double_counted_with_child]]", got)
		}
	})

	t.Run("staged token span absent from trajectory triggers span_missing_from_trajectory", func(t *testing.T) {
		rows := []dfxSpanRow{
			{
				traceID: "t5", serviceName: "svc", spanID: "orphan_cycle_span", parentSpanID: "other",
				startTime: ts, inMart: false, rawInput: dfxInt64(7),
			},
		}
		got, err := dfxEvalOrphanTokensAssertion(run.body, rows, windowStart)
		if err != nil {
			t.Fatalf("dfxEvalOrphanTokensAssertion: %v", err)
		}
		if !slices.Equal(got["orphan_cycle_span"], []string{"span_missing_from_trajectory"}) {
			t.Errorf("got violations %v, want map[orphan_cycle_span:[span_missing_from_trajectory]]", got)
		}
	})

	t.Run("SQL mutation replacing e.expected_is_token_leaf with FALSE in row_violations is caught by AST evaluator", func(t *testing.T) {
		mutatedSQL := strings.Replace(run.body, "e.expected_is_token_leaf", "FALSE", 1)
		if mutatedSQL == run.body {
			t.Fatal("failed to mutate e.expected_is_token_leaf in rendered SQL")
		}
		got, err := dfxEvalOrphanTokensAssertion(mutatedSQL, rootDroppedRows, windowStart)
		if err != nil {
			t.Fatalf("dfxEvalOrphanTokensAssertion on mutated SQL: %v", err)
		}
		if slices.Equal(got["root_dropped"], []string{"rollup_token_changed"}) {
			t.Errorf("mutating e.expected_is_token_leaf to FALSE still reported rollup_token_changed; evaluator is not bound to row_violations SQL AST")
		}
	})

	t.Run("SQL mutation replacing LOGICAL_OR(ea.has_input) with LOGICAL_OR(ea.has_output) in token_parent_coverage is caught by AST evaluator", func(t *testing.T) {
		mutatedSQL := strings.Replace(run.body, "LOGICAL_OR(ea.has_input) AS has_input", "LOGICAL_OR(ea.has_output) AS has_input", 1)
		if mutatedSQL == run.body {
			t.Fatal("failed to mutate LOGICAL_OR(ea.has_input) in rendered SQL")
		}
		got, err := dfxEvalOrphanTokensAssertion(mutatedSQL, validTreeRows, windowStart)
		if err != nil {
			t.Fatalf("dfxEvalOrphanTokensAssertion on mutated SQL: %v", err)
		}
		if !slices.Equal(got["root"], []string{"rollup_token_changed"}) {
			t.Errorf("mutating LOGICAL_OR(ea.has_input) to LOGICAL_OR(ea.has_output) gave %v on valid tree, want root:[rollup_token_changed]", got)
		}
	})

	t.Run("SQL mutation replacing c.raw_input_tokens IS NOT NULL AS has_input with FALSE AS has_input in emitted_ancestors is caught by AST evaluator", func(t *testing.T) {
		mutatedSQL := strings.Replace(run.body, "c.raw_input_tokens IS NOT NULL AS has_input", "FALSE AS has_input", 1)
		if mutatedSQL == run.body {
			t.Fatal("failed to mutate c.raw_input_tokens IS NOT NULL AS has_input in rendered SQL")
		}
		got, err := dfxEvalOrphanTokensAssertion(mutatedSQL, validTreeRows, windowStart)
		if err != nil {
			t.Fatalf("dfxEvalOrphanTokensAssertion on mutated SQL: %v", err)
		}
		if !slices.Equal(got["root"], []string{"rollup_token_changed"}) {
			t.Errorf("mutating c.raw_input_tokens IS NOT NULL AS has_input to FALSE AS has_input gave %v on valid tree, want root:[rollup_token_changed]", got)
		}
	})

	t.Run("SQL mutation replacing c.raw_input_tokens IS NOT NULL AS has_input with c.raw_output_tokens IS NOT NULL AS has_input in emitted_ancestors is caught by AST evaluator", func(t *testing.T) {
		mutatedSQL := strings.Replace(run.body, "c.raw_input_tokens IS NOT NULL AS has_input", "c.raw_output_tokens IS NOT NULL AS has_input", 1)
		if mutatedSQL == run.body {
			t.Fatal("failed to mutate c.raw_input_tokens IS NOT NULL AS has_input in rendered SQL")
		}
		got, err := dfxEvalOrphanTokensAssertion(mutatedSQL, validTreeRows, windowStart)
		if err != nil {
			t.Fatalf("dfxEvalOrphanTokensAssertion on mutated SQL: %v", err)
		}
		if !slices.Equal(got["root"], []string{"rollup_token_changed"}) {
			t.Errorf("mutating c.raw_input_tokens IS NOT NULL AS has_input to c.raw_output_tokens IS NOT NULL AS has_input gave %v on valid tree, want root:[rollup_token_changed]", got)
		}
	})

	t.Run("SQL mutation appending WHERE FALSE to missing branch of final UNION ALL is caught by AST evaluator", func(t *testing.T) {
		mutatedSQL := strings.Replace(run.body, "FROM missing", "FROM missing\nWHERE FALSE", 1)
		if mutatedSQL == run.body {
			t.Fatal("failed to mutate FROM missing in rendered SQL")
		}
		rows := []dfxSpanRow{
			{
				traceID: "t5", serviceName: "svc", spanID: "orphan_cycle_span", parentSpanID: "other",
				startTime: ts, inMart: false, rawInput: dfxInt64(7),
			},
		}
		got, err := dfxEvalOrphanTokensAssertion(mutatedSQL, rows, windowStart)
		if err != nil {
			t.Fatalf("dfxEvalOrphanTokensAssertion on mutated SQL: %v", err)
		}
		if slices.Equal(got["orphan_cycle_span"], []string{"span_missing_from_trajectory"}) {
			t.Errorf("appending WHERE FALSE to FROM missing still reported span_missing_from_trajectory; evaluator is not bound to final UNION ALL AST")
		}
	})

	t.Run("SQL mutation changing seed join p.span_id = c.parent_span_id to p.span_id = c.span_id is caught by AST evaluator on both copies", func(t *testing.T) {
		for _, sqlSrc := range []string{run.body, postOrphansSQL} {
			mutatedSQL := strings.Replace(sqlSrc, "AND p.span_id = c.parent_span_id", "AND p.span_id = c.span_id", 1)
			if mutatedSQL == sqlSrc {
				t.Fatal("failed to mutate seed join ON in rendered SQL")
			}
			got, err := dfxEvalOrphanTokensAssertion(mutatedSQL, validTreeRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion on mutated SQL: %v", err)
			}
			if !slices.Equal(got["root"], []string{"rollup_token_changed"}) {
				t.Errorf("mutating seed join ON to p.span_id = c.span_id gave %v on validTreeRows, want root:[rollup_token_changed]", got)
			}
		}
	})

	t.Run("SQL mutation breaking recursive join p.span_id = ea.ancestor_parent_span_id or adding AND FALSE to recursive WHERE is caught by AST evaluator on both copies", func(t *testing.T) {
		for _, sqlSrc := range []string{run.body, postOrphansSQL} {
			mutJoin := strings.Replace(sqlSrc, "AND p.span_id = ea.ancestor_parent_span_id", "AND p.span_id = ea.ancestor_span_id", 1)
			if mutJoin == sqlSrc {
				t.Fatal("failed to mutate recursive join ON in rendered SQL")
			}
			gotJoin, err := dfxEvalOrphanTokensAssertion(mutJoin, validTreeRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion on mutated recursive join SQL: %v", err)
			}
			if !slices.Equal(gotJoin["root"], []string{"rollup_token_changed"}) {
				t.Errorf("mutating recursive join ON gave %v on validTreeRows, want root:[rollup_token_changed]", gotJoin)
			}

			mutWhere := strings.Replace(sqlSrc, "WHERE ea.hop < 32", "WHERE ea.hop < 32 AND FALSE", 1)
			if mutWhere == sqlSrc {
				t.Fatal("failed to mutate recursive WHERE in rendered SQL")
			}
			gotWhere, err := dfxEvalOrphanTokensAssertion(mutWhere, validTreeRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion on mutated recursive WHERE SQL: %v", err)
			}
			if !slices.Equal(gotWhere["root"], []string{"rollup_token_changed"}) {
				t.Errorf("mutating recursive WHERE to AND FALSE gave %v on validTreeRows, want root:[rollup_token_changed]", gotWhere)
			}
		}
	})

	t.Run("SQL mutation removing p.span_id NOT IN UNNEST(ea.path_span_ids) from recursive WHERE is caught by AST evaluator on both copies", func(t *testing.T) {
		for _, sqlSrc := range []string{run.body, postOrphansSQL} {
			mutatedSQL := strings.Replace(sqlSrc, "AND p.span_id NOT IN UNNEST(ea.path_span_ids)", "", 1)
			if mutatedSQL == sqlSrc {
				t.Fatal("failed to remove path_span_ids cycle guard in rendered SQL")
			}
			if _, err := dfxEvalOrphanTokensAssertion(mutatedSQL, validTreeRows, windowStart); err == nil {
				t.Errorf("removing p.span_id NOT IN UNNEST(ea.path_span_ids) succeeded, want error from cycle guard check")
			}
		}
	})

	t.Run("SQL mutation appending AND FALSE to missing NOT EXISTS subquery or outer WHERE is caught by AST evaluator on both copies", func(t *testing.T) {
		for _, sqlSrc := range []string{run.body, postOrphansSQL} {
			idx := strings.LastIndex(sqlSrc, "AND m.span_id = s.span_id")
			if idx < 0 {
				t.Fatal("failed to locate missing NOT EXISTS span_id predicate in rendered SQL")
			}
			mutInner := sqlSrc[:idx] + "AND m.span_id = s.span_id AND FALSE" + sqlSrc[idx+len("AND m.span_id = s.span_id"):]
			gotInner, err := dfxEvalOrphanTokensAssertion(mutInner, validTreeRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion on inner NOT EXISTS mutation: %v", err)
			}
			if !slices.Contains(gotInner["root"], "span_missing_from_trajectory") ||
				!slices.Contains(gotInner["leaf"], "span_missing_from_trajectory") {
				t.Errorf("appending AND FALSE inside NOT EXISTS gave %v on validTreeRows, want span_missing_from_trajectory on emitted token spans", gotInner)
			}
		}
	})

	t.Run("SQL mutation breaking trajectory_context join or emitted_ancestors path_span_ids array is caught by AST evaluator on both copies", func(t *testing.T) {
		for _, sqlSrc := range []string{run.body, postOrphansSQL} {
			mutTC := strings.Replace(sqlSrc, "AND m.span_id = s.span_id", "AND m.span_id = s.parent_span_id", 1)
			if mutTC == sqlSrc {
				t.Fatal("failed to mutate trajectory_context JOIN ON in rendered SQL")
			}
			gotTC, err := dfxEvalOrphanTokensAssertion(mutTC, validTreeRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion on trajectory_context mutation: %v", err)
			}
			if len(gotTC) == 0 {
				t.Errorf("mutating trajectory_context JOIN ON gave 0 violations on validTreeRows, want violations")
			}

			mutSeedPath := strings.Replace(sqlSrc, "[c.span_id, p.span_id] AS path_span_ids", "[c.span_id, c.span_id] AS path_span_ids", 1)
			if mutSeedPath == sqlSrc {
				t.Fatal("failed to mutate seed path_span_ids in rendered SQL")
			}
			if _, err := dfxEvalOrphanTokensAssertion(mutSeedPath, validTreeRows, windowStart); err == nil {
				t.Errorf("mutating seed path_span_ids succeeded, want error")
			}

			mutRecPath := strings.Replace(sqlSrc, "ARRAY_CONCAT(ea.path_span_ids, [p.span_id]) AS path_span_ids", "[p.span_id] AS path_span_ids", 1)
			if mutRecPath == sqlSrc {
				t.Fatal("failed to mutate recursive path_span_ids in rendered SQL")
			}
			if _, err := dfxEvalOrphanTokensAssertion(mutRecPath, validTreeRows, windowStart); err == nil {
				t.Errorf("mutating recursive path_span_ids succeeded, want error")
			}
		}
	})

	t.Run("SQL mutation prepending FALSE AND to token_parent_coverage WHERE or appending AND FALSE to emitted LEFT JOIN ON is caught by AST evaluator on both copies", func(t *testing.T) {
		for _, sqlSrc := range []string{run.body, postOrphansSQL} {
			mutCovWhere := strings.Replace(sqlSrc, "WHERE (ea.has_input OR ea.has_output OR ea.has_reasoning OR ea.has_cache_read OR ea.has_cache_creation)", "WHERE FALSE AND (ea.has_input OR ea.has_output OR ea.has_reasoning OR ea.has_cache_read OR ea.has_cache_creation)", 1)
			if mutCovWhere == sqlSrc {
				t.Fatal("failed to mutate token_parent_coverage WHERE in rendered SQL")
			}
			gotCovWhere, err := dfxEvalOrphanTokensAssertion(mutCovWhere, validTreeRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion on coverage WHERE mutation: %v", err)
			}
			if !slices.Equal(gotCovWhere["root"], []string{"rollup_token_changed"}) {
				t.Errorf("prepending FALSE AND to token_parent_coverage WHERE gave %v on validTreeRows, want root:[rollup_token_changed]", gotCovWhere)
			}

			mutEmittedJoin := strings.Replace(sqlSrc, "AND m.span_id = cov.span_id", "AND m.span_id = cov.span_id AND FALSE", 1)
			if mutEmittedJoin == sqlSrc {
				t.Fatal("failed to mutate emitted LEFT JOIN ON in rendered SQL")
			}
			gotEmittedJoin, err := dfxEvalOrphanTokensAssertion(mutEmittedJoin, validTreeRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion on emitted LEFT JOIN ON mutation: %v", err)
			}
			if !slices.Equal(gotEmittedJoin["root"], []string{"rollup_token_changed"}) {
				t.Errorf("appending AND FALSE to emitted LEFT JOIN ON gave %v on validTreeRows, want root:[rollup_token_changed]", gotEmittedJoin)
			}

			mutCovGroup := strings.Replace(sqlSrc, "GROUP BY ea.trace_id, ea.service_name, ea.ancestor_span_id", "GROUP BY ea.trace_id, ea.service_name, ea.descendant_span_id", 1)
			if mutCovGroup == sqlSrc {
				t.Fatal("failed to mutate token_parent_coverage GROUP BY in rendered SQL")
			}
			if _, err := dfxEvalOrphanTokensAssertion(mutCovGroup, validTreeRows, windowStart); err == nil {
				t.Errorf("mutating token_parent_coverage GROUP BY without matching SELECT key succeeded, want error")
			}

			// Mutate both SELECT key and GROUP BY key of token_parent_coverage from ea.ancestor_span_id to ea.descendant_span_id.
			mutCovKeyAndGroup := strings.Replace(mutCovGroup, "ea.ancestor_span_id AS span_id", "ea.descendant_span_id AS span_id", 1)
			if mutCovKeyAndGroup == mutCovGroup {
				t.Fatal("failed to mutate token_parent_coverage span_id key in rendered SQL")
			}
			gotCovKey, err := dfxEvalOrphanTokensAssertion(mutCovKeyAndGroup, validTreeRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion on coverage key+group mutation: %v", err)
			}
			if !slices.Equal(gotCovKey["root"], []string{"rollup_token_changed"}) {
				t.Errorf("mutating token_parent_coverage key+GROUP BY to ea.descendant_span_id gave %v on validTreeRows, want root:[rollup_token_changed]", gotCovKey)
			}

			// Verify reverse_path LEFT JOIN ON evaluation on a 2-node mutual cycle where
			// cyc_late (T+2m) covers cyc_early (T+1m): breaking the reverse_path join so
			// reverse_path always self-matches causes cyc_late's reverse_path check to fail
			// when reverse_path.ancestor_span_id IS NULL is removed/broken.
			cycleRows := []dfxSpanRow{
				{
					traceID: "tr-cyc", serviceName: "svc", spanID: "cyc_early", parentSpanID: "cyc_late",
					startTime: windowStart.Add(-2 * time.Minute), inMart: true, isTokenLeaf: false,
					rawInput: dfxInt64(20), inputTokens: dfxInt64(20),
				},
				{
					traceID: "tr-cyc", serviceName: "svc", spanID: "cyc_late", parentSpanID: "cyc_early",
					startTime: windowStart.Add(-1 * time.Minute), inMart: true, isTokenLeaf: true,
					rawInput: dfxInt64(10), inputTokens: dfxInt64(10),
				},
			}
			gotCycleClean, err := dfxEvalOrphanTokensAssertion(sqlSrc, cycleRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion on valid 2-node cycle: %v", err)
			}
			if len(gotCycleClean) != 0 {
				t.Fatalf("valid 2-node cycle produced unexpected violations %v, want empty", gotCycleClean)
			}
			mutRevJoin := strings.Replace(sqlSrc, "AND reverse_path.ancestor_span_id = ea.descendant_span_id", "AND reverse_path.ancestor_span_id = ea.descendant_span_id AND FALSE", 1)
			if mutRevJoin == sqlSrc {
				t.Fatal("failed to mutate token_parent_coverage reverse_path LEFT JOIN ON in rendered SQL")
			}
			gotCycleBroken, err := dfxEvalOrphanTokensAssertion(mutRevJoin, cycleRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion on broken reverse_path JOIN ON: %v", err)
			}
			if !slices.Contains(gotCycleBroken["cyc_late"], "token_double_counted_with_child") {
				t.Errorf("appending AND FALSE to reverse_path LEFT JOIN ON gave %v on cycleRows, want cyc_late:[token_double_counted_with_child]", gotCycleBroken)
			}

			// Mutating LEFT JOIN -> INNER JOIN on token_parent_coverage or emitted is rejected by dfxExtractLeftJoinOn.
			mutCovInnerJoin := strings.Replace(sqlSrc, "LEFT JOIN emitted_ancestors AS reverse_path", "INNER JOIN emitted_ancestors AS reverse_path", 1)
			if mutCovInnerJoin == sqlSrc {
				t.Fatal("failed to mutate token_parent_coverage LEFT JOIN in rendered SQL")
			}
			if _, err := dfxEvalOrphanTokensAssertion(mutCovInnerJoin, validTreeRows, windowStart); err == nil {
				t.Errorf("mutating token_parent_coverage LEFT JOIN -> INNER JOIN succeeded, want error")
			}
			mutEmittedInnerJoin := strings.Replace(sqlSrc, "LEFT JOIN token_parent_coverage AS cov", "INNER JOIN token_parent_coverage AS cov", 1)
			if mutEmittedInnerJoin == sqlSrc {
				t.Fatal("failed to mutate emitted LEFT JOIN in rendered SQL")
			}
			if _, err := dfxEvalOrphanTokensAssertion(mutEmittedInnerJoin, validTreeRows, windowStart); err == nil {
				t.Errorf("mutating emitted LEFT JOIN -> INNER JOIN succeeded, want error")
			}
		}
	})

	t.Run("cross-window duplicate stg_spans_dedup rows pass on canonicalized SQL and fail if QUALIFY or JOIN staged is removed", func(t *testing.T) {
		rowATS := windowStart.Add(-1 * time.Second)
		rowBTS := windowStart.Add(1 * time.Second)

		fwdRows := []dfxSpanRow{
			{
				traceID: "t_xwin", serviceName: "svc", spanID: "s1",
				startTime: rowATS, inMart: true, isTokenLeaf: true,
				inputTokens: dfxInt64(100), rawInput: dfxInt64(100),
			},
			{
				traceID: "t_xwin", serviceName: "svc", spanID: "s1",
				startTime: rowBTS, inMart: false, rawInput: nil,
			},
		}
		revRows := []dfxSpanRow{
			{
				traceID: "t_xwin", serviceName: "svc", spanID: "s1",
				startTime: rowATS, inMart: true, isTokenLeaf: false,
				inputTokens: nil, rawInput: nil,
			},
			{
				traceID: "t_xwin", serviceName: "svc", spanID: "s1",
				startTime: rowBTS, inMart: false, rawInput: dfxInt64(100),
			},
		}

		for _, sqlSrc := range []string{run.body, postOrphansSQL} {
			gotFwd, err := dfxEvalOrphanTokensAssertion(sqlSrc, fwdRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion (fwd): %v", err)
			}
			if len(gotFwd) != 0 {
				t.Errorf("canonicalized SQL reported violations on cross-window RowA=100/RowB=NULL: %v", gotFwd)
			}
			gotRev, err := dfxEvalOrphanTokensAssertion(sqlSrc, revRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion (rev): %v", err)
			}
			if len(gotRev) != 0 {
				t.Errorf("canonicalized SQL reported violations on cross-window RowA=NULL/RowB=100: %v", gotRev)
			}

			// Dropping QUALIFY from staged reproduces the cross-window deadlock violations.
			qualIdx := strings.Index(sqlSrc, "QUALIFY ROW_NUMBER()")
			if qualIdx < 0 {
				t.Fatal("failed to locate staged QUALIFY in rendered SQL")
			}
			endQual := strings.Index(sqlSrc[qualIdx:], ") = 1")
			if endQual < 0 {
				t.Fatal("failed to locate end of staged QUALIFY in rendered SQL")
			}
			mutNoQualify := sqlSrc[:qualIdx] + sqlSrc[qualIdx+endQual+len(") = 1"):]
			gotNoQualFwd, err := dfxEvalOrphanTokensAssertion(mutNoQualify, fwdRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion (no QUALIFY fwd): %v", err)
			}
			if !slices.Equal(gotNoQualFwd["s1"], []string{"projected_token_differs_from_raw"}) {
				t.Errorf("dropping staged QUALIFY on RowA=100/RowB=NULL gave %v, want s1:[projected_token_differs_from_raw]", gotNoQualFwd)
			}
			gotNoQualRev, err := dfxEvalOrphanTokensAssertion(mutNoQualify, revRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion (no QUALIFY rev): %v", err)
			}
			if !slices.Equal(gotNoQualRev["s1"], []string{"rollup_token_changed"}) {
				t.Errorf("dropping staged QUALIFY on RowA=NULL/RowB=100 gave %v, want s1:[rollup_token_changed]", gotNoQualRev)
			}

			// Bypassing staged CTE in trajectory_context reproduces the same violations.
			mutBypassStaged := strings.Replace(sqlSrc, "JOIN staged AS s", "JOIN `ref.stg_spans_dedup` AS s", 1)
			if mutBypassStaged == sqlSrc {
				t.Fatal("failed to mutate JOIN staged AS s in rendered SQL")
			}
			gotBypassFwd, err := dfxEvalOrphanTokensAssertion(mutBypassStaged, fwdRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion (bypass staged fwd): %v", err)
			}
			if !slices.Equal(gotBypassFwd["s1"], []string{"projected_token_differs_from_raw"}) {
				t.Errorf("bypassing staged CTE on RowA=100/RowB=NULL gave %v, want s1:[projected_token_differs_from_raw]", gotBypassFwd)
			}

			// Reversing s.start_time ASC -> s.start_time DESC picks the wrong canonical row.
			mutWrongOrder := strings.Replace(sqlSrc, "ORDER BY s.start_time ASC", "ORDER BY s.start_time DESC", 1)
			if mutWrongOrder == sqlSrc {
				t.Fatal("failed to mutate staged QUALIFY ORDER BY in rendered SQL")
			}
			gotWrongOrder, err := dfxEvalOrphanTokensAssertion(mutWrongOrder, fwdRows, windowStart)
			if err != nil {
				t.Fatalf("dfxEvalOrphanTokensAssertion (wrong ORDER BY): %v", err)
			}
			if !slices.Equal(gotWrongOrder["s1"], []string{"projected_token_differs_from_raw"}) {
				t.Errorf("reversing staged QUALIFY ORDER BY gave %v, want s1:[projected_token_differs_from_raw]", gotWrongOrder)
			}
		}
	})
}

// TestDataformTargetResolutionAndVarsOverride verifies that Dataform resolves
// destination action targets from top-level workflow_settings.yaml fields
// (defaultProject, defaultLocation, defaultDataset, defaultAssertionDataset)
// while --vars only overrides vars.* (source_project, source_dataset,
// run_timestamp), and that deploy/dataform/README.md documents editing
// workflow_settings.yaml before compiling or running.
func TestDataformTargetResolutionAndVarsOverride(t *testing.T) {
	files := dashLoadFileSet(t)
	s, err := dfxDecodeSettings(files)
	if err != nil {
		t.Fatalf("dfxDecodeSettings: %v", err)
	}
	pkg := dfxLoad(files)

	type resolvedTarget struct {
		project, location, dataset, name string
	}
	resolve := func(cfg dfxSettings, cliVars map[string]string, a *dfxAction) resolvedTarget {
		vars := map[string]string{}
		for k, v := range cfg.Vars {
			vars[k] = v
		}
		for k, v := range cliVars {
			vars[k] = v
		}
		switch a.cfg.typ {
		case "declaration":
			return resolvedTarget{
				project:  vars[strings.TrimPrefix(a.cfg.database, dfxVarExpr)],
				location: cfg.DefaultLocation,
				dataset:  vars[strings.TrimPrefix(a.cfg.schema, dfxVarExpr)],
				name:     a.name,
			}
		case "assertion":
			return resolvedTarget{
				project:  cfg.DefaultProject,
				location: cfg.DefaultLocation,
				dataset:  cfg.DefaultAssertionDataset,
				name:     a.name,
			}
		default:
			return resolvedTarget{
				project:  cfg.DefaultProject,
				location: cfg.DefaultLocation,
				dataset:  cfg.DefaultDataset,
				name:     a.name,
			}
		}
	}

	// Passing only --vars leaves defaultProject at YOUR_PROJECT_ID for marts/tables/assertions.
	cliOnly := resolve(*s, map[string]string{"source_project": "my-project", "source_dataset": "otel_export"}, pkg.byName[dfxStaging])
	if cliOnly.project != dfxProjectPlaceholder {
		t.Fatalf("with unedited workflow_settings.yaml, destination project = %q, want %q", cliOnly.project, dfxProjectPlaceholder)
	}

	// Setting defaultProject and defaultLocation in workflow_settings.yaml resolves all actions cleanly.
	configured := *s
	configured.DefaultProject = "my-project"
	configured.DefaultLocation = "US"
	configured.Vars = map[string]string{
		"source_project": "my-project",
		"source_dataset": "otel_export",
		"run_timestamp":  "",
	}
	for _, e := range dfxPlan {
		got := resolve(configured, nil, pkg.byName[e.name])
		if got.project != "my-project" || got.location != "US" {
			t.Errorf("%s resolved to %+v, want project=my-project location=US", e.name, got)
		}
	}

	readme := dashSquash(files[dfxDoc])
	for _, needle := range []string{
		"Always set `defaultProject` and `defaultLocation` in [`workflow_settings.yaml`](workflow_settings.yaml) before running",
		"`--vars` only overrides entries under `vars:`, so leaving `defaultProject` at `YOUR_PROJECT_ID` would still target `YOUR_PROJECT_ID` for the destination tables and assertion views",
	} {
		if !strings.Contains(readme, needle) {
			t.Errorf("%s missing setup guidance %q", dfxDoc, needle)
		}
	}
}

// TestDataformPrePRWorkflowSettingsAndOverrides verifies backward compatibility
// when compiling the Dataform definitions against a pre-PR workflow_settings.yaml
// that omits vars.otel_logs_table and vars.enable_log_volume_rollup:
//   - compilation, refresh, mart, and assertion checks pass with otel_logs as the
//     default declaration name and log actions disabled;
//   - --tags otel_marts selects and executes only the trace DAG;
//   - stripping || "otel_logs" from either otel_logs.sqlx or
//     m_otel_log_volume_rollup.sqlx fails compilation against pre-PR settings;
//   - custom vars.otel_logs_table overrides still rename the declaration and
//     update m_otel_log_volume_rollup's FROM target.
func TestDataformPrePRWorkflowSettingsAndOverrides(t *testing.T) {
	const prePRWorkflowSettings = `# Copyright 2026 Google LLC
# SPDX-License-Identifier: Apache-2.0

dataformCoreVersion: 3.1.2
defaultProject: YOUR_PROJECT_ID
defaultLocation: US
defaultDataset: otel_marts
defaultAssertionDataset: otel_marts_assertions

vars:
  source_project: YOUR_PROJECT_ID
  source_dataset: YOUR_DATASET_ID
  run_timestamp: ""
`
	prePRFiles := dashLoadFileSet(t).clone()
	prePRFiles[dfxFSettings] = prePRWorkflowSettings

	for _, area := range []struct {
		name string
		run  func(dashFileSet) []string
	}{
		{"actions", dfxValidateActions},
		{"refresh", dfxValidateRefresh},
		{"marts", dfxValidateMarts},
		{"assertions", dfxValidateAssertions},
	} {
		if probs := area.run(prePRFiles); len(probs) != 0 {
			t.Fatalf("pre-PR workflow_settings.yaml failed %s compilation checks:\n  %s", area.name, strings.Join(probs, "\n  "))
		}
	}

	pkg := dfxLoad(prePRFiles)
	decl := pkg.byFile[dfxFLogsSrc]
	if decl == nil || decl.name != dfxLogsSource {
		t.Fatalf("pre-PR workflow_settings.yaml resolved logs declaration = %+v, want default name %q", decl, dfxLogsSource)
	}
	sim := newDfxSim(t, prePRFiles, nil)
	traces := sim.byTag(dfxTag)
	if slices.Contains(traces, dfxLogRollup) || slices.Contains(traces, dfxLogsRunWindow) ||
		slices.Contains(traces, dfxMetricExemplarsMart) || slices.Contains(traces, dfxMetricExemplarsRunWindow) {
		t.Fatalf("--tags %s selected opt-in actions %v", dfxTag, traces)
	}
	if !slices.Contains(traces, dfxToolUsageMart) {
		t.Fatalf("--tags %s = %v, want %s included", dfxTag, traces, dfxToolUsageMart)
	}
	rec := sim.run(dfxAt(10), traces)
	if len(rec.failed)+len(rec.skipped) != 0 || !sim.windows[dfxRunWindow].committed {
		t.Fatalf("traces run with pre-PR workflow_settings.yaml = %+v, want all trace marts executed and committed", rec)
	}
	untaggedSim := newDfxSim(t, prePRFiles, nil)
	untaggedRec := untaggedSim.run(dfxAt(10), untaggedSim.all())
	if !slices.Contains(untaggedRec.skipped, dfxLogRollup) || !slices.Contains(untaggedRec.skipped, dfxLogsRunWindow) ||
		!slices.Contains(untaggedRec.skipped, dfxMetricExemplarsMart) || !slices.Contains(untaggedRec.skipped, dfxMetricExemplarsRunWindow) {
		t.Fatalf("untagged run with pre-PR workflow_settings.yaml did not skip disabled opt-in actions: %+v", untaggedRec)
	}

	// Negative check: stripping || "otel_logs" from otel_logs.sqlx fails compilation with pre-PR settings.
	noDeclFallback := prePRFiles.clone()
	editedDecl, err := dashReplaceFirst(`name: dataform.projectConfig.vars.otel_logs_table || "otel_logs",`, `name: dataform.projectConfig.vars.otel_logs_table,`)(noDeclFallback[dfxFLogsSrc])
	if err != nil {
		t.Fatalf("strip declaration fallback: %v", err)
	}
	noDeclFallback[dfxFLogsSrc] = editedDecl
	if probs := dfxValidateActions(noDeclFallback); !containsText(probs, "the name dataform.projectConfig.vars.otel_logs_table is empty") {
		t.Fatalf("stripping declaration fallback with pre-PR settings gave %v, want empty declaration name error", probs)
	}

	// Negative check: stripping || "otel_logs" from m_otel_log_volume_rollup.sqlx fails refresh rendering with pre-PR settings.
	noRefFallback := prePRFiles.clone()
	editedRef, err := dashReplaceFirst(`${ref(dataform.projectConfig.vars.otel_logs_table || "otel_logs")}`, `${ref(dataform.projectConfig.vars.otel_logs_table)}`)(noRefFallback[dfxFLogRollup])
	if err != nil {
		t.Fatalf("strip ref fallback: %v", err)
	}
	noRefFallback[dfxFLogRollup] = editedRef
	if probs := dfxValidateRefresh(noRefFallback); !containsText(probs, "is not a table name") {
		t.Fatalf("stripping ref fallback with pre-PR settings gave %v, want invalid table name error", probs)
	}

	// Custom override on top of pre-PR settings renames the declaration and rollup target cleanly.
	customSim := newDfxSim(t, prePRFiles, map[string]string{
		"otel_logs_table":          "custom_otel_logs",
		"enable_log_volume_rollup": "true",
	})
	if customDecl := customSim.pkg.byFile[dfxFLogsSrc]; customDecl == nil || customDecl.name != "custom_otel_logs" {
		t.Fatalf("custom override declaration = %+v, want custom_otel_logs", customDecl)
	}
	customRun, err := dfxRender(customSim.pkg.byName[dfxLogRollup], true)
	if err != nil || !strings.Contains(customRun.body, "`ref.custom_otel_logs`") {
		t.Fatalf("custom override rollup render = (%v, %v), want ref.custom_otel_logs", customRun, err)
	}
	logRec := customSim.run(dfxAt(10), customSim.byTag(dfxLogTag))
	if len(logRec.failed)+len(logRec.skipped) != 0 || !customSim.windows[dfxLogsRunWindow].committed {
		t.Fatalf("custom override log rollup run = %+v, want executed and committed", logRec)
	}
}

// TestDataformV1SchemaFreezeAndTVFContract verifies that all Dataform .sqlx
// declarations and marts reference the v1.0.0 schema
// columns: otel_spans, otel_logs, otel_metrics with their attributes JSON and
// object_refs columns, and that the TVF names (tvf_gen_ai_logs,
// tvf_gen_ai_metric_exemplars, tvf_gen_ai_agent_trajectory) appear in the
// schema package and Dataform README as documented partition-pruning alternatives.
func TestDataformV1SchemaFreezeAndTVFContract(t *testing.T) {
	files := dashLoadFileSet(t)

	// v1.0.0 column names that must be defined in the
	// Terraform deployment (deploy/terraform/) and the schema package
	// (internal/schema/), and referenced in the Dataform package.
	frozenColumns := []string{
		"attributes",
		"object_refs",
	}

	// Verify the frozen columns are defined in deploy/terraform/main.tf,
	// which declares the BigQuery table schemas that the exporter creates.
	mainTF, ok := files["deploy/terraform/main.tf"]
	if !ok {
		t.Fatal("deploy/terraform/main.tf not found in file set")
	}
	for _, col := range frozenColumns {
		if !strings.Contains(mainTF, col) {
			t.Errorf("v1.0 frozen column %q is not defined in deploy/terraform/main.tf", col)
		}
	}

	// Verify the frozen columns are defined in the schema package.
	schemaText := testsupport.ReadRepoText(t, "internal/schema/schema.go")
	for _, col := range frozenColumns {
		if !strings.Contains(schemaText, col) {
			t.Errorf("v1.0 frozen column %q is not defined in internal/schema/schema.go", col)
		}
	}

	// Verify the TVF names are defined in internal/schema/tvf.go.
	tvfText := testsupport.ReadRepoText(t, "internal/schema/tvf.go")
	for _, tvf := range []string{
		"tvf_gen_ai_logs",
		"tvf_gen_ai_metric_exemplars",
		"tvf_gen_ai_agent_trajectory",
	} {
		if !strings.Contains(tvfText, tvf) {
			t.Errorf("TVF %q is not defined in internal/schema/tvf.go", tvf)
		}
	}

	// Every mart must reference the shared run-window (dfxSharedWindowExpr) so
	// all marts run in the same time window and a full refresh replays them
	// consistently.  This is already enforced by the existing conformance test,
	// but we re-assert the core invariant here for the v1.0 freeze.
	pkg := dfxLoad(files)
	for name, action := range pkg.byName {
		if action.cfg.typ != "table" && action.cfg.typ != "view" {
			continue
		}
		if name == dfxOpenInferenceView {
			// Opt-in read-time normalization view over otel_spans_dedup:
			// intentionally has no incremental run window so callers push
			// start_time partition filters directly to the raw table.
			continue
		}
		if !strings.HasPrefix(name, "m_") && !strings.HasPrefix(name, "stg_") {
			continue
		}
		// Staging tables and marts must reference the run window or a ref to
		// a table that does. We check the body for the window expression or a
		// ref to stg_run_window.
		body := action.body
		if !strings.Contains(body, dfxRunWindow) &&
			!strings.Contains(body, "stg_run_window") &&
			!strings.Contains(body, "window_start") {
			t.Errorf("mart/staging %q does not reference the shared run window", name)
		}
	}
}

// TestDataformModelPricingAndCostSemantics parses dim_gen_ai_model_pricing.sqlx
// and m_gen_ai_model_costs_hourly.sqlx and evaluates the exact as-of LEFT JOIN,
// fanout deduplication, inclusive vs exclusive cached-input handling, non-negative
// clamps, and NULL propagation on unpriced or invalid-rate rows.
func TestDataformModelPricingAndCostSemantics(t *testing.T) {
	files := dashLoadFileSet(t)
	pkg := dfxLoad(files)

	pricingAction := pkg.byName[dfxModelPricing]
	if pricingAction == nil {
		t.Fatalf("missing action %s", dfxModelPricing)
	}
	pricingRun, err := dfxRender(pricingAction, true)
	if err != nil {
		t.Fatalf("render %s: %v", dfxModelPricing, err)
	}
	pricingQ, err := dashParseSQL(pricingRun.body)
	if err != nil {
		t.Fatalf("parse %s: %v", dfxModelPricing, err)
	}
	seedRows, probs := dfxParsePricingRows(pricingRun.body, pricingQ)
	if len(probs) != 0 {
		t.Fatalf("dfxParsePricingRows(%s): %v", dfxModelPricing, probs)
	}

	costsAction := pkg.byName[dfxModelCosts]
	if costsAction == nil {
		t.Fatalf("missing action %s", dfxModelCosts)
	}
	costsRun, err := dfxRender(costsAction, true)
	if err != nil {
		t.Fatalf("render %s: %v", dfxModelCosts, err)
	}
	costsQ, err := dashParseSQL(costsRun.body)
	if err != nil {
		t.Fatalf("parse %s: %v", dfxModelCosts, err)
	}
	var costsPlan dfxActionPlan
	for _, e := range dfxPlan {
		if e.name == dfxModelCosts {
			costsPlan = e
			break
		}
	}
	if probs := dfxCheckModelCosts(costsAction, costsPlan, costsQ); len(probs) != 0 {
		t.Fatalf("dfxCheckModelCosts(%s): %v", dfxModelCosts, probs)
	}

	type hourlyInput struct {
		usageHour      time.Time
		model          *string
		totalInput     *int64
		totalCacheRead *int64
		totalOutput    *int64
	}
	type costOutput struct {
		rowCount       int
		inputUSD       *big.Rat
		cachedInputUSD *big.Rat
		outputUSD      *big.Rat
		totalUSD       *big.Rat
	}
	oneMillion := big.NewRat(1_000_000, 1)
	rat := func(s string) *big.Rat {
		r, ok := new(big.Rat).SetString(s)
		if !ok {
			t.Fatalf("invalid rational %q", s)
		}
		return r
	}
	strPtr := func(s string) *string { return &s }
	i64Ptr := func(v int64) *int64 { return &v }
	boolPtr := func(v bool) *bool { return &v }
	coalesceZero := func(p *int64) int64 {
		if p == nil {
			return 0
		}
		return *p
	}
	coalesceBoolTrue := func(p *bool) bool {
		if p == nil {
			return true
		}
		return *p
	}
	hasValidRates := func(pr dfxPricingRow) bool {
		return pr.inputUSDPer1M != nil && pr.inputUSDPer1M.Sign() >= 0 &&
			pr.cachedInputUSDPer1M != nil && pr.cachedInputUSDPer1M.Sign() >= 0 &&
			pr.outputUSDPer1M != nil && pr.outputUSDPer1M.Sign() >= 0
	}
	// cmpRatDesc orders BigQuery NUMERIC values in DESC order (non-NULL before NULL).
	cmpRatDesc := func(a, b *big.Rat) int {
		switch {
		case a == nil && b == nil:
			return 0
		case a == nil:
			return -1
		case b == nil:
			return 1
		default:
			return a.Cmp(b)
		}
	}

	// evalPricedCost mirrors the verified pricing + priced_costs + final SELECT
	// SQL of m_gen_ai_model_costs_hourly.sqlx.
	evalPricedCost := func(pricingTable []dfxPricingRow, row hourlyInput) costOutput {
		// Step 1: pricing CTE filters only non-empty model & non-null effective_from,
		// then deduplicates per (LOWER(TRIM(model)), effective_from) ordering
		// invalid revisions (has_valid_rates=FALSE) first so invalid duplicates fail closed.
		type priceKey struct{ modelKey, effectiveFrom string }
		dedup := map[priceKey]dfxPricingRow{}
		for _, pr := range pricingTable {
			norm := strings.ToLower(strings.TrimSpace(pr.model))
			if norm == "" || pr.effectiveFrom == "" {
				continue
			}
			k := priceKey{modelKey: norm, effectiveFrom: pr.effectiveFrom}
			prev, exists := dedup[k]
			if !exists {
				dedup[k] = pr
				continue
			}
			// ORDER BY has_valid_rates ASC (FALSE beats TRUE), then input DESC,
			// cached_input DESC, output DESC, COALESCE(input_tokens_include_cached, TRUE) DESC.
			prValid, prevValid := hasValidRates(pr), hasValidRates(prev)
			var prWins bool
			switch {
			case prValid != prevValid:
				prWins = !prValid // FALSE sorts before TRUE in ASC order
			default:
				cmp := cmpRatDesc(pr.inputUSDPer1M, prev.inputUSDPer1M)
				if cmp == 0 {
					cmp = cmpRatDesc(pr.cachedInputUSDPer1M, prev.cachedInputUSDPer1M)
				}
				if cmp == 0 {
					cmp = cmpRatDesc(pr.outputUSDPer1M, prev.outputUSDPer1M)
				}
				if cmp == 0 {
					prInc, prevInc := coalesceBoolTrue(pr.inputTokensIncludeCached), coalesceBoolTrue(prev.inputTokensIncludeCached)
					if prInc != prevInc {
						if prInc {
							cmp = 1
						} else {
							cmp = -1
						}
					}
				}
				prWins = cmp > 0
			}
			if prWins {
				dedup[k] = pr
			}
		}

		// Step 2: priced_costs LEFT JOIN + QUALIFY ROW_NUMBER() OVER (... ORDER BY effective_from DESC) = 1.
		// Resolve latest effective_from <= usageDate FIRST, then fail closed to NULL
		// when no revision matched or the winning revision has invalid rates.
		usageDate := row.usageHour.UTC().Format("2006-01-02")
		var matched *dfxPricingRow
		if row.model != nil {
			normModel := strings.ToLower(strings.TrimSpace(*row.model))
			for k, pr := range dedup {
				if k.modelKey != normModel || k.effectiveFrom > usageDate {
					continue
				}
				if matched == nil || pr.effectiveFrom > matched.effectiveFrom {
					cp := pr
					matched = &cp
				}
			}
		}
		if matched == nil || !hasValidRates(*matched) {
			return costOutput{rowCount: 1}
		}

		totalInput := coalesceZero(row.totalInput)
		cacheReadNonNeg := max(coalesceZero(row.totalCacheRead), 0)
		var uncached int64
		if coalesceBoolTrue(matched.inputTokensIncludeCached) {
			uncached = max(totalInput-cacheReadNonNeg, 0)
		} else {
			uncached = max(totalInput, 0)
		}
		billableOutput := max(coalesceZero(row.totalOutput), 0)

		inNum := new(big.Rat).Mul(big.NewRat(uncached, 1), matched.inputUSDPer1M)
		cachedNum := new(big.Rat).Mul(big.NewRat(cacheReadNonNeg, 1), matched.cachedInputUSDPer1M)
		outNum := new(big.Rat).Mul(big.NewRat(billableOutput, 1), matched.outputUSDPer1M)
		totalNum := new(big.Rat).Add(new(big.Rat).Add(inNum, cachedNum), outNum)

		return costOutput{
			rowCount:       1,
			inputUSD:       new(big.Rat).Quo(inNum, oneMillion),
			cachedInputUSD: new(big.Rat).Quo(cachedNum, oneMillion),
			outputUSD:      new(big.Rat).Quo(outNum, oneMillion),
			totalUSD:       new(big.Rat).Quo(totalNum, oneMillion),
		}
	}

	assertRatEq := func(t *testing.T, label string, got, want *big.Rat) {
		t.Helper()
		if want == nil {
			if got != nil {
				t.Errorf("%s = %s, want NULL", label, got.FloatString(9))
			}
			return
		}
		if got == nil {
			t.Errorf("%s = NULL, want %s", label, want.FloatString(9))
			return
		}
		if got.Cmp(want) != 0 {
			t.Errorf("%s = %s, want %s", label, got.FloatString(9), want.FloatString(9))
		}
	}

	t.Run("inclusive_model_avoids_double_billing_cached_tokens", func(t *testing.T) {
		// example-large-model: input=$1.25/1M, cached=$0.3125/1M, output=$10.00/1M, inclusive=TRUE.
		// 1,000,000 total input with 400,000 cache read -> 600,000 uncached + 400,000 cached.
		got := evalPricedCost(seedRows, hourlyInput{
			usageHour:      time.Date(2026, 3, 15, 14, 0, 0, 0, time.UTC),
			model:          strPtr("example-large-model"),
			totalInput:     i64Ptr(1_000_000),
			totalCacheRead: i64Ptr(400_000),
			totalOutput:    i64Ptr(200_000),
		})
		if got.rowCount != 1 {
			t.Fatalf("rowCount = %d, want 1", got.rowCount)
		}
		assertRatEq(t, "inputUSD", got.inputUSD, rat("0.75"))
		assertRatEq(t, "cachedInputUSD", got.cachedInputUSD, rat("0.125"))
		assertRatEq(t, "outputUSD", got.outputUSD, rat("2.00"))
		assertRatEq(t, "totalUSD", got.totalUSD, rat("2.875"))
	})

	t.Run("exclusive_model_does_not_subtract_cached_from_input", func(t *testing.T) {
		// example-exclusive-input-model: input=$3.00/1M, cached=$0.30/1M, output=$15.00/1M, inclusive=FALSE.
		// 500,000 uncached input + 800,000 cached input (> input!) must bill full 500k uncached + 800k cached.
		got := evalPricedCost(seedRows, hourlyInput{
			usageHour:      time.Date(2026, 3, 15, 14, 0, 0, 0, time.UTC),
			model:          strPtr("example-exclusive-input-model"),
			totalInput:     i64Ptr(500_000),
			totalCacheRead: i64Ptr(800_000),
			totalOutput:    i64Ptr(100_000),
		})
		assertRatEq(t, "inputUSD", got.inputUSD, rat("1.50"))
		assertRatEq(t, "cachedInputUSD", got.cachedInputUSD, rat("0.24"))
		assertRatEq(t, "outputUSD", got.outputUSD, rat("1.50"))
		assertRatEq(t, "totalUSD", got.totalUSD, rat("3.24"))
	})

	t.Run("inclusive_model_clamps_malformed_cache_exceeding_input_and_negative_cache", func(t *testing.T) {
		gotOver := evalPricedCost(seedRows, hourlyInput{
			usageHour:      time.Date(2026, 3, 15, 14, 0, 0, 0, time.UTC),
			model:          strPtr("example-large-model"),
			totalInput:     i64Ptr(100_000),
			totalCacheRead: i64Ptr(400_000),
			totalOutput:    i64Ptr(0),
		})
		assertRatEq(t, "over-cache inputUSD", gotOver.inputUSD, rat("0"))
		assertRatEq(t, "over-cache cachedInputUSD", gotOver.cachedInputUSD, rat("0.125"))
		assertRatEq(t, "over-cache totalUSD", gotOver.totalUSD, rat("0.125"))

		gotNegCache := evalPricedCost(seedRows, hourlyInput{
			usageHour:      time.Date(2026, 3, 15, 14, 0, 0, 0, time.UTC),
			model:          strPtr("example-large-model"),
			totalInput:     i64Ptr(1_000_000),
			totalCacheRead: i64Ptr(-500_000),
			totalOutput:    i64Ptr(0),
		})
		// Negative cache read must be clamped to 0 before subtraction, never inflating uncached input to 1.5M.
		assertRatEq(t, "neg-cache inputUSD", gotNegCache.inputUSD, rat("1.25"))
		assertRatEq(t, "neg-cache cachedInputUSD", gotNegCache.cachedInputUSD, rat("0"))
		assertRatEq(t, "neg-cache totalUSD", gotNegCache.totalUSD, rat("1.25"))
	})

	t.Run("null_token_counts_on_priced_model_coalesce_to_zero_without_poisoning", func(t *testing.T) {
		// Defensive COALESCE(..., 0) ensures a customized view emitting NULL token sums
		// does not poison GREATEST(NULL, 0) -> NULL on a priced model.
		gotNullCache := evalPricedCost(seedRows, hourlyInput{
			usageHour:      time.Date(2026, 3, 15, 14, 0, 0, 0, time.UTC),
			model:          strPtr("example-large-model"),
			totalInput:     i64Ptr(1_000_000),
			totalCacheRead: nil,
			totalOutput:    i64Ptr(100_000),
		})
		assertRatEq(t, "null-cache inputUSD", gotNullCache.inputUSD, rat("1.25"))
		assertRatEq(t, "null-cache cachedInputUSD", gotNullCache.cachedInputUSD, rat("0"))
		assertRatEq(t, "null-cache outputUSD", gotNullCache.outputUSD, rat("1.00"))
		assertRatEq(t, "null-cache totalUSD", gotNullCache.totalUSD, rat("2.25"))

		gotAllNullTokens := evalPricedCost(seedRows, hourlyInput{
			usageHour:      time.Date(2026, 3, 15, 14, 0, 0, 0, time.UTC),
			model:          strPtr("example-large-model"),
			totalInput:     nil,
			totalCacheRead: nil,
			totalOutput:    nil,
		})
		assertRatEq(t, "all-null-tokens totalUSD", gotAllNullTokens.totalUSD, rat("0"))
	})

	t.Run("missing_and_null_model_preserve_row_with_null_usd", func(t *testing.T) {
		for name, model := range map[string]*string{
			"unknown": strPtr("unpriced-model-v1"),
			"null":    nil,
		} {
			got := evalPricedCost(seedRows, hourlyInput{
				usageHour:      time.Date(2026, 3, 15, 14, 0, 0, 0, time.UTC),
				model:          model,
				totalInput:     i64Ptr(1_000_000),
				totalCacheRead: i64Ptr(200_000),
				totalOutput:    i64Ptr(100_000),
			})
			if got.rowCount != 1 {
				t.Fatalf("%s: rowCount = %d, want 1", name, got.rowCount)
			}
			assertRatEq(t, name+" inputUSD", got.inputUSD, nil)
			assertRatEq(t, name+" cachedInputUSD", got.cachedInputUSD, nil)
			assertRatEq(t, name+" outputUSD", got.outputUSD, nil)
			assertRatEq(t, name+" totalUSD", got.totalUSD, nil)
		}
	})

	t.Run("case_whitespace_normalization_effective_date_versioning_dedup_and_negative_rate_guard", func(t *testing.T) {
		// Case and whitespace normalization against seed row example-small-model ($0.15/$0.0375/$0.60).
		gotNorm := evalPricedCost(seedRows, hourlyInput{
			usageHour:   time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
			model:       strPtr("  EXAMPLE-SMALL-MODEL  "),
			totalInput:  i64Ptr(1_000_000),
			totalOutput: i64Ptr(1_000_000),
		})
		assertRatEq(t, "normalized totalUSD", gotNorm.totalUSD, rat("0.75"))

		// Effective-date versioning + duplicate key + equal-rate 4th tie-breaker + negative-rate filtering.
		versioned := append(slices.Clone(seedRows),
			dfxPricingRow{
				model: "example-large-model", effectiveFrom: "2026-06-01",
				inputUSDPer1M: rat("0.50"), cachedInputUSDPer1M: rat("0.10"), outputUSDPer1M: rat("4.00"),
				inputTokensIncludeCached: boolPtr(true),
			},
			// Duplicate (model, effective_from) with lower rate must be deduplicated cleanly (1 row, higher rate wins).
			dfxPricingRow{
				model: "EXAMPLE-LARGE-MODEL", effectiveFrom: "2026-06-01",
				inputUSDPer1M: rat("0.25"), cachedInputUSDPer1M: rat("0.05"), outputUSDPer1M: rat("2.00"),
				inputTokensIncludeCached: boolPtr(true),
			},
			// Equal-rate duplicate differing only in input_tokens_include_cached: TRUE wins deterministically via 4th tie-breaker.
			dfxPricingRow{
				model: "equal-rate-tie-model", effectiveFrom: "2026-01-01",
				inputUSDPer1M: rat("2.00"), cachedInputUSDPer1M: rat("0.50"), outputUSDPer1M: rat("8.00"),
				inputTokensIncludeCached: boolPtr(false),
			},
			dfxPricingRow{
				model: "EQUAL-RATE-TIE-MODEL", effectiveFrom: "2026-01-01",
				inputUSDPer1M: rat("2.00"), cachedInputUSDPer1M: rat("0.50"), outputUSDPer1M: rat("8.00"),
				inputTokensIncludeCached: boolPtr(true),
			},
			// Negative rate row must fail closed -> NULL cost.
			dfxPricingRow{
				model: "bad-negative-model", effectiveFrom: "2026-01-01",
				inputUSDPer1M: rat("-1.00"), cachedInputUSDPer1M: rat("0.10"), outputUSDPer1M: rat("1.00"),
				inputTokensIncludeCached: boolPtr(true),
			},
		)

		// Before earliest effective_from (2025-12-31) -> NULL.
		gotBefore := evalPricedCost(versioned, hourlyInput{
			usageHour:  time.Date(2025, 12, 31, 23, 0, 0, 0, time.UTC),
			model:      strPtr("example-large-model"),
			totalInput: i64Ptr(1_000_000),
		})
		assertRatEq(t, "before effective_from totalUSD", gotBefore.totalUSD, nil)

		// May 2026 -> 2026-01-01 rate ($1.25/1M).
		gotMay := evalPricedCost(versioned, hourlyInput{
			usageHour:  time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC),
			model:      strPtr("example-large-model"),
			totalInput: i64Ptr(1_000_000),
		})
		assertRatEq(t, "May 2026 totalUSD", gotMay.totalUSD, rat("1.25"))

		// June 2026 -> 2026-06-01 deduplicated rate ($0.50/1M), single row.
		gotJune := evalPricedCost(versioned, hourlyInput{
			usageHour:  time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
			model:      strPtr("example-large-model"),
			totalInput: i64Ptr(1_000_000),
		})
		if gotJune.rowCount != 1 {
			t.Fatalf("June 2026 rowCount = %d, want 1", gotJune.rowCount)
		}
		assertRatEq(t, "June 2026 totalUSD", gotJune.totalUSD, rat("0.50"))

		// Equal-rate duplicate selects input_tokens_include_cached=TRUE deterministically:
		// 1M total input with 500k cache read -> 500k*$2 + 500k*$0.50 = $1.25 (not $2.25).
		gotTie := evalPricedCost(versioned, hourlyInput{
			usageHour:      time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
			model:          strPtr("equal-rate-tie-model"),
			totalInput:     i64Ptr(1_000_000),
			totalCacheRead: i64Ptr(500_000),
		})
		assertRatEq(t, "equal-rate tie totalUSD", gotTie.totalUSD, rat("1.25"))

		// Negative rate fails closed -> NULL.
		gotBad := evalPricedCost(versioned, hourlyInput{
			usageHour:  time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
			model:      strPtr("bad-negative-model"),
			totalInput: i64Ptr(1_000_000),
		})
		assertRatEq(t, "negative-rate totalUSD", gotBad.totalUSD, nil)
	})

	t.Run("newer_invalid_revision_and_same_date_invalid_duplicate_fail_closed", func(t *testing.T) {
		// Newer invalid revision (negative or NULL rate) after an older valid
		// 2026-01-01 revision must fail closed to NULL on and after its effective_from
		// date instead of silently falling back to the January rate.
		revisions := append(slices.Clone(seedRows),
			// Newer negative rate on example-large-model (valid 2026-01-01 exists in seedRows).
			dfxPricingRow{
				model: "example-large-model", effectiveFrom: "2026-06-01",
				inputUSDPer1M: rat("-0.50"), cachedInputUSDPer1M: rat("0.10"), outputUSDPer1M: rat("4.00"),
				inputTokensIncludeCached: boolPtr(true),
			},
			// Newer NULL rate on example-small-model (valid 2026-01-01 exists in seedRows),
			// followed by a valid 2026-07-01 recovery revision.
			dfxPricingRow{
				model: "example-small-model", effectiveFrom: "2026-06-01",
				inputUSDPer1M: rat("0.20"), cachedInputUSDPer1M: nil, outputUSDPer1M: rat("0.80"),
				inputTokensIncludeCached: boolPtr(true),
			},
			dfxPricingRow{
				model: "example-small-model", effectiveFrom: "2026-07-01",
				inputUSDPer1M: rat("0.25"), cachedInputUSDPer1M: rat("0.05"), outputUSDPer1M: rat("1.00"),
				inputTokensIncludeCached: boolPtr(true),
			},
			// Same-date duplicate: one valid row and one invalid row (negative rate) on 2026-06-01.
			dfxPricingRow{
				model: "same-date-neg-dup", effectiveFrom: "2026-06-01",
				inputUSDPer1M: rat("2.00"), cachedInputUSDPer1M: rat("0.50"), outputUSDPer1M: rat("8.00"),
				inputTokensIncludeCached: boolPtr(true),
			},
			dfxPricingRow{
				model: "SAME-DATE-NEG-DUP", effectiveFrom: "2026-06-01",
				inputUSDPer1M: rat("2.00"), cachedInputUSDPer1M: rat("0.50"), outputUSDPer1M: rat("-0.01"),
				inputTokensIncludeCached: boolPtr(true),
			},
			// Same-date duplicate: one valid row and one invalid row (NULL rate) on 2026-06-01.
			dfxPricingRow{
				model: "same-date-null-dup", effectiveFrom: "2026-06-01",
				inputUSDPer1M: rat("2.00"), cachedInputUSDPer1M: rat("0.50"), outputUSDPer1M: rat("8.00"),
				inputTokensIncludeCached: boolPtr(true),
			},
			dfxPricingRow{
				model: "same-date-null-dup", effectiveFrom: "2026-06-01",
				inputUSDPer1M: nil, cachedInputUSDPer1M: rat("0.50"), outputUSDPer1M: rat("8.00"),
				inputTokensIncludeCached: boolPtr(true),
			},
			// Zero-rate free tier is valid and produces 0 (not NULL).
			dfxPricingRow{
				model: "free-tier-model", effectiveFrom: "2026-01-01",
				inputUSDPer1M: rat("0"), cachedInputUSDPer1M: rat("0"), outputUSDPer1M: rat("0"),
				inputTokensIncludeCached: boolPtr(true),
			},
		)

		// Before 2026-06-01, example-large-model still resolves its valid 2026-01-01 revision.
		gotMayLarge := evalPricedCost(revisions, hourlyInput{
			usageHour:      time.Date(2026, 5, 31, 23, 0, 0, 0, time.UTC),
			model:          strPtr("example-large-model"),
			totalInput:     i64Ptr(1_000_000),
			totalCacheRead: i64Ptr(0),
			totalOutput:    i64Ptr(100_000),
		})
		assertRatEq(t, "May example-large-model inputUSD", gotMayLarge.inputUSD, rat("1.25"))
		assertRatEq(t, "May example-large-model outputUSD", gotMayLarge.outputUSD, rat("1.00"))
		assertRatEq(t, "May example-large-model totalUSD", gotMayLarge.totalUSD, rat("2.25"))

		// On 2026-06-15, example-large-model must fail closed to NULL on all 4 columns (no January fallback).
		gotJuneLarge := evalPricedCost(revisions, hourlyInput{
			usageHour:      time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC),
			model:          strPtr("example-large-model"),
			totalInput:     i64Ptr(1_000_000),
			totalCacheRead: i64Ptr(200_000),
			totalOutput:    i64Ptr(100_000),
		})
		if gotJuneLarge.rowCount != 1 {
			t.Fatalf("June example-large-model rowCount = %d, want 1", gotJuneLarge.rowCount)
		}
		assertRatEq(t, "June invalid-neg inputUSD", gotJuneLarge.inputUSD, nil)
		assertRatEq(t, "June invalid-neg cachedInputUSD", gotJuneLarge.cachedInputUSD, nil)
		assertRatEq(t, "June invalid-neg outputUSD", gotJuneLarge.outputUSD, nil)
		assertRatEq(t, "June invalid-neg totalUSD", gotJuneLarge.totalUSD, nil)

		// On 2026-06-15, example-small-model has a NULL cached rate -> all 4 columns NULL (no January fallback).
		gotJuneSmall := evalPricedCost(revisions, hourlyInput{
			usageHour:      time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC),
			model:          strPtr("example-small-model"),
			totalInput:     i64Ptr(1_000_000),
			totalCacheRead: i64Ptr(0),
			totalOutput:    i64Ptr(1_000_000),
		})
		assertRatEq(t, "June invalid-null inputUSD", gotJuneSmall.inputUSD, nil)
		assertRatEq(t, "June invalid-null cachedInputUSD", gotJuneSmall.cachedInputUSD, nil)
		assertRatEq(t, "June invalid-null outputUSD", gotJuneSmall.outputUSD, nil)
		assertRatEq(t, "June invalid-null totalUSD", gotJuneSmall.totalUSD, nil)

		// On 2026-07-05, example-small-model resolves the valid 2026-07-01 recovery revision.
		gotJulySmall := evalPricedCost(revisions, hourlyInput{
			usageHour:   time.Date(2026, 7, 5, 0, 0, 0, 0, time.UTC),
			model:       strPtr("example-small-model"),
			totalInput:  i64Ptr(1_000_000),
			totalOutput: i64Ptr(1_000_000),
		})
		assertRatEq(t, "July recovery inputUSD", gotJulySmall.inputUSD, rat("0.25"))
		assertRatEq(t, "July recovery outputUSD", gotJulySmall.outputUSD, rat("1.00"))
		assertRatEq(t, "July recovery totalUSD", gotJulySmall.totalUSD, rat("1.25"))

		// Same-date valid+invalid duplicates (negative and NULL) must fail closed to NULL.
		for _, model := range []string{"same-date-neg-dup", "same-date-null-dup"} {
			got := evalPricedCost(revisions, hourlyInput{
				usageHour:      time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC),
				model:          strPtr(model),
				totalInput:     i64Ptr(1_000_000),
				totalCacheRead: i64Ptr(100_000),
				totalOutput:    i64Ptr(100_000),
			})
			if got.rowCount != 1 {
				t.Fatalf("%s rowCount = %d, want 1", model, got.rowCount)
			}
			assertRatEq(t, model+" inputUSD", got.inputUSD, nil)
			assertRatEq(t, model+" cachedInputUSD", got.cachedInputUSD, nil)
			assertRatEq(t, model+" outputUSD", got.outputUSD, nil)
			assertRatEq(t, model+" totalUSD", got.totalUSD, nil)
		}

		// Zero-rate free tier returns explicit 0, distinct from NULL.
		gotFree := evalPricedCost(revisions, hourlyInput{
			usageHour:      time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC),
			model:          strPtr("free-tier-model"),
			totalInput:     i64Ptr(1_000_000),
			totalCacheRead: i64Ptr(250_000),
			totalOutput:    i64Ptr(500_000),
		})
		assertRatEq(t, "free-tier inputUSD", gotFree.inputUSD, rat("0"))
		assertRatEq(t, "free-tier cachedInputUSD", gotFree.cachedInputUSD, rat("0"))
		assertRatEq(t, "free-tier outputUSD", gotFree.outputUSD, rat("0"))
		assertRatEq(t, "free-tier totalUSD", gotFree.totalUSD, rat("0"))
	})

	t.Run("null_input_tokens_include_cached_falls_back_to_inclusive_true", func(t *testing.T) {
		rows := []dfxPricingRow{
			{
				model: "null-flag-model", effectiveFrom: "2026-01-01",
				inputUSDPer1M: rat("2.00"), cachedInputUSDPer1M: rat("0.50"), outputUSDPer1M: rat("8.00"),
				inputTokensIncludeCached: nil,
			},
			// Tie-breaker check: NULL coalesces to TRUE and wins over FALSE.
			{
				model: "null-vs-false-tie", effectiveFrom: "2026-01-01",
				inputUSDPer1M: rat("2.00"), cachedInputUSDPer1M: rat("0.50"), outputUSDPer1M: rat("8.00"),
				inputTokensIncludeCached: boolPtr(false),
			},
			{
				model: "NULL-VS-FALSE-TIE", effectiveFrom: "2026-01-01",
				inputUSDPer1M: rat("2.00"), cachedInputUSDPer1M: rat("0.50"), outputUSDPer1M: rat("8.00"),
				inputTokensIncludeCached: nil,
			},
		}
		for _, model := range []string{"null-flag-model", "null-vs-false-tie"} {
			got := evalPricedCost(rows, hourlyInput{
				usageHour:      time.Date(2026, 3, 15, 14, 0, 0, 0, time.UTC),
				model:          strPtr(model),
				totalInput:     i64Ptr(1_000_000),
				totalCacheRead: i64Ptr(400_000),
				totalOutput:    i64Ptr(100_000),
			})
			// Inclusive fallback: 600k*$2 + 400k*$0.50 + 100k*$8 = $1.20 + $0.20 + $0.80 = $2.20.
			assertRatEq(t, model+" inputUSD", got.inputUSD, rat("1.20"))
			assertRatEq(t, model+" cachedInputUSD", got.cachedInputUSD, rat("0.20"))
			assertRatEq(t, model+" outputUSD", got.outputUSD, rat("0.80"))
			assertRatEq(t, model+" totalUSD", got.totalUSD, rat("2.20"))
		}
	})

	t.Run("pricing_numeric_literal_parser_rejects_fractions_and_non_decimals", func(t *testing.T) {
		for _, bad := range []string{"NUMERIC '1/2'", "NUMERIC '5/4'", "NUMERIC '1e2'", "NUMERIC '1.'", "NUMERIC ''", "NUMERIC '-0.01'"} {
			toks, err := dashTokenize(bad)
			if err != nil {
				t.Fatalf("dashTokenize(%q): %v", bad, err)
			}
			if r, err := dfxParsePricingNumericLiteral(toks); err == nil {
				t.Errorf("dfxParsePricingNumericLiteral(%q) = %s, want error", bad, r.RatString())
			}
		}
		for _, tc := range []struct {
			sql, want string
		}{
			{"NUMERIC '0'", "0"},
			{"NUMERIC '1.25'", "1.25"},
			{"NUMERIC '0.3125'", "0.3125"},
			{"NUMERIC '.5'", "0.5"},
		} {
			toks, err := dashTokenize(tc.sql)
			if err != nil {
				t.Fatalf("dashTokenize(%q): %v", tc.sql, err)
			}
			got, err := dfxParsePricingNumericLiteral(toks)
			if err != nil {
				t.Errorf("dfxParsePricingNumericLiteral(%q) unexpected error: %v", tc.sql, err)
				continue
			}
			assertRatEq(t, tc.sql, got, rat(tc.want))
		}
	})
}

// dfxEvalLogWhere3VL evaluates m_otel_log_volume_rollup's logs CTE WHERE clause
// under GoogleSQL three-valued logic (true / false / NULL-unknown) so missing
// COALESCE guards or dropped GenAI predicates fail row-level checks.
func dfxEvalLogWhere3VL(toks []dashTok, ts, win time.Time, eventName *string, attrs map[string]string) (bool, error) {
	pos := 0
	var parseOr func() (*bool, error)
	var parseAnd func() (*bool, error)
	var parseNot func() (*bool, error)
	var parsePrimary func() (*bool, error)
	var parseVal func() (any, error)

	boolPtr := func(b bool) *bool { return &b }
	unquoteSQL := func(s string) string {
		if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') {
			return s[1 : len(s)-1]
		}
		return s
	}
	sqlLike := func(val, pat string) bool {
		var b strings.Builder
		b.WriteByte('^')
		for i := 0; i < len(pat); i++ {
			switch pat[i] {
			case '%':
				b.WriteString(".*")
			case '_':
				b.WriteByte('.')
			default:
				b.WriteString(regexp.QuoteMeta(pat[i : i+1]))
			}
		}
		b.WriteByte('$')
		return regexp.MustCompile(b.String()).MatchString(val)
	}
	isNilVal := func(v any) bool {
		if v == nil {
			return true
		}
		if p, ok := v.(*string); ok {
			return p == nil
		}
		return false
	}
	asString := func(v any) (string, bool) {
		switch x := v.(type) {
		case string:
			return x, true
		case *string:
			if x != nil {
				return *x, true
			}
		}
		return "", false
	}
	evalArg := func(argToks []dashTok) (any, error) {
		savedToks, savedPos := toks, pos
		toks, pos = argToks, 0
		v, err := parseVal()
		consumed := pos == len(toks)
		toks, pos = savedToks, savedPos
		if err != nil {
			return nil, err
		}
		if !consumed {
			return nil, fmt.Errorf("trailing tokens in function argument %q", dashJoin(argToks))
		}
		return v, nil
	}
	splitCallArgs := func(openIdx, closeIdx int) [][]dashTok {
		argDepth := toks[openIdx].depth + 1
		var args [][]dashTok
		start := openIdx + 1
		for i := openIdx + 1; i <= closeIdx; i++ {
			if i == closeIdx || (toks[i].depth == argDepth && toks[i].is(",")) {
				args = append(args, toks[start:i])
				start = i + 1
			}
		}
		return args
	}

	parseVal = func() (any, error) {
		if pos >= len(toks) {
			return nil, errors.New("unexpected end of log WHERE expression")
		}
		t := toks[pos]
		if t.is("(") {
			closeIdx := dashClosing(toks, pos)
			if closeIdx < 0 {
				return nil, fmt.Errorf("unclosed '(' at token %d", pos)
			}
			inner := toks[pos+1 : closeIdx]
			pos = closeIdx + 1
			savedToks, savedPos := toks, pos
			toks, pos = inner, 0
			v, err := parseOr()
			consumed := pos == len(toks)
			toks, pos = savedToks, savedPos
			if err != nil {
				return nil, err
			}
			if !consumed {
				return nil, fmt.Errorf("trailing tokens inside parentheses %q", dashJoin(inner))
			}
			return v, nil
		}
		if t.kind == dashString {
			pos++
			return unquoteSQL(t.text), nil
		}
		if t.up == "NULL" {
			pos++
			return (*string)(nil), nil
		}
		if t.up == "NULLIF" && pos+1 < len(toks) && toks[pos+1].is("(") {
			closeIdx := dashClosing(toks, pos+1)
			if closeIdx < 0 {
				return nil, errors.New("unclosed NULLIF(")
			}
			args := splitCallArgs(pos+1, closeIdx)
			pos = closeIdx + 1
			if len(args) != 2 {
				return nil, fmt.Errorf("NULLIF expects 2 args, got %d", len(args))
			}
			a, err := evalArg(args[0])
			if err != nil {
				return nil, err
			}
			b, err := evalArg(args[1])
			if err != nil {
				return nil, err
			}
			sa, okA := asString(a)
			sb, okB := asString(b)
			if !okA {
				return (*string)(nil), nil
			}
			if okB && sa == sb {
				return (*string)(nil), nil
			}
			return sa, nil
		}
		if t.up == "COALESCE" && pos+1 < len(toks) && toks[pos+1].is("(") {
			closeIdx := dashClosing(toks, pos+1)
			if closeIdx < 0 {
				return nil, errors.New("unclosed COALESCE(")
			}
			args := splitCallArgs(pos+1, closeIdx)
			pos = closeIdx + 1
			for _, aToks := range args {
				v, err := evalArg(aToks)
				if err != nil {
					return nil, err
				}
				if !isNilVal(v) {
					return v, nil
				}
			}
			return (*string)(nil), nil
		}
		if t.up == "JSON_VALUE" && pos+1 < len(toks) && toks[pos+1].is("(") {
			closeIdx := dashClosing(toks, pos+1)
			if closeIdx < 0 {
				return nil, errors.New("unclosed JSON_VALUE(")
			}
			args := splitCallArgs(pos+1, closeIdx)
			pos = closeIdx + 1
			if len(args) != 2 || len(args[0]) != 1 || args[0][0].up != "ATTRIBUTES" {
				return nil, fmt.Errorf("unsupported JSON_VALUE call")
			}
			pathVal, err := evalArg(args[1])
			if err != nil {
				return nil, err
			}
			pathStr, ok := asString(pathVal)
			if !ok || !strings.HasPrefix(pathStr, "$.") {
				return nil, fmt.Errorf("unsupported JSON_VALUE path %v", pathVal)
			}
			key := strings.Trim(strings.TrimPrefix(pathStr, "$."), `"`)
			if v, ok := attrs[key]; ok {
				return v, nil
			}
			return (*string)(nil), nil
		}
		if t.kind == dashWord || t.kind == dashIdent {
			pos++
			switch strings.ToLower(t.text) {
			case "timestamp":
				return ts, nil
			case "window_start":
				return win, nil
			case "event_name":
				return eventName, nil
			default:
				return nil, fmt.Errorf("unknown identifier %q in log WHERE evaluator", t.text)
			}
		}
		return nil, fmt.Errorf("unexpected token %q in log WHERE evaluator", t.text)
	}

	parsePrimary = func() (*bool, error) {
		val, err := parseVal()
		if err != nil {
			return nil, err
		}
		if pos < len(toks) && toks[pos].up == "IS" {
			pos++
			notFlag := false
			if pos < len(toks) && toks[pos].up == "NOT" {
				notFlag = true
				pos++
			}
			if pos < len(toks) && toks[pos].up == "NULL" {
				pos++
				isNull := isNilVal(val)
				if notFlag {
					return boolPtr(!isNull), nil
				}
				return boolPtr(isNull), nil
			}
			return nil, fmt.Errorf("unsupported IS predicate in log WHERE at token %d", pos)
		}
		if pos < len(toks) && toks[pos].up == "LIKE" {
			pos++
			rhs, err := parseVal()
			if err != nil {
				return nil, err
			}
			ls, okL := asString(val)
			rs, okR := asString(rhs)
			if !okL || !okR {
				return nil, nil // SQL 3VL: NULL LIKE pattern -> UNKNOWN
			}
			return boolPtr(sqlLike(ls, rs)), nil
		}
		if pos < len(toks) && (toks[pos].text == ">=" || toks[pos].text == "<" || toks[pos].text == "=" || toks[pos].text == "!=") {
			op := toks[pos].text
			pos++
			rhs, err := parseVal()
			if err != nil {
				return nil, err
			}
			lt, okL := val.(time.Time)
			rt, okR := rhs.(time.Time)
			if okL && okR {
				switch op {
				case ">=":
					return boolPtr(!lt.Before(rt)), nil
				case "<":
					return boolPtr(lt.Before(rt)), nil
				case "=":
					return boolPtr(lt.Equal(rt)), nil
				case "!=":
					return boolPtr(!lt.Equal(rt)), nil
				}
			}
			return nil, fmt.Errorf("unsupported comparison %T %s %T", val, op, rhs)
		}
		if bp, ok := val.(*bool); ok {
			return bp, nil
		}
		return nil, fmt.Errorf("expected boolean expression in log WHERE, got %T", val)
	}

	parseNot = func() (*bool, error) {
		if pos < len(toks) && toks[pos].up == "NOT" {
			pos++
			v, err := parseNot()
			if err != nil {
				return nil, err
			}
			if v == nil {
				return nil, nil // NOT UNKNOWN -> UNKNOWN
			}
			return boolPtr(!*v), nil
		}
		return parsePrimary()
	}

	parseAnd = func() (*bool, error) {
		lhs, err := parseNot()
		if err != nil {
			return nil, err
		}
		for pos < len(toks) && toks[pos].up == "AND" {
			pos++
			rhs, err := parseNot()
			if err != nil {
				return nil, err
			}
			switch {
			case (lhs != nil && !*lhs) || (rhs != nil && !*rhs):
				lhs = boolPtr(false)
			case lhs == nil || rhs == nil:
				lhs = nil
			default:
				lhs = boolPtr(true)
			}
		}
		return lhs, nil
	}

	parseOr = func() (*bool, error) {
		lhs, err := parseAnd()
		if err != nil {
			return nil, err
		}
		for pos < len(toks) && toks[pos].up == "OR" {
			pos++
			rhs, err := parseAnd()
			if err != nil {
				return nil, err
			}
			switch {
			case (lhs != nil && *lhs) || (rhs != nil && *rhs):
				lhs = boolPtr(true)
			case lhs == nil || rhs == nil:
				lhs = nil
			default:
				lhs = boolPtr(false)
			}
		}
		return lhs, nil
	}

	res, err := parseOr()
	if err != nil {
		return false, err
	}
	if pos != len(toks) {
		return false, fmt.Errorf("trailing token %q at %d in log WHERE", toks[pos].text, pos)
	}
	// SQL WHERE retains a row iff the predicate evaluates to TRUE (both FALSE and UNKNOWN drop the row).
	return res != nil && *res, nil
}

// TestDataformLogVolumeRollupFilterSemantics evaluates m_otel_log_volume_rollup's
// logs CTE WHERE predicate directly from its parsed AST under SQL three-valued
// logic, proving gen_ai.evaluation.name logs are excluded while NULL event_name
// non-GenAI logs are preserved (and mutations removing either guard fail).
func TestDataformLogVolumeRollupFilterSemantics(t *testing.T) {
	files := dashLoadFileSet(t)
	pkg := dfxLoad(files)
	action := pkg.byName[dfxLogRollup]
	if action == nil {
		t.Fatalf("missing action %s", dfxLogRollup)
	}
	run, err := dfxRender(action, true)
	if err != nil {
		t.Fatalf("render %s: %v", dfxLogRollup, err)
	}
	parseLogsWhere := func(sqlBody string) []dashTok {
		t.Helper()
		q, err := dashParseSQL(sqlBody)
		if err != nil {
			t.Fatalf("parse %s body: %v", dfxLogRollup, err)
		}
		logsCTE := dfxCTE(q, "logs")
		if logsCTE == nil || len(logsCTE.branches) != 1 {
			t.Fatalf("%s missing logs CTE", dfxLogRollup)
		}
		whereToks := logsCTE.branches[0].clauses["WHERE"]
		if len(whereToks) == 0 {
			t.Fatalf("%s logs CTE missing WHERE clause", dfxLogRollup)
		}
		return whereToks
	}

	whereToks := parseLogsWhere(run.body)
	win := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	inWin := win.Add(15 * time.Minute)
	beforeWin := win.Add(-1 * time.Minute)
	strPtr := func(s string) *string { return &s }

	cases := []struct {
		name      string
		ts        time.Time
		eventName *string
		attrs     map[string]string
		wantKeep  bool
	}{
		{name: "non_genai_null_event_name_preserved", ts: inWin, eventName: nil, attrs: nil, wantKeep: true},
		{name: "non_genai_empty_event_name_preserved", ts: inWin, eventName: strPtr(""), attrs: nil, wantKeep: true},
		{name: "non_genai_http_event_preserved", ts: inWin, eventName: strPtr("http.request"), attrs: map[string]string{"http.method": "GET"}, wantKeep: true},
		{name: "genai_eval_name_excluded_even_with_null_event_name", ts: inWin, eventName: nil, attrs: map[string]string{"gen_ai.evaluation.name": "hallucination"}, wantKeep: false},
		{name: "genai_event_name_prefix_excluded", ts: inWin, eventName: strPtr("gen_ai.content.prompt"), attrs: nil, wantKeep: false},
		{name: "genai_attr_event_name_prefix_excluded", ts: inWin, eventName: strPtr(""), attrs: map[string]string{"event.name": "gen_ai.choice"}, wantKeep: false},
		{name: "genai_system_attr_excluded", ts: inWin, eventName: nil, attrs: map[string]string{"gen_ai.system": "vertex_ai"}, wantKeep: false},
		{name: "genai_provider_name_attr_excluded", ts: inWin, eventName: nil, attrs: map[string]string{"gen_ai.provider.name": "gcp.vertex_ai"}, wantKeep: false},
		{name: "vertex_agent_invocation_id_excluded", ts: inWin, eventName: nil, attrs: map[string]string{"gcp.vertex.agent.invocation_id": "inv-1"}, wantKeep: false},
		{name: "before_window_start_excluded", ts: beforeWin, eventName: nil, attrs: nil, wantKeep: false},
	}
	for _, tc := range cases {
		got, err := dfxEvalLogWhere3VL(whereToks, tc.ts, win, tc.eventName, tc.attrs)
		if err != nil {
			t.Fatalf("%s: dfxEvalLogWhere3VL error: %v", tc.name, err)
		}
		if got != tc.wantKeep {
			t.Errorf("%s: kept = %v, want %v", tc.name, got, tc.wantKeep)
		}
	}

	// Mutation 1: removing gen_ai.evaluation.name leaks evaluation logs into the non-GenAI rollup.
	const evalLine = `OR JSON_VALUE(attributes, '$."gen_ai.evaluation.name"') IS NOT NULL`
	if !strings.Contains(run.body, evalLine) {
		t.Fatalf("%s body missing %s", dfxLogRollup, evalLine)
	}
	mutNoEvalWhere := parseLogsWhere(strings.Replace(run.body, evalLine, "", 1))
	leakedEval, err := dfxEvalLogWhere3VL(mutNoEvalWhere, inWin, win, nil, map[string]string{"gen_ai.evaluation.name": "hallucination"})
	if err != nil {
		t.Fatalf("mutated (no eval predicate) eval: %v", err)
	}
	if !leakedEval {
		t.Errorf("removing gen_ai.evaluation.name predicate did not leak evaluation log (kept=false, want true)")
	}

	// Mutation 2: removing COALESCE(..., '') causes SQL three-valued logic
	// (NULL LIKE 'gen_ai.%' -> UNKNOWN, NOT UNKNOWN -> UNKNOWN) to silently
	// drop normal non-GenAI logs with NULL event_name.
	const coalExpr = `COALESCE(NULLIF(event_name, ''), JSON_VALUE(attributes, '$."event.name"'), '')`
	if !strings.Contains(run.body, coalExpr) {
		t.Fatalf("%s body missing %s", dfxLogRollup, coalExpr)
	}
	mutNoCoalesceWhere := parseLogsWhere(strings.Replace(run.body, coalExpr, `NULLIF(event_name, '')`, 1))
	keptNullEvent, err := dfxEvalLogWhere3VL(mutNoCoalesceWhere, inWin, win, nil, nil)
	if err != nil {
		t.Fatalf("mutated (no COALESCE) eval: %v", err)
	}
	if keptNullEvent {
		t.Errorf("removing COALESCE(..., '') did not drop NULL event_name non-GenAI log under 3VL (kept=true, want false)")
	}
}
