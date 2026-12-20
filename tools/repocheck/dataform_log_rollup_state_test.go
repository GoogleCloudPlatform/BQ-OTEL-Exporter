// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// The tests of this file run the Dataform package as Dataform would: they
// select actions by tag (or by name, as --actions does), skip disabled actions,
// order the selection by its dependencies, skip the dependents of a failed
// action, and track the rows of the run window tables. Which window an action
// reads and which window its post_operations commit come from the rendered
// .sqlx files, so a definition that reads or commits the wrong window changes
// the outcome of a run.

// dfxWindowRow is the one row of a run window table.
type dfxWindowRow struct {
	start     time.Time
	committed bool
}

// dfxRunRecord is what one simulated invocation did.
type dfxRunRecord struct {
	executed []string             // the actions that ran to the end, in order
	failed   []string             // the actions that failed
	skipped  []string             // the selected actions that did not run
	reads    map[string]time.Time // the window_start each executed or failed action read
}

// dfxSim is a Dataform project and the run window tables it has written.
type dfxSim struct {
	t        *testing.T
	pkg      *dfxPackage
	vars     map[string]string
	lookback int
	windows  map[string]*dfxWindowRow
}

var dfxEpoch = time.Unix(0, 0).UTC()

func newDfxSim(t *testing.T, files dashFileSet, overrides map[string]string) *dfxSim {
	t.Helper()
	pkg := dfxLoadWithVars(files, overrides)
	lookback, err := dfxLookback(pkg)
	if err != nil {
		t.Fatalf("dfxLookback: %v", err)
	}
	vars := map[string]string{}
	for _, a := range pkg.byName {
		for k, v := range a.vars {
			vars[k] = v
		}
		break
	}
	return &dfxSim{t: t, pkg: pkg, vars: vars, lookback: lookback, windows: map[string]*dfxWindowRow{}}
}

// disabled evaluates the disabled config key of an action with the variables.
func (s *dfxSim) disabled(a *dfxAction) bool {
	switch a.cfg.disabled {
	case "":
		return false
	case dfxLogToggleExpr:
		return s.vars["enable_log_volume_rollup"] != "true"
	case dfxMetricExemplarsToggleExpr:
		return s.vars["enable_metric_exemplars_rollup"] != "true"
	case dfxOpenInferenceToggleExpr:
		return s.vars["enable_openinference_normalization"] != "true"
	case dfxGraphToggleExpr:
		return s.vars["enable_property_graph"] != "true"
	}
	s.t.Fatalf("%s: the simulation does not know disabled: %s", a.name, a.cfg.disabled)
	return false
}

// byTag returns the actions dataform run --tags tag selects.
func (s *dfxSim) byTag(tag string) []string {
	var names []string
	for _, name := range dashSortedKeys(s.pkg.byName) {
		if slices.Contains(s.pkg.byName[name].cfg.tags, tag) {
			names = append(names, name)
		}
	}
	return names
}

// all returns the actions an untagged dataform run selects.
func (s *dfxSim) all() []string {
	var names []string
	for _, name := range dashSortedKeys(s.pkg.byName) {
		if s.pkg.byName[name].cfg.typ != "declaration" {
			names = append(names, name)
		}
	}
	return names
}

// upstream returns the actions of the package that a reads or depends on.
func (s *dfxSim) upstream(a *dfxAction) []string {
	var out []string
	for _, name := range slices.Concat(dfxRefs(a), a.cfg.deps) {
		if target := s.pkg.byName[name]; target != nil && target.cfg.typ != "declaration" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// windowOf returns the run window table whose window_start an incremental run
// of a declares, from its rendered DECLARE window_start.
func (s *dfxSim) windowOf(a *dfxAction) string {
	run, err := dfxRender(a, true)
	if err != nil {
		s.t.Fatalf("%s: %v", a.name, err)
	}
	st := run.find("declare window_start")
	if st == nil {
		return ""
	}
	expr := dfxWindowExpr(st)
	for _, w := range []string{dfxRunWindow, dfxLogsRunWindow, dfxMetricExemplarsRunWindow} {
		if expr == dfxWindowExprFor(w) {
			return w
		}
	}
	s.t.Fatalf("%s: window_start is %s, which reads no run window", a.name, expr)
	return ""
}

// run simulates one invocation at now over the selected actions. An action in
// fail fails after it has read its window and before its post_operations.
func (s *dfxSim) run(now time.Time, selected []string, fail ...string) dfxRunRecord {
	s.t.Helper()
	rec := dfxRunRecord{reads: map[string]time.Time{}}
	inSel := map[string]bool{}
	for _, n := range selected {
		if s.pkg.byName[n] == nil {
			s.t.Fatalf("no action %s", n)
		}
		inSel[n] = true
	}
	// Topological order of the selection.
	var order []string
	state := map[string]int{}
	var visit func(string)
	visit = func(n string) {
		if state[n] != 0 {
			return
		}
		state[n] = 1
		for _, up := range s.upstream(s.pkg.byName[n]) {
			if inSel[up] {
				visit(up)
			}
		}
		state[n] = 2
		order = append(order, n)
	}
	for _, n := range selected {
		visit(n)
	}
	done := map[string]bool{}
	for _, n := range order {
		a := s.pkg.byName[n]
		blocked := false
		for _, up := range s.upstream(a) {
			if inSel[up] && !done[up] {
				blocked = true
			}
		}
		if s.disabled(a) || blocked {
			rec.skipped = append(rec.skipped, n)
			continue
		}
		if dfxIsRunWindow(n) {
			// stg_run_window and its twin (dfxCheckRunWindowTwin): LEAST of the
			// candidate and an uncommitted previous window_start; a first run
			// or a full refresh seeds the epoch. Always is_committed = FALSE.
			cand := now.Add(-time.Duration(s.lookback) * time.Hour).Truncate(time.Hour)
			start := dfxEpoch
			if row := s.windows[n]; row != nil {
				start = cand
				if !row.committed && row.start.Before(cand) {
					start = row.start
				}
			}
			s.windows[n] = &dfxWindowRow{start: start}
			rec.executed = append(rec.executed, n)
			done[n] = true
			continue
		}
		window := s.windowOf(a)
		incremental := true
		if window != "" {
			row := s.windows[window]
			if row == nil {
				s.t.Fatalf("%s reads %s, which no run has created", n, window)
			}
			rec.reads[n] = row.start
		}
		if slices.Contains(fail, n) {
			rec.failed = append(rec.failed, n)
			continue
		}
		run, err := dfxRender(a, incremental)
		if err != nil {
			s.t.Fatalf("%s: %v", n, err)
		}
		for _, st := range run.post {
			switch st.kind {
			case "commit run_window":
				s.windows[dfxRunWindow].committed = true
			case "commit logs_run_window":
				s.windows[dfxLogsRunWindow].committed = true
			case "commit metric_exemplars_run_window":
				s.windows[dfxMetricExemplarsRunWindow].committed = true
			}
		}
		rec.executed = append(rec.executed, n)
		done[n] = true
	}
	return rec
}

func dfxAt(h int) time.Time { return time.Date(2026, 11, 13, h, 5, 0, 0, time.UTC) }

func dfxHour(h int) time.Time { return time.Date(2026, 11, 13, h, 0, 0, 0, time.UTC) }

// TestDataformLogsOnlyRunsAdvanceTheirOwnWindow runs the log rollup alone
// (dataform run --tags otel_log_marts) and checks that its second run starts at
// the bounded lookback cutoff, not at the epoch, that a failed rollup leaves
// the window uncommitted so the next run replays it, and that a logs-only run
// never touches stg_run_window or a trace mart.
func TestDataformLogsOnlyRunsAdvanceTheirOwnWindow(t *testing.T) {
	files := dashLoadFileSet(t)
	sim := newDfxSim(t, files, map[string]string{"enable_log_volume_rollup": "true"})
	sel := sim.byTag(dfxLogTag)
	if want := []string{dfxLogRollup, dfxLogsRunWindow}; !slices.Equal(sel, want) {
		t.Fatalf("--tags %s selects %v, want %v", dfxLogTag, sel, want)
	}

	// Run 1: the first run builds from the epoch and commits.
	r1 := sim.run(dfxAt(10), sel)
	if got := r1.reads[dfxLogRollup]; !got.Equal(dfxEpoch) {
		t.Fatalf("run 1: the rollup read window_start %v, want the epoch", got)
	}
	if row := sim.windows[dfxLogsRunWindow]; !row.committed {
		t.Fatalf("run 1: %s is not committed after a successful rollup", dfxLogsRunWindow)
	}
	// Run 2: the bounded lookback, not the epoch.
	r2 := sim.run(dfxAt(11), sel)
	if got, want := r2.reads[dfxLogRollup], dfxHour(8); !got.Equal(want) {
		t.Fatalf("run 2: the rollup read window_start %v, want the lookback cutoff %v (not the epoch)", got, want)
	}
	// Run 3 fails in the rollup: the window stays uncommitted.
	r3 := sim.run(dfxAt(12), sel, dfxLogRollup)
	if got, want := r3.reads[dfxLogRollup], dfxHour(9); !got.Equal(want) {
		t.Fatalf("run 3: the rollup read window_start %v, want %v", got, want)
	}
	if row := sim.windows[dfxLogsRunWindow]; row.committed || !row.start.Equal(dfxHour(9)) {
		t.Fatalf("run 3: after a failed rollup %s = %+v, want window_start %v uncommitted", dfxLogsRunWindow, *row, dfxHour(9))
	}
	// Run 4 replays the failed window, then commits.
	r4 := sim.run(dfxAt(13), sel)
	if got, want := r4.reads[dfxLogRollup], dfxHour(9); !got.Equal(want) {
		t.Fatalf("run 4: the rollup read window_start %v, want the uncommitted %v replayed", got, want)
	}
	if !sim.windows[dfxLogsRunWindow].committed {
		t.Fatalf("run 4: %s is not committed after the replay", dfxLogsRunWindow)
	}
	// Run 5 is back to the bounded lookback.
	if got, want := sim.run(dfxAt(14), sel).reads[dfxLogRollup], dfxHour(11); !got.Equal(want) {
		t.Fatalf("run 5: the rollup read window_start %v, want %v", got, want)
	}
	if _, touched := sim.windows[dfxRunWindow]; touched {
		t.Fatalf("a logs-only run created or changed %s", dfxRunWindow)
	}
	for _, rec := range []dfxRunRecord{r1, r2, r3, r4} {
		for _, n := range rec.executed {
			if n != dfxLogRollup && n != dfxLogsRunWindow {
				t.Errorf("a logs-only run executed %s", n)
			}
		}
	}

	// The design this replaces: the rollup read stg_run_window, which only
	// the trajectory mart commits, so a logs-only run never committed it and
	// every later run rescanned from the epoch. The simulation reproduces it.
	old := files.clone()
	edited, err := dashReplaceAll(`${ref("stg_logs_run_window")}`, `${ref("stg_run_window")}`)(old[dfxFLogRollup])
	if err == nil {
		edited, err = dfxDropLine(`UPDATE ${ref("stg_run_window")} SET is_committed = TRUE WHERE TRUE`)(edited)
	}
	if err == nil {
		edited, err = dashReplaceFirst(`dependencies: ["stg_logs_run_window"]`, `dependencies: ["stg_run_window"]`)(edited)
	}
	if err != nil {
		t.Fatalf("rebuilding the coupled rollup: %v", err)
	}
	old[dfxFLogRollup] = edited
	oldSim := newDfxSim(t, old, map[string]string{"enable_log_volume_rollup": "true"})
	oldSel := []string{dfxRunWindow, dfxLogRollup} // --actions stg_run_window,m_otel_log_volume_rollup
	oldSim.run(dfxAt(10), oldSel)
	if got := oldSim.run(dfxAt(11), oldSel).reads[dfxLogRollup]; !got.Equal(dfxEpoch) {
		t.Fatalf("the coupled rollup read window_start %v on its second logs-only run; the simulation must reproduce the epoch rescan", got)
	}
}

// TestDataformTracesOnlyDAGNeverReadsLogs checks that dataform run --tags
// otel_marts selects no log action, that nothing it runs reads otel_logs or
// waits on the log rollup, and that it commits stg_run_window on its own; that
// an untagged run with the default settings skips the disabled log actions;
// and that with the rollup enabled, a failed rollup holds back only its own
// window and never the trace window.
func TestDataformTracesOnlyDAGNeverReadsLogs(t *testing.T) {
	files := dashLoadFileSet(t)
	sim := newDfxSim(t, files, nil)
	traces := sim.byTag(dfxTag)
	if !slices.Contains(traces, dfxToolUsageMart) {
		t.Fatalf("--tags %s = %v, want %s included", dfxTag, traces, dfxToolUsageMart)
	}
	for _, n := range traces {
		a := sim.pkg.byName[n]
		if n == dfxLogRollup || n == dfxLogsRunWindow || n == dfxMetricExemplarsMart || n == dfxMetricExemplarsRunWindow || n == dfxOpenInferenceView {
			t.Fatalf("--tags %s selects the opt-in action %s", dfxTag, n)
		}
		if slices.Contains(dfxRefs(a), dfxLogsSource) || slices.Contains(dfxRefs(a), dfxMetricExemplarsSource) || slices.Contains(dfxRefs(a), dfxSpansDedupSource) {
			t.Errorf("%s (tag %s) reads opt-in source %v", n, dfxTag, dfxRefs(a))
		}
		for _, up := range sim.upstream(a) {
			if !slices.Contains(traces, up) {
				t.Errorf("%s (tag %s) depends on %s, which --tags %s does not select", n, dfxTag, up, dfxTag)
			}
		}
	}
	r1 := sim.run(dfxAt(10), traces)
	if len(r1.failed)+len(r1.skipped) != 0 || !sim.windows[dfxRunWindow].committed {
		t.Fatalf("traces-only run 1: %+v, committed=%v; want every trace action run and %s committed", r1, sim.windows[dfxRunWindow].committed, dfxRunWindow)
	}
	if got, want := sim.run(dfxAt(11), traces).reads[dfxTraj], dfxHour(8); !got.Equal(want) {
		t.Fatalf("traces-only run 2: the trajectory read %v, want %v", got, want)
	}
	// A failed aggregate mart blocks the trajectory barrier: the trace window
	// stays uncommitted and is replayed.
	r3 := sim.run(dfxAt(12), traces, "m_gen_ai_model_costs_hourly")
	if !slices.Contains(r3.skipped, dfxTraj) || sim.windows[dfxRunWindow].committed {
		t.Fatalf("a failed trace mart must skip %s and leave %s uncommitted: %+v", dfxTraj, dfxRunWindow, r3)
	}
	if got, want := sim.run(dfxAt(13), traces).reads[dfxTraj], dfxHour(9); !got.Equal(want) {
		t.Fatalf("the run after a failed trace mart read %v, want the uncommitted %v", got, want)
	}
	// A failed m_gen_ai_tool_usage_hourly likewise blocks m_gen_ai_agent_trajectory.
	rToolFail := sim.run(dfxAt(14), traces, dfxToolUsageMart)
	if !slices.Contains(rToolFail.skipped, dfxTraj) || sim.windows[dfxRunWindow].committed {
		t.Fatalf("a failed %s must skip %s and leave %s uncommitted: %+v", dfxToolUsageMart, dfxTraj, dfxRunWindow, rToolFail)
	}
	if got, want := sim.run(dfxAt(15), traces).reads[dfxTraj], dfxHour(11); !got.Equal(want) {
		t.Fatalf("the run after a failed %s read %v, want the uncommitted %v", dfxToolUsageMart, got, want)
	}

	// An untagged run with the default settings: the log, metric exemplars, and OpenInference actions are disabled.
	untagged := newDfxSim(t, files, nil)
	ru := untagged.run(dfxAt(10), untagged.all())
	if !slices.Contains(ru.skipped, dfxLogRollup) || !slices.Contains(ru.skipped, dfxLogsRunWindow) ||
		!slices.Contains(ru.skipped, dfxMetricExemplarsMart) || !slices.Contains(ru.skipped, dfxMetricExemplarsRunWindow) ||
		!slices.Contains(ru.skipped, dfxOpenInferenceView) {
		t.Fatalf("an untagged run with defaults ran opt-in actions: %+v", ru)
	}
	if _, ok := ru.reads[dfxLogRollup]; ok || len(ru.failed) != 0 || !untagged.windows[dfxRunWindow].committed {
		t.Fatalf("an untagged traces-only run: %+v; want no opt-in action and %s committed", ru, dfxRunWindow)
	}
	if _, ok := ru.reads[dfxMetricExemplarsMart]; ok {
		t.Fatalf("an untagged traces-only run read %s: %+v", dfxMetricExemplarsMart, ru)
	}

	// Enabled and untagged, the rollup fails: the trace window still commits.
	both := newDfxSim(t, files, map[string]string{"enable_log_volume_rollup": "true"})
	rb := both.run(dfxAt(10), both.all(), dfxLogRollup)
	if !both.windows[dfxRunWindow].committed || both.windows[dfxLogsRunWindow].committed {
		t.Fatalf("a failed rollup in a full run: %s committed=%v, %s committed=%v; want true, false (%+v)",
			dfxRunWindow, both.windows[dfxRunWindow].committed, dfxLogsRunWindow, both.windows[dfxLogsRunWindow].committed, rb)
	}
	rb2 := both.run(dfxAt(11), both.all())
	if got, want := rb2.reads[dfxTraj], dfxHour(8); !got.Equal(want) {
		t.Errorf("the trajectory read %v after a failed rollup, want %v", got, want)
	}
	if got := rb2.reads[dfxLogRollup]; !got.Equal(dfxEpoch) {
		t.Errorf("the rollup read %v after its failed first run, want the epoch replayed", got)
	}
}

// TestDataformCustomLogsTableName checks that vars.otel_logs_table renames the
// logs declaration and that the rollup reads the renamed table, and that a
// value that is not a table name fails the compilation of the rollup.
func TestDataformCustomLogsTableName(t *testing.T) {
	files := dashLoadFileSet(t)
	for _, table := range []string{dfxLogsSource, "my_logs", "otel_logs_v2"} {
		t.Run(table, func(t *testing.T) {
			pkg := dfxLoadWithVars(files, map[string]string{"otel_logs_table": table})
			decl := pkg.byFile[dfxFLogsSrc]
			if decl == nil || decl.name != table || decl.cfg.nameExpr != dfxLogsTableExpr {
				t.Fatalf("the logs declaration = %+v, want the name %s from %s", decl, table, dfxLogsTableExpr)
			}
			if pkg.byName[table] != decl {
				t.Fatalf("the action %s is not the logs declaration", table)
			}
			rollup := pkg.byName[dfxLogRollup]
			if refs := dfxRefs(rollup); !dfxSameSet(refs, []string{dfxLogsRunWindow, table}) {
				t.Errorf("the rollup reads %v, want [%s %s]", refs, dfxLogsRunWindow, table)
			}
			for _, ref := range dfxRefs(rollup) {
				if pkg.byName[ref] == nil {
					t.Errorf("the rollup reads %s, which names no action of the package", ref)
				}
			}
			run, err := dfxRender(rollup, true)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			q, err := dashParseSQL(run.body)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := dashJoin(dfxCTE(q, "logs").branches[0].clauses["FROM"]); got != "ref."+table {
				t.Errorf("the rollup reads FROM %s, want ref.%s", got, table)
			}
			for _, n := range dashSortedKeys(pkg.byName) {
				if n != dfxLogRollup && slices.Contains(dfxRefs(pkg.byName[n]), table) {
					t.Errorf("%s reads the logs table %s", n, table)
				}
			}
		})
	}
	// Empty override falls back to the default "otel_logs" table name via || "otel_logs".
	emptyOverridePkg := dfxLoadWithVars(files, map[string]string{"otel_logs_table": ""})
	if decl := emptyOverridePkg.byFile[dfxFLogsSrc]; decl == nil || decl.name != dfxLogsSource {
		t.Fatalf("empty otel_logs_table override declaration = %+v, want default %s", decl, dfxLogsSource)
	}
	if emptyRun, err := dfxRender(emptyOverridePkg.byName[dfxLogRollup], true); err != nil || !strings.Contains(emptyRun.body, "`ref."+dfxLogsSource+"`") {
		t.Fatalf("empty otel_logs_table override render = (%v, %v), want ref.%s", emptyRun, err, dfxLogsSource)
	}
	for _, bad := range []string{"a.b", "my logs", "x`; DROP TABLE y; --"} {
		pkg := dfxLoadWithVars(files, map[string]string{"otel_logs_table": bad})
		if _, err := dfxRender(pkg.byName[dfxLogRollup], true); err == nil || !strings.Contains(err.Error(), "is not a table name") {
			t.Errorf("otel_logs_table=%q: render error = %v, want a table name error", bad, err)
		}
	}
}

// TestDataformLogRollupSeverityAndErrorCount checks that the rollup resolves
// the severity of a log row with exactly the expression of
// otel_logs_as_alllogs and counts as an error every row it groups as ERROR or
// above, including a row with severity_text ERROR and severity_number 0.
func TestDataformLogRollupSeverityAndErrorCount(t *testing.T) {
	files := dashLoadFileSet(t)
	pkg := dfxLoad(files)
	run, err := dfxRender(pkg.byName[dfxLogRollup], true)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if got := strings.Count(testsupport.Squash(run.body), testsupport.Squash(schema.LogSeverityNumberSQL)); got != 1 {
		t.Fatalf("the rollup holds LogSeverityNumberSQL %d times, want 1 (resolved once per log row)", got)
	}
	view := fmt.Sprintf(schema.LogsAsAllLogsViewQuery, "p", "d", dfxLogsSource)
	if got := strings.Count(testsupport.Squash(view), testsupport.Squash(schema.LogSeverityNumberSQL)); got != 2 {
		t.Fatalf("otel_logs_as_alllogs holds LogSeverityNumberSQL %d times, want 2", got)
	}
	if strings.Contains(run.body, ">= 17") {
		t.Fatal("the rollup still counts errors from the raw OTLP severity_number")
	}

	ptr := func(n int64) *int64 { return &n }
	isError := func(severity string) bool { return slices.Contains(dfxLogErrorSeverities, severity) }
	for _, tc := range []struct {
		num       *int64
		text      string
		severity  string
		wantError bool
	}{
		{ptr(0), "ERROR", "ERROR", true}, // grouped as ERROR, counted as an error
		{ptr(0), "FATAL", "CRITICAL", true},
		{ptr(0), "ALERT", "ALERT", true},
		{ptr(0), "EMERGENCY", "EMERGENCY", true},
		{nil, "error", "ERROR", true},
		{ptr(17), "", "ERROR", true},
		{ptr(21), "FATAL", "CRITICAL", true},
		{ptr(22), "ALERT", "CRITICAL", true},
		{ptr(23), "", "ALERT", true},
		{ptr(24), "EMERGENCY", "EMERGENCY", true},
		{ptr(16), "ERROR", "WARNING", false}, // the number band wins
		{ptr(13), "WARN", "WARNING", false},
		{ptr(11), "", "NOTICE", false},
		{ptr(10), "NOTICE", "INFO", false},
		{ptr(0), "WARN", "WARNING", false},
		{ptr(9), "INFO", "INFO", false},
		{ptr(0), "", "DEFAULT", false},
	} {
		severity, number := testsupport.AllLogsCanonicalSeverity(tc.num, tc.text)
		if severity != tc.severity || isError(severity) != tc.wantError || (number >= 500) != tc.wantError {
			t.Errorf("(%v, %q): severity %s (%d), counted as an error %v; want %s, %v", tc.num, tc.text, severity, number, isError(severity), tc.severity, tc.wantError)
		}
	}
}

// TestDataformMetricExemplarsOnlyRunsAdvanceTheirOwnWindow runs the opt-in
// metric exemplars mart alone (dataform run --tags otel_metric_marts) and
// checks that its second run advances to the bounded lookback cutoff, a failed
// run leaves stg_metric_exemplars_run_window uncommitted so the next run
// replays it, and neither stg_run_window nor stg_logs_run_window is touched.
func TestDataformMetricExemplarsOnlyRunsAdvanceTheirOwnWindow(t *testing.T) {
	files := dashLoadFileSet(t)
	sim := newDfxSim(t, files, map[string]string{"enable_metric_exemplars_rollup": "true"})
	sel := sim.byTag(dfxMetricTag)
	if want := []string{dfxMetricExemplarsMart, dfxMetricExemplarsRunWindow}; !slices.Equal(sel, want) {
		t.Fatalf("--tags %s selects %v, want %v", dfxMetricTag, sel, want)
	}

	r1 := sim.run(dfxAt(10), sel)
	if got := r1.reads[dfxMetricExemplarsMart]; !got.Equal(dfxEpoch) {
		t.Fatalf("run 1: %s read window_start %v, want the epoch", dfxMetricExemplarsMart, got)
	}
	if row := sim.windows[dfxMetricExemplarsRunWindow]; row == nil || !row.committed {
		t.Fatalf("run 1: %s is not committed after a successful run", dfxMetricExemplarsRunWindow)
	}
	r2 := sim.run(dfxAt(11), sel)
	if got, want := r2.reads[dfxMetricExemplarsMart], dfxHour(8); !got.Equal(want) {
		t.Fatalf("run 2: %s read window_start %v, want %v", dfxMetricExemplarsMart, got, want)
	}
	r3 := sim.run(dfxAt(12), sel, dfxMetricExemplarsMart)
	if got, want := r3.reads[dfxMetricExemplarsMart], dfxHour(9); !got.Equal(want) {
		t.Fatalf("run 3: %s read window_start %v, want %v", dfxMetricExemplarsMart, got, want)
	}
	if row := sim.windows[dfxMetricExemplarsRunWindow]; row.committed || !row.start.Equal(dfxHour(9)) {
		t.Fatalf("run 3: after a failed mart %s = %+v, want window_start %v uncommitted", dfxMetricExemplarsRunWindow, *row, dfxHour(9))
	}
	r4 := sim.run(dfxAt(13), sel)
	if got, want := r4.reads[dfxMetricExemplarsMart], dfxHour(9); !got.Equal(want) {
		t.Fatalf("run 4: %s read window_start %v, want the uncommitted %v replayed", dfxMetricExemplarsMart, got, want)
	}
	if !sim.windows[dfxMetricExemplarsRunWindow].committed {
		t.Fatalf("run 4: %s is not committed after replay", dfxMetricExemplarsRunWindow)
	}
	if got, want := sim.run(dfxAt(14), sel).reads[dfxMetricExemplarsMart], dfxHour(11); !got.Equal(want) {
		t.Fatalf("run 5: %s read window_start %v, want %v", dfxMetricExemplarsMart, got, want)
	}
	if _, touched := sim.windows[dfxRunWindow]; touched {
		t.Fatalf("a metric-exemplars-only run created or changed %s", dfxRunWindow)
	}
	if _, touched := sim.windows[dfxLogsRunWindow]; touched {
		t.Fatalf("a metric-exemplars-only run created or changed %s", dfxLogsRunWindow)
	}
}

// TestDataformOptInUntaggedCompilationAndTagIsolation verifies that enabling
// opt-in flags (enable_metric_exemplars_rollup and
// enable_openinference_normalization) compiles and executes cleanly in both
// untagged runs and dedicated tag runs without leaking into --tags otel_marts
// or coupling failures across independent run-window barriers.
func TestDataformOptInUntaggedCompilationAndTagIsolation(t *testing.T) {
	files := dashLoadFileSet(t)

	t.Run("untagged_with_metric_exemplars_enabled_isolates_failures_from_trace_dag", func(t *testing.T) {
		sim := newDfxSim(t, files, map[string]string{
			"enable_metric_exemplars_rollup": "true",
		})
		// --tags otel_marts never selects opt-in actions even when enabled.
		traces := sim.byTag(dfxTag)
		if slices.Contains(traces, dfxMetricExemplarsMart) || slices.Contains(traces, dfxMetricExemplarsRunWindow) {
			t.Fatalf("--tags %s leaked metric exemplars actions: %v", dfxTag, traces)
		}
		// Untagged run where m_gen_ai_metric_exemplars fails: trace DAG still commits,
		// metric exemplars window stays uncommitted, and disabled log/OpenInference stay skipped.
		r1 := sim.run(dfxAt(10), sim.all(), dfxMetricExemplarsMart)
		if !sim.windows[dfxRunWindow].committed {
			t.Fatalf("trace window %s was not committed when %s failed: %+v", dfxRunWindow, dfxMetricExemplarsMart, r1)
		}
		if sim.windows[dfxMetricExemplarsRunWindow] == nil || sim.windows[dfxMetricExemplarsRunWindow].committed {
			t.Fatalf("%s should remain uncommitted after failed %s: %+v", dfxMetricExemplarsRunWindow, dfxMetricExemplarsMart, sim.windows[dfxMetricExemplarsRunWindow])
		}
		if !slices.Contains(r1.skipped, dfxLogRollup) || !slices.Contains(r1.skipped, dfxOpenInferenceView) {
			t.Fatalf("disabled opt-in actions should stay skipped: %+v", r1)
		}
		// Next untagged run replays metric exemplars from epoch while traces advance to lookback.
		r2 := sim.run(dfxAt(11), sim.all())
		if got, want := r2.reads[dfxTraj], dfxHour(8); !got.Equal(want) {
			t.Fatalf("trace trajectory read %v, want %v", got, want)
		}
		if got := r2.reads[dfxMetricExemplarsMart]; !got.Equal(dfxEpoch) {
			t.Fatalf("%s read %v after failure, want epoch replay", dfxMetricExemplarsMart, got)
		}
		if !sim.windows[dfxMetricExemplarsRunWindow].committed {
			t.Fatalf("%s did not commit after successful replay", dfxMetricExemplarsRunWindow)
		}
		if _, touched := sim.windows[dfxLogsRunWindow]; touched {
			t.Fatalf("disabled %s was unexpectedly created", dfxLogsRunWindow)
		}
	})

	t.Run("openinference_tag_and_untagged_toggle_isolation", func(t *testing.T) {
		// Disabled by default: --tags otel_openinference skips stg_openinference_gen_ai_spans.
		disabledSim := newDfxSim(t, files, nil)
		oiSel := disabledSim.byTag(dfxOpenInferenceTag)
		if want := []string{dfxOpenInferenceView}; !slices.Equal(oiSel, want) {
			t.Fatalf("--tags %s selects %v, want %v", dfxOpenInferenceTag, oiSel, want)
		}
		rd := disabledSim.run(dfxAt(10), oiSel)
		if len(rd.executed) != 0 || !slices.Equal(rd.skipped, []string{dfxOpenInferenceView}) {
			t.Fatalf("disabled --tags %s run = %+v, want [%s] skipped", dfxOpenInferenceTag, rd, dfxOpenInferenceView)
		}

		// Enabled: --tags otel_openinference runs only stg_openinference_gen_ai_spans and touches no run windows.
		enabledSim := newDfxSim(t, files, map[string]string{
			"enable_openinference_normalization": "true",
		})
		if slices.Contains(enabledSim.byTag(dfxTag), dfxOpenInferenceView) {
			t.Fatalf("--tags %s leaked %s when enabled", dfxTag, dfxOpenInferenceView)
		}
		re := enabledSim.run(dfxAt(10), enabledSim.byTag(dfxOpenInferenceTag))
		if !slices.Equal(re.executed, []string{dfxOpenInferenceView}) || len(re.failed)+len(re.skipped) != 0 {
			t.Fatalf("enabled --tags %s run = %+v, want only %s executed", dfxOpenInferenceTag, re, dfxOpenInferenceView)
		}
		if len(enabledSim.windows) != 0 {
			t.Fatalf("--tags %s unexpectedly touched run windows: %+v", dfxOpenInferenceTag, enabledSim.windows)
		}

		// Untagged with enable_openinference_normalization=true runs stg_openinference_gen_ai_spans
		// alongside trace marts while keeping disabled log and metric exemplars actions skipped.
		untaggedSim := newDfxSim(t, files, map[string]string{
			"enable_openinference_normalization": "true",
		})
		ru := untaggedSim.run(dfxAt(10), untaggedSim.all())
		if !slices.Contains(ru.executed, dfxOpenInferenceView) || len(ru.failed) != 0 {
			t.Fatalf("untagged run with OpenInference enabled = %+v, want %s executed with no failures", ru, dfxOpenInferenceView)
		}
		if !untaggedSim.windows[dfxRunWindow].committed {
			t.Fatalf("untagged run with OpenInference enabled did not commit %s", dfxRunWindow)
		}
		if !slices.Contains(ru.skipped, dfxLogRollup) || !slices.Contains(ru.skipped, dfxMetricExemplarsMart) {
			t.Fatalf("disabled log/metric actions should stay skipped: %+v", ru)
		}
	})

	t.Run("property_graph_tag_and_untagged_toggle_isolation", func(t *testing.T) {
		wantGraph := []string{dfxGraphAction, dfxGraphNodesView, dfxGraphEdgesView}
		// Disabled by default: --tags otel_graph skips all three graph actions.
		disabledSim := newDfxSim(t, files, nil)
		gSel := disabledSim.byTag(dfxGraphTag)
		if !slices.Equal(gSel, wantGraph) {
			t.Fatalf("--tags %s selects %v, want %v", dfxGraphTag, gSel, wantGraph)
		}
		rd := disabledSim.run(dfxAt(10), gSel)
		if len(rd.executed) != 0 || len(rd.skipped) != len(wantGraph) {
			t.Fatalf("disabled --tags %s run = %+v, want all %v skipped", dfxGraphTag, rd, wantGraph)
		}

		// Enabled: --tags otel_graph runs views before graph DDL and touches no run windows.
		enabledSim := newDfxSim(t, files, map[string]string{
			"enable_property_graph": "true",
		})
		for _, a := range wantGraph {
			if slices.Contains(enabledSim.byTag(dfxTag), a) {
				t.Fatalf("--tags %s leaked %s when enabled", dfxTag, a)
			}
		}
		re := enabledSim.run(dfxAt(10), enabledSim.byTag(dfxGraphTag))
		if len(re.executed) != len(wantGraph) || len(re.failed)+len(re.skipped) != 0 {
			t.Fatalf("enabled --tags %s run = %+v, want all %v executed", dfxGraphTag, re, wantGraph)
		}
		if re.executed[len(re.executed)-1] != dfxGraphAction {
			t.Fatalf("enabled --tags %s executed %v, want %s last after graph views", dfxGraphTag, re.executed, dfxGraphAction)
		}
		if len(enabledSim.windows) != 0 {
			t.Fatalf("--tags %s unexpectedly touched run windows: %+v", dfxGraphTag, enabledSim.windows)
		}

		// Untagged with enable_property_graph=true runs graph actions after m_gen_ai_agent_trajectory.
		untaggedSim := newDfxSim(t, files, map[string]string{
			"enable_property_graph": "true",
		})
		ru := untaggedSim.run(dfxAt(10), untaggedSim.all())
		if len(ru.failed) != 0 {
			t.Fatalf("untagged run with property graph enabled failed: %+v", ru)
		}
		trajIdx := slices.Index(ru.executed, dfxTraj)
		nodesIdx := slices.Index(ru.executed, dfxGraphNodesView)
		edgesIdx := slices.Index(ru.executed, dfxGraphEdgesView)
		ddlIdx := slices.Index(ru.executed, dfxGraphAction)
		if trajIdx < 0 || nodesIdx <= trajIdx || edgesIdx <= trajIdx || ddlIdx <= nodesIdx || ddlIdx <= edgesIdx {
			t.Fatalf("unexpected topological execution order %v (traj=%d nodes=%d edges=%d ddl=%d)", ru.executed, trajIdx, nodesIdx, edgesIdx, ddlIdx)
		}
		if !untaggedSim.windows[dfxRunWindow].committed {
			t.Fatalf("untagged run with property graph enabled did not commit %s", dfxRunWindow)
		}
		if !slices.Contains(ru.skipped, dfxLogRollup) || !slices.Contains(ru.skipped, dfxMetricExemplarsMart) || !slices.Contains(ru.skipped, dfxOpenInferenceView) {
			t.Fatalf("disabled opt-in actions should stay skipped: %+v", ru)
		}
	})
}

// TestDataformCustomSpansDedupViewName checks that vars.otel_spans_dedup_view
// renames the otel_spans_dedup declaration and stg_openinference_gen_ai_spans
// FROM reference, falls back to "otel_spans_dedup" when empty, and rejects
// invalid BigQuery table/view identifiers.
func TestDataformCustomSpansDedupViewName(t *testing.T) {
	files := dashLoadFileSet(t)
	for _, viewName := range []string{dfxSpansDedupSource, "my_spans_dedup", "otel_spans_v2_dedup"} {
		t.Run(viewName, func(t *testing.T) {
			pkg := dfxLoadWithVars(files, map[string]string{"otel_spans_dedup_view": viewName})
			decl := pkg.byFile[dfxFSpansDedupSrc]
			if decl == nil || decl.name != viewName || decl.cfg.nameExpr != dfxSpansDedupViewExpr {
				t.Fatalf("spans dedup declaration = %+v, want name %s from %s", decl, viewName, dfxSpansDedupViewExpr)
			}
			oi := pkg.byName[dfxOpenInferenceView]
			if refs := dfxRefs(oi); !dfxSameSet(refs, []string{viewName}) {
				t.Errorf("%s reads %v, want [%s]", dfxOpenInferenceView, refs, viewName)
			}
			run, err := dfxRender(oi, true)
			if err != nil {
				t.Fatalf("render %s: %v", dfxOpenInferenceView, err)
			}
			q, err := dashParseSQL(run.body)
			if err != nil {
				t.Fatalf("parse %s: %v", dfxOpenInferenceView, err)
			}
			if got := dashJoin(q.branches[0].clauses["FROM"]); got != "ref."+viewName {
				t.Errorf("%s reads FROM %s, want ref.%s", dfxOpenInferenceView, got, viewName)
			}
		})
	}
	emptyPkg := dfxLoadWithVars(files, map[string]string{"otel_spans_dedup_view": ""})
	if decl := emptyPkg.byFile[dfxFSpansDedupSrc]; decl == nil || decl.name != dfxSpansDedupSource {
		t.Fatalf("empty otel_spans_dedup_view declaration = %+v, want default %s", decl, dfxSpansDedupSource)
	}
	for _, bad := range []string{"a.b", "my spans", "x`; DROP TABLE y; --"} {
		pkg := dfxLoadWithVars(files, map[string]string{"otel_spans_dedup_view": bad})
		if _, err := dfxRender(pkg.byName[dfxOpenInferenceView], true); err == nil || !strings.Contains(err.Error(), "is not a table name") {
			t.Errorf("otel_spans_dedup_view=%q: render error = %v, want table name error", bad, err)
		}
	}
}
