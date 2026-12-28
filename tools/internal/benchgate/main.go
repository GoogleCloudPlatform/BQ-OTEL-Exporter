// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Command benchgate enforces timing and allocation regression gates over
// CSV output produced by `benchstat -format csv`.
//
// Usage:
//
//	go run ./tools/internal/benchgate -input=FILE [-base-col=direct] [-cand-col=routing_disabled] [-min-samples=6] [-max-ns-pct=2.0] [-timing-warn-only=false] [-max-extra-allocs=0] [-min-benchmarks=1] [-require-prefix=PREFIX] [-require-signals=traces,logs,metrics] [-summary=FILE]
//
// benchgate validates every non-geomean benchmark row in the `sec/op` and
// `allocs/op` tables:
//   - column order: requires the CSV table header columns to match -base-col
//     and -cand-col in that exact order so an inverted comparison fails closed.
//   - sample count: parses the `n=<K>` or `n=<B>+<C>` token from benchstat's
//     `P` column and requires both sides to have at least -min-samples samples.
//   - benchmark identity pairing: pairs sec/op and allocs/op rows 1-to-1 by
//     canonical benchmark identity, rejecting duplicates and unpaired rows, and
//     optionally verifies every signal listed in -require-signals is present in
//     the paired set.
//   - sec/op: flags any statistically significant timing slowdown >= max-ns-pct
//     (strict `< max-ns-pct`) as a violation (or a `::warning::` when
//     -timing-warn-only is set), while always failing closed on unverifiable
//     `?` comparisons and structural preconditions. Non-significant deltas (`~`)
//     pass once column order and sample counts pass.
//   - allocs/op: always strictly rejects any candidate whose median allocation
//     count exceeds base by more than max-extra-allocs (default 0, catching
//     `0 -> 1` even when benchstat prints `?` in `vs base`), or any
//     missing/unpaired column.
//
// Exit codes:
//   - 0: all required tables and benchmark rows met the gate
//   - 1: one or more regressions or missing required tables/rows
//   - 2: usage, flag, CSV parse, or I/O error
//
// -input must name a regular file (or symlink to one) of at most 32 MiB; pipes
// and FIFOs are rejected.
package main

import (
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
)

const (
	exitOK   = 0
	exitFail = 1
	exitErr  = 2

	maxBenchstatCSVBytes int64 = 32 << 20
)

const usageText = `usage: benchgate -input=FILE [-base-col=direct] [-cand-col=routing_disabled] [-min-samples=6] [-max-ns-pct=2.0] [-timing-warn-only=false] [-max-extra-allocs=0] [-min-benchmarks=1] [-require-prefix=PREFIX] [-require-signals=traces,logs,metrics] [-summary=FILE]

-input FILE must be a regular file of at most 32 MiB; pipes and FIFOs are not
accepted.
`

type options struct {
	input          string
	baseCol        string
	candCol        string
	minSamples     int
	maxNsPct       float64
	timingWarnOnly bool
	maxExtraAllocs float64
	minBenchmarks  int
	requirePrefix  string
	requireSignals []string
	summary        string
}

type benchRow struct {
	pkg      string
	name     string
	unit     string
	baseCol  string
	candCol  string
	baseVal  float64
	candVal  float64
	vsBase   string
	pText    string
	parseErr string
}

type violation struct {
	row    benchRow
	reason string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseFlags(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stdout, usageText)
			return exitOK
		}
		_, _ = fmt.Fprintf(stderr, "benchgate: %v\n\n%s", err, usageText)
		return exitErr
	}

	raw, err := readBoundedRegularFile(opts.input, maxBenchstatCSVBytes)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "benchgate: reading %s: %v\n", opts.input, err)
		return exitErr
	}

	rows, err := parseBenchstatCSV(strings.NewReader(string(raw)))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "benchgate: parsing %s: %v\n", opts.input, err)
		return exitErr
	}

	eval := evaluateRows(rows, opts)
	if err := writeReport(stdout, eval, opts); err != nil {
		_, _ = fmt.Fprintf(stderr, "benchgate: writing report: %v\n", err)
		return exitErr
	}
	if opts.summary != "" {
		if err := appendSummary(opts.summary, eval, opts); err != nil {
			_, _ = fmt.Fprintf(stderr, "benchgate: writing summary: %v\n", err)
			return exitErr
		}
	}

	for _, w := range eval.warnings {
		_, _ = fmt.Fprintf(stderr, "::warning::benchgate: %s [%s]: %s\n", w.row.displayName(), w.row.unit, w.reason)
	}

	if len(eval.violations) > 0 {
		for _, v := range eval.violations {
			_, _ = fmt.Fprintf(stderr, "benchgate: FAIL: %s [%s]: %s\n", v.row.displayName(), v.row.unit, v.reason)
		}
		_, _ = fmt.Fprintf(stderr, "benchgate: FAIL: %d violation(s) across %d timing and %d alloc rows\n",
			len(eval.violations), eval.timingCount, eval.allocCount)
		return exitFail
	}

	if opts.timingWarnOnly {
		_, _ = fmt.Fprintf(stdout, "benchgate: PASS (%d timing warning(s)): %d timing rows (warn >= +%.2f%% ns/op) and %d alloc rows (<= %.2f extra allocs/op)\n",
			len(eval.warnings), eval.timingCount, opts.maxNsPct, eval.allocCount, opts.maxExtraAllocs)
		return exitOK
	}

	_, _ = fmt.Fprintf(stdout, "benchgate: PASS: %d timing rows (< %.2f%% ns/op) and %d alloc rows (<= %.2f extra allocs/op)\n",
		eval.timingCount, opts.maxNsPct, eval.allocCount, opts.maxExtraAllocs)
	return exitOK
}

func parseFlags(args []string) (options, error) {
	var (
		opts              options
		requireSignalsRaw string
	)
	fs := flag.NewFlagSet("benchgate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.input, "input", "", "path to benchstat -format csv output")
	fs.StringVar(&opts.baseCol, "base-col", "direct", "required base column header name in benchstat CSV")
	fs.StringVar(&opts.candCol, "cand-col", "routing_disabled", "required candidate column header name in benchstat CSV")
	fs.IntVar(&opts.minSamples, "min-samples", 6, "minimum required sample count per side parsed from benchstat P column")
	fs.Float64Var(&opts.maxNsPct, "max-ns-pct", 2.0, "strict upper bound on statistically significant sec/op slowdown percentage")
	fs.BoolVar(&opts.timingWarnOnly, "timing-warn-only", false, "report sec/op threshold exceedances as warnings while keeping allocations and structural checks blocking")
	fs.Float64Var(&opts.maxExtraAllocs, "max-extra-allocs", 0.0, "maximum allowed candidate minus base allocs/op delta")
	fs.IntVar(&opts.minBenchmarks, "min-benchmarks", 1, "minimum number of paired benchmarks required in both sec/op and allocs/op tables")
	fs.StringVar(&opts.requirePrefix, "require-prefix", "", "optional required benchmark name prefix")
	fs.StringVar(&requireSignalsRaw, "require-signals", "", "optional comma-separated list of signal=<name> values required in paired benchmarks")
	fs.StringVar(&opts.summary, "summary", "", "optional path to append a Markdown summary table")

	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() > 0 {
		return options{}, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(opts.input) == "" {
		return options{}, errors.New("-input is required")
	}
	opts.baseCol = strings.TrimSpace(opts.baseCol)
	opts.candCol = strings.TrimSpace(opts.candCol)
	if opts.baseCol == "" {
		return options{}, errors.New("-base-col is required")
	}
	if opts.candCol == "" {
		return options{}, errors.New("-cand-col is required")
	}
	if opts.baseCol == opts.candCol {
		return options{}, fmt.Errorf("-base-col and -cand-col must differ (both %q)", opts.baseCol)
	}
	if opts.minSamples < 1 {
		return options{}, fmt.Errorf("-min-samples must be >= 1 (got %d)", opts.minSamples)
	}
	if math.IsNaN(opts.maxNsPct) || math.IsInf(opts.maxNsPct, 0) || opts.maxNsPct <= 0 {
		return options{}, fmt.Errorf("-max-ns-pct must be a finite number > 0 (got %v)", opts.maxNsPct)
	}
	if math.IsNaN(opts.maxExtraAllocs) || math.IsInf(opts.maxExtraAllocs, 0) || opts.maxExtraAllocs < 0 {
		return options{}, fmt.Errorf("-max-extra-allocs must be a finite number >= 0 (got %v)", opts.maxExtraAllocs)
	}
	if opts.minBenchmarks < 1 {
		return options{}, fmt.Errorf("-min-benchmarks must be >= 1 (got %d)", opts.minBenchmarks)
	}
	if requireSignalsRaw != "" {
		seenSignals := make(map[string]struct{})
		for _, rawSig := range strings.Split(requireSignalsRaw, ",") {
			sig := strings.TrimSpace(rawSig)
			if sig == "" {
				return options{}, errors.New("-require-signals contains an empty entry")
			}
			if _, dup := seenSignals[sig]; dup {
				return options{}, fmt.Errorf("-require-signals contains duplicate signal %q", sig)
			}
			seenSignals[sig] = struct{}{}
			opts.requireSignals = append(opts.requireSignals, sig)
		}
	}
	return opts, nil
}

func parseBenchstatCSV(r io.Reader) ([]benchRow, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1

	var (
		rows        []benchRow
		curPkg      string
		curBaseCol  string
		curCandCol  string
		curUnit     string
		inDataTable bool
	)

	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading CSV: %w", err)
		}
		if len(rec) == 0 || (len(rec) == 1 && strings.TrimSpace(rec[0]) == "") {
			inDataTable = false
			curUnit = ""
			continue
		}
		if len(rec) == 1 {
			line := strings.TrimSpace(rec[0])
			if pkg, ok := strings.CutPrefix(line, "pkg:"); ok {
				curPkg = strings.TrimSpace(pkg)
			}
			inDataTable = false
			curUnit = ""
			continue
		}

		// Column-name header row: ,<base>,,<cand>,,,
		if len(rec) == 7 && rec[0] == "" && rec[2] == "" && rec[5] == "" && rec[6] == "" &&
			strings.TrimSpace(rec[1]) != "" && strings.TrimSpace(rec[3]) != "" {
			curBaseCol = strings.TrimSpace(rec[1])
			curCandCol = strings.TrimSpace(rec[3])
			inDataTable = false
			curUnit = ""
			continue
		}

		// Unit header row: ,<unit>,CI,<unit>,CI,vs base,P
		if len(rec) == 7 && rec[0] == "" &&
			strings.TrimSpace(rec[2]) == "CI" &&
			strings.TrimSpace(rec[4]) == "CI" &&
			strings.TrimSpace(rec[5]) == "vs base" &&
			strings.TrimSpace(rec[6]) == "P" {
			unit := strings.TrimSpace(rec[1])
			candUnit := strings.TrimSpace(rec[3])
			if unit == "" || unit != candUnit {
				return nil, fmt.Errorf("mismatched CSV unit headers: base=%q cand=%q", unit, candUnit)
			}
			curUnit = unit
			inDataTable = true
			continue
		}

		if !inDataTable || curUnit == "" {
			continue
		}

		name := strings.TrimSpace(rec[0])
		if name == "" || name == "geomean" {
			continue
		}

		row := benchRow{
			pkg:     curPkg,
			name:    name,
			unit:    curUnit,
			baseCol: curBaseCol,
			candCol: curCandCol,
		}
		if len(rec) != 7 {
			row.parseErr = fmt.Sprintf("expected 7 CSV columns, got %d", len(rec))
			rows = append(rows, row)
			continue
		}

		row.vsBase = strings.TrimSpace(rec[5])
		row.pText = strings.TrimSpace(rec[6])

		baseStr := strings.TrimSpace(rec[1])
		candStr := strings.TrimSpace(rec[3])
		baseVal, bErr := strconv.ParseFloat(baseStr, 64)
		candVal, cErr := strconv.ParseFloat(candStr, 64)
		switch {
		case bErr != nil || math.IsNaN(baseVal) || math.IsInf(baseVal, 0):
			row.parseErr = fmt.Sprintf("missing or invalid base value %q", baseStr)
		case cErr != nil || math.IsNaN(candVal) || math.IsInf(candVal, 0):
			row.parseErr = fmt.Sprintf("missing or invalid candidate value %q", candStr)
		default:
			row.baseVal = baseVal
			row.candVal = candVal
		}
		rows = append(rows, row)
	}
	return rows, nil
}

type evalResult struct {
	timingRows  []benchRow
	allocRows   []benchRow
	timingCount int
	allocCount  int
	warnings    []violation
	violations  []violation
}

func (r benchRow) displayName() string {
	if r.pkg != "" {
		return r.pkg + ":" + r.name
	}
	return r.name
}

// extractBenchmarkSignal extracts the value from a `/signal=<name>` segment in
// a Go benchmark name after stripping any trailing `-<GOMAXPROCS>` suffix.
func extractBenchmarkSignal(name string) (string, bool) {
	trimmed := name
	if dash := strings.LastIndexByte(trimmed, '-'); dash > 0 {
		suffix := trimmed[dash+1:]
		allDigits := len(suffix) > 0
		for i := range len(suffix) {
			if suffix[i] < '0' || suffix[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			trimmed = trimmed[:dash]
		}
	}
	var found string
	for _, seg := range strings.Split(trimmed, "/") {
		val, ok := strings.CutPrefix(seg, "signal=")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" || found != "" {
			return "", false
		}
		found = val
	}
	return found, found != ""
}

func evaluateRows(rows []benchRow, opts options) evalResult {
	var res evalResult
	timingByKey := make(map[string]benchRow)
	allocByKey := make(map[string]benchRow)
	var (
		timingOrder []string
		allocOrder  []string
	)
	for _, r := range rows {
		if opts.requirePrefix != "" && !strings.HasPrefix(r.name, opts.requirePrefix) {
			continue
		}
		key := r.displayName()
		switch r.unit {
		case "sec/op":
			res.timingRows = append(res.timingRows, r)
			res.timingCount++
			if _, dup := timingByKey[key]; dup {
				res.violations = append(res.violations, violation{
					row:    r,
					reason: fmt.Sprintf("duplicate sec/op row for benchmark %q", key),
				})
			} else {
				timingByKey[key] = r
				timingOrder = append(timingOrder, key)
			}
			errReason, warnReason := checkTimingRow(r, opts)
			if errReason != "" {
				res.violations = append(res.violations, violation{row: r, reason: errReason})
			}
			if warnReason != "" {
				res.warnings = append(res.warnings, violation{row: r, reason: warnReason})
			}
		case "allocs/op":
			res.allocRows = append(res.allocRows, r)
			res.allocCount++
			if _, dup := allocByKey[key]; dup {
				res.violations = append(res.violations, violation{
					row:    r,
					reason: fmt.Sprintf("duplicate allocs/op row for benchmark %q", key),
				})
			} else {
				allocByKey[key] = r
				allocOrder = append(allocOrder, key)
			}
			if reason := checkAllocRow(r, opts); reason != "" {
				res.violations = append(res.violations, violation{row: r, reason: reason})
			}
		}
	}

	if res.timingCount < opts.minBenchmarks {
		res.violations = append(res.violations, violation{
			row:    benchRow{name: "<gate>", unit: "sec/op"},
			reason: fmt.Sprintf("evaluated %d sec/op benchmarks, want >= %d", res.timingCount, opts.minBenchmarks),
		})
	}
	if res.allocCount < opts.minBenchmarks {
		res.violations = append(res.violations, violation{
			row:    benchRow{name: "<gate>", unit: "allocs/op"},
			reason: fmt.Sprintf("evaluated %d allocs/op benchmarks, want >= %d", res.allocCount, opts.minBenchmarks),
		})
	}

	var pairedKeys []string
	for _, key := range timingOrder {
		if _, ok := allocByKey[key]; !ok {
			res.violations = append(res.violations, violation{
				row:    timingByKey[key],
				reason: "missing matching allocs/op row for benchmark",
			})
			continue
		}
		pairedKeys = append(pairedKeys, key)
	}
	for _, key := range allocOrder {
		if _, ok := timingByKey[key]; !ok {
			res.violations = append(res.violations, violation{
				row:    allocByKey[key],
				reason: "missing matching sec/op row for benchmark",
			})
		}
	}
	if res.timingCount >= opts.minBenchmarks && res.allocCount >= opts.minBenchmarks && len(pairedKeys) < opts.minBenchmarks {
		res.violations = append(res.violations, violation{
			row:    benchRow{name: "<gate>", unit: "pairing"},
			reason: fmt.Sprintf("paired %d unique benchmarks across sec/op and allocs/op, want >= %d", len(pairedKeys), opts.minBenchmarks),
		})
	}

	if len(opts.requireSignals) > 0 {
		pairedSignals := make(map[string]bool, len(pairedKeys))
		for _, key := range pairedKeys {
			if sig, ok := extractBenchmarkSignal(timingByKey[key].name); ok {
				pairedSignals[sig] = true
			}
		}
		for _, sig := range opts.requireSignals {
			if !pairedSignals[sig] {
				res.violations = append(res.violations, violation{
					row:    benchRow{name: "<gate>", unit: "signal"},
					reason: fmt.Sprintf("missing required signal %q in paired sec/op and allocs/op rows", sig),
				})
			}
		}
	}
	return res
}

// parseSampleCounts extracts the base and candidate sample counts from
// benchstat's P column, which formats equal counts as `n=K` (e.g. `p=0.100 n=3`)
// and unequal counts as `n=B+C` (e.g. `p=0.024 n=3+6`).
func parseSampleCounts(pText string) (baseN, candN int, ok bool) {
	found := false
	for _, tok := range strings.Fields(pText) {
		val, hasPrefix := strings.CutPrefix(tok, "n=")
		if !hasPrefix {
			continue
		}
		if found {
			return 0, 0, false
		}
		if bStr, cStr, split := strings.Cut(val, "+"); split {
			b, bErr := strconv.Atoi(bStr)
			c, cErr := strconv.Atoi(cStr)
			if bErr != nil || cErr != nil || b <= 0 || c <= 0 {
				return 0, 0, false
			}
			baseN, candN = b, c
		} else {
			n, err := strconv.Atoi(val)
			if err != nil || n <= 0 {
				return 0, 0, false
			}
			baseN, candN = n, n
		}
		found = true
	}
	return baseN, candN, found
}

func checkRowPreconditions(r benchRow, opts options) string {
	if r.parseErr != "" {
		return r.parseErr
	}
	if r.baseCol != opts.baseCol || r.candCol != opts.candCol {
		return fmt.Sprintf("column mismatch: got base=%q cand=%q, want base=%q cand=%q",
			r.baseCol, r.candCol, opts.baseCol, opts.candCol)
	}
	if strings.Contains(strings.ToLower(r.pText), "need >=") {
		return fmt.Sprintf("insufficient benchmark samples (%s)", r.pText)
	}
	baseN, candN, ok := parseSampleCounts(r.pText)
	if !ok {
		return fmt.Sprintf("missing or invalid sample count in P=%q", r.pText)
	}
	if baseN < opts.minSamples || candN < opts.minSamples {
		return fmt.Sprintf("insufficient benchmark samples: base n=%d, cand n=%d, want >= %d",
			baseN, candN, opts.minSamples)
	}
	return ""
}

func checkTimingRow(r benchRow, opts options) (errReason, warnReason string) {
	if reason := checkRowPreconditions(r, opts); reason != "" {
		return reason, ""
	}
	if r.vsBase == "~" {
		return "", ""
	}
	pct, ok := parseSignedPercent(r.vsBase)
	if !ok {
		return fmt.Sprintf("unverifiable sec/op delta %q (P=%q)", r.vsBase, r.pText), ""
	}
	if pct >= opts.maxNsPct {
		msg := fmt.Sprintf("sec/op regression %s >= %.2f%% limit (%s)", r.vsBase, opts.maxNsPct, r.pText)
		if opts.timingWarnOnly {
			return "", msg
		}
		return msg, ""
	}
	return "", ""
}

func checkAllocRow(r benchRow, opts options) string {
	if reason := checkRowPreconditions(r, opts); reason != "" {
		return reason
	}
	extra := r.candVal - r.baseVal
	if extra > opts.maxExtraAllocs {
		return fmt.Sprintf("allocs/op regression: base=%.3g cand=%.3g (+%.3g > %.3g allowed, vs_base=%s)",
			r.baseVal, r.candVal, extra, opts.maxExtraAllocs, r.vsBase)
	}
	if pct, ok := parseSignedPercent(r.vsBase); ok && pct > 0 && opts.maxExtraAllocs == 0 {
		return fmt.Sprintf("allocs/op percentage regression %s exceeds 0 extra allocs/op limit", r.vsBase)
	}
	return ""
}

func parseSignedPercent(s string) (float64, bool) {
	if len(s) < 3 || (s[0] != '+' && s[0] != '-') || s[len(s)-1] != '%' {
		return 0, false
	}
	v, err := strconv.ParseFloat(s[:len(s)-1], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

func writeReport(w io.Writer, eval evalResult, opts options) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "BENCHMARK\tUNIT\tBASE\tCANDIDATE\tVS_BASE\tP"); err != nil {
		return err
	}
	for _, r := range eval.timingRows {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%.6g\t%.6g\t%s\t%s\n",
			r.displayName(), r.unit, r.baseVal, r.candVal, r.vsBase, r.pText); err != nil {
			return err
		}
	}
	for _, r := range eval.allocRows {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%.6g\t%.6g\t%s\t%s\n",
			r.displayName(), r.unit, r.baseVal, r.candVal, r.vsBase, r.pText); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	timingLimit := fmt.Sprintf("sec/op < +%.2f%%", opts.maxNsPct)
	if opts.timingWarnOnly {
		timingLimit = fmt.Sprintf("sec/op warn >= +%.2f%%", opts.maxNsPct)
	}
	_, err := fmt.Fprintf(w, "limits: base=%s cand=%s min_samples=%d %s, extra allocs/op <= %.2f\n",
		opts.baseCol, opts.candCol, opts.minSamples, timingLimit, opts.maxExtraAllocs)
	return err
}

func appendSummary(path string, eval evalResult, opts options) error {
	return appendSummaryWithOpener(path, eval, opts, func(p string) (io.WriteCloser, error) {
		return os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	})
}

func appendSummaryWithOpener(
	path string,
	eval evalResult,
	opts options,
	open func(string) (io.WriteCloser, error),
) (err error) {
	f, err := open(path)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()

	status := "PASS"
	switch {
	case len(eval.violations) > 0:
		status = "FAIL"
	case len(eval.warnings) > 0:
		status = fmt.Sprintf("PASS (with %d timing warning(s))", len(eval.warnings))
	}
	timingDesc := fmt.Sprintf("`sec/op < +%.2f%%`", opts.maxNsPct)
	if opts.timingWarnOnly {
		timingDesc = fmt.Sprintf("`sec/op warn >= +%.2f%%`", opts.maxNsPct)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n#### Routing fast-path gate: %s (`%s` vs `%s`, `n >= %d`, %s, `extra allocs/op <= %.2f`)\n\n",
		status, opts.baseCol, opts.candCol, opts.minSamples, timingDesc, opts.maxExtraAllocs)
	b.WriteString("| Benchmark | Unit | Base | Candidate | vs base | P |\n")
	b.WriteString("| --- | --- | ---: | ---: | ---: | --- |\n")
	for _, r := range eval.timingRows {
		fmt.Fprintf(&b, "| `%s` | `%s` | %.6g | %.6g | %s | %s |\n",
			r.displayName(), r.unit, r.baseVal, r.candVal, r.vsBase, r.pText)
	}
	for _, r := range eval.allocRows {
		fmt.Fprintf(&b, "| `%s` | `%s` | %.6g | %.6g | %s | %s |\n",
			r.displayName(), r.unit, r.baseVal, r.candVal, r.vsBase, r.pText)
	}
	if len(eval.warnings) > 0 {
		b.WriteString("\n**Warnings (non-blocking):**\n")
		for _, w := range eval.warnings {
			fmt.Fprintf(&b, "- `%s` (`%s`): %s\n", w.row.displayName(), w.row.unit, w.reason)
		}
	}
	if len(eval.violations) > 0 {
		b.WriteString("\n**Violations:**\n")
		for _, v := range eval.violations {
			fmt.Fprintf(&b, "- `%s` (`%s`): %s\n", v.row.displayName(), v.row.unit, v.reason)
		}
	}
	_, err = io.WriteString(f, b.String())
	return err
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	return readBoundedRegularFileWithHooks(path, maxBytes, openRegularReadOnly, os.SameFile)
}

func readBoundedRegularFileWithHooks(
	path string,
	maxBytes int64,
	openFn func(string) (*os.File, error),
	sameFileFn func(os.FileInfo, os.FileInfo) bool,
) ([]byte, error) {
	if maxBytes <= 0 || maxBytes == math.MaxInt64 {
		return nil, fmt.Errorf("invalid maximum file size %d", maxBytes)
	}
	if openFn == nil {
		openFn = openRegularReadOnly
	}
	if sameFileFn == nil {
		sameFileFn = os.SameFile
	}
	// Stat (not Lstat) so valid symlinks to regular files work in CI/workspace
	// runs, while directories, FIFOs, and devices fail immediately before open.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, errors.New("path is a directory")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("path is not a regular file")
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds maximum size of %d bytes", info.Size(), maxBytes)
	}
	// Prime lazy file-ID lookup on Windows (os.Stat uses GetFileAttributesEx
	// and resolves volume/index on the first os.SameFile call) before opening.
	if !sameFileFn(info, info) {
		return nil, errors.New("file changed or is not a regular file")
	}
	f, err := openFn(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fInfo.Mode().IsRegular() || !sameFileFn(info, fInfo) {
		return nil, errors.New("file changed or is not a regular file")
	}
	if fInfo.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds maximum size of %d bytes", fInfo.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("content exceeds maximum size of %d bytes", maxBytes)
	}
	return data, nil
}
