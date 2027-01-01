// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Command covercheck enforces a statement coverage floor on selected packages
// of a Go coverage profile written by go test -coverprofile.
//
// Usage:
//
//	go run ./tools/internal/covercheck -profile=FILE [-min=80] [-summary=FILE] [-gomod=go.mod] PACKAGE...
//
// Each PACKAGE is a module-relative package directory: "." for the module
// root, or a path such as "./internal/schema". A package's coverage is the
// share of statements in its own non-test files that its tests executed,
// which is the figure go test -cover prints for it. A block that appears more
// than once in the profile counts once, as covered if any entry executed it.
//
// covercheck prints one row per package plus an aggregate row across all
// requested packages. It exits with status 1 when a package is below the
// floor, has no statements, or is missing from the profile, and with status 2
// on a usage, profile, or I/O error. When -summary names a file, such as
// $GITHUB_STEP_SUMMARY, the same rows (including the aggregate row) are
// appended to it as a Markdown table, whether or not the check passes.
//
// -profile (up to 64 MiB) and -gomod (up to 1 MiB) must name regular files (or
// symlinks to regular files); /dev/stdin (including redirected regular files on
// macOS, where stat and fstat report different device numbers), pipes, and FIFOs
// are rejected. Pass regular file paths instead.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/internal/boundedfile"
)

const (
	exitOK         = 0
	exitBelowFloor = 1
	exitUsage      = 2

	maxCoverProfileBytes int64 = 64 << 20
	maxGoModBytes        int64 = 1 << 20
)

const usageText = `usage: covercheck -profile=FILE [-min=PERCENT] [-summary=FILE] [-gomod=FILE] PACKAGE...

Fails when any PACKAGE ("." or "./path") covers less than -min percent of its
statements in FILE, a profile written by go test -coverprofile.
-profile (up to 64 MiB) and -gomod (up to 1 MiB) must name regular files (or
symlinks to regular files); /dev/stdin (including redirected regular files on
macOS), pipes, and FIFOs are not accepted. Pass regular file paths instead.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// pkgArg is one requested package: the argument as given, and its
// slash-separated directory relative to the module root ("" for the root).
type pkgArg struct {
	arg string
	rel string
}

type options struct {
	profile string
	min     float64
	minRat  *big.Rat
	summary string
	goMod   string
	pkgs    []pkgArg
}

type minFlag struct {
	raw string
	val float64
}

func (m *minFlag) String() string {
	return m.raw
}

func (m *minFlag) Set(s string) error {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return err
	}
	m.raw = s
	m.val = v
	return nil
}

func parseMinRatio(raw string, fallback float64) (*big.Rat, bool) {
	if !strings.ContainsRune(raw, '/') {
		if r, ok := new(big.Rat).SetString(raw); ok {
			return r.Quo(r, big.NewRat(100, 1)), true
		}
	}
	if r := new(big.Rat).SetFloat64(fallback); r != nil {
		return r.Quo(r, big.NewRat(100, 1)), true
	}
	return nil, false
}

func (o options) minRatio() (*big.Rat, error) {
	if o.minRat != nil {
		if o.minRat.Sign() <= 0 || o.minRat.Cmp(big.NewRat(1, 1)) > 0 {
			return nil, fmt.Errorf("invalid coverage floor %s: must be greater than 0 and at most 100%%", o.minRat.RatString())
		}
		return o.minRat, nil
	}
	if math.IsNaN(o.min) || math.IsInf(o.min, 0) || o.min <= 0 || o.min > 100 {
		return nil, fmt.Errorf("invalid coverage floor %v: must be greater than 0 and at most 100", o.min)
	}
	r, ok := parseMinRatio(strconv.FormatFloat(o.min, 'f', -1, 64), o.min)
	if !ok || r.Sign() <= 0 || r.Cmp(big.NewRat(1, 1)) > 0 {
		return nil, fmt.Errorf("invalid coverage floor %v: must be greater than 0 and at most 100", o.min)
	}
	return r, nil
}

// coverage counts the statements of one package.
type coverage struct {
	covered int64
	total   int64
}

// status is the outcome for one requested package.
type status int

const (
	statusOK status = iota
	statusBelowFloor
	statusNoStatements
	statusMissing
)

func (s status) String() string {
	switch s {
	case statusOK:
		return "ok"
	case statusBelowFloor:
		return "below floor"
	case statusNoStatements:
		return "no statements"
	default:
		return "missing from profile"
	}
}

type result struct {
	pkg    string
	cov    coverage
	status status
}

func (c coverage) percent() string {
	if c.total == 0 {
		return "-"
	}
	return fmt.Sprintf("%.2f%%", 100*float64(c.covered)/float64(c.total))
}

func (r result) percent() string {
	return r.cov.percent()
}

// errReported marks a flag error that the flag package already printed.
var errReported = errors.New("flag error already reported")

func run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseArgs(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	if err != nil {
		if !errors.Is(err, errReported) {
			_, _ = fmt.Fprintf(stderr, "covercheck: %v\n\n%s", err, usageText)
		}
		return exitUsage
	}
	modulePath, err := readModulePath(opts.goMod)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "covercheck: %v\n", err)
		return exitUsage
	}
	data, err := boundedfile.ReadRegularFile(opts.profile, maxCoverProfileBytes)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "covercheck: %v\n", boundedfile.FormatReadFileError(opts.profile, "", err))
		return exitUsage
	}
	byPkg, err := parseProfile(string(data), opts.profile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "covercheck: %v\n", err)
		return exitUsage
	}

	results, err := evaluate(opts, modulePath, byPkg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "covercheck: %v\n", err)
		return exitUsage
	}
	if err := writeTable(stdout, results); err != nil {
		_, _ = fmt.Fprintf(stderr, "covercheck: writing report: %v\n", err)
		return exitUsage
	}
	if opts.summary != "" {
		if err := appendSummary(opts.summary, opts.min, results); err != nil {
			_, _ = fmt.Fprintf(stderr, "covercheck: writing summary: %v\n", err)
			return exitUsage
		}
	}

	failed := 0
	for _, r := range results {
		switch r.status {
		case statusOK:
			continue
		case statusBelowFloor:
			_, _ = fmt.Fprintf(stderr, "covercheck: %s covers %s of its statements (%d of %d), below the %.2f%% floor\n",
				r.pkg, r.percent(), r.cov.covered, r.cov.total, opts.min)
		case statusNoStatements:
			_, _ = fmt.Fprintf(stderr, "covercheck: %s has no statements in %s\n", r.pkg, opts.profile)
		case statusMissing:
			_, _ = fmt.Fprintf(stderr, "covercheck: %s is missing from %s; run go test -coverprofile over it\n", r.pkg, opts.profile)
		}
		failed++
	}
	if failed > 0 {
		_, _ = fmt.Fprintf(stderr, "covercheck: FAIL: %d of %d packages do not meet the %.2f%% coverage floor\n",
			failed, len(results), opts.min)
		return exitBelowFloor
	}
	_, _ = fmt.Fprintf(stdout, "covercheck: all %d packages meet the %.2f%% coverage floor\n", len(results), opts.min)
	return exitOK
}

func parseArgs(args []string, stderr io.Writer) (options, error) {
	var opts options
	fs := flag.NewFlagSet("covercheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(fs.Output(), usageText, "\nFlags:\n")
		fs.PrintDefaults()
	}
	minArg := minFlag{raw: "80", val: 80}
	fs.StringVar(&opts.profile, "profile", "", "coverage profile written by go test -coverprofile (required)")
	fs.Var(&minArg, "min", "minimum statement coverage `percent` for each package, in (0, 100]")
	fs.StringVar(&opts.summary, "summary", "", "optional file to append a Markdown summary to, such as $GITHUB_STEP_SUMMARY")
	fs.StringVar(&opts.goMod, "gomod", "go.mod", "go.mod file that names the module the packages belong to")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, err
		}
		return opts, errReported
	}
	if opts.profile == "" {
		return opts, errors.New("-profile is required")
	}
	opts.min = minArg.val
	if math.IsNaN(opts.min) || math.IsInf(opts.min, 0) || opts.min <= 0 || opts.min > 100 {
		return opts, fmt.Errorf("-min=%v must be greater than 0 and at most 100", opts.min)
	}
	minRat, ok := parseMinRatio(minArg.raw, opts.min)
	if !ok || minRat.Sign() <= 0 || minRat.Cmp(big.NewRat(1, 1)) > 0 {
		return opts, fmt.Errorf("-min=%s must be greater than 0 and at most 100", minArg.raw)
	}
	opts.minRat = minRat
	if opts.goMod == "" {
		return opts, errors.New("-gomod must not be empty")
	}
	if fs.NArg() == 0 {
		return opts, errors.New("at least one package is required")
	}
	seen := make(map[string]bool, fs.NArg())
	for _, arg := range fs.Args() {
		rel, err := moduleRelativeDir(arg)
		if err != nil {
			return opts, err
		}
		if seen[rel] {
			return opts, fmt.Errorf("package %q is listed more than once", arg)
		}
		seen[rel] = true
		opts.pkgs = append(opts.pkgs, pkgArg{arg: arg, rel: rel})
	}
	return opts, nil
}

// moduleRelativeDir returns the slash-separated directory of a package
// argument relative to the module root: "" for ".", and "x/y" for "./x/y".
func moduleRelativeDir(arg string) (string, error) {
	if arg == "." {
		return "", nil
	}
	rel, ok := strings.CutPrefix(arg, "./")
	if !ok || rel == "" {
		return "", fmt.Errorf("package %q must be \".\" or a path starting with \"./\"", arg)
	}
	if strings.Contains(rel, `\`) || strings.Contains(rel, "...") || path.Clean(rel) != rel {
		return "", fmt.Errorf("package %q is not a clean package directory without wildcards", arg)
	}
	for _, elem := range strings.Split(rel, "/") {
		if elem == ".." {
			return "", fmt.Errorf("package %q leaves the module root", arg)
		}
	}
	return rel, nil
}

// readModulePath returns the module path declared in a go.mod file.
func readModulePath(goMod string) (string, error) {
	data, err := boundedfile.ReadRegularFile(goMod, maxGoModBytes)
	if err != nil {
		return "", boundedfile.FormatReadFileError(goMod, "", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if fields := strings.Fields(line); len(fields) == 0 || fields[0] != "module" {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "module"))
		if strings.HasPrefix(rest, `"`) || strings.HasPrefix(rest, "`") {
			end := strings.IndexByte(rest[1:], rest[0])
			if end < 0 {
				return "", fmt.Errorf("%s: unterminated module path in %q", goMod, line)
			}
			unquoted, err := strconv.Unquote(rest[:end+2])
			if err != nil {
				return "", fmt.Errorf("%s: module path in %q: %w", goMod, line, err)
			}
			rest = unquoted
		} else if i := strings.Index(rest, "//"); i >= 0 {
			rest = strings.TrimSpace(rest[:i])
		}
		if rest == "" || rest == "(" || strings.ContainsAny(rest, " \t") {
			return "", fmt.Errorf("%s: unsupported module directive %q", goMod, line)
		}
		return rest, nil
	}
	return "", fmt.Errorf("%s: no module directive", goMod)
}

// blockLine matches one profile block: file:startLine.startCol,endLine.endCol
// statements count.
var blockLine = regexp.MustCompile(`\A(.+):([0-9]+\.[0-9]+,[0-9]+\.[0-9]+) ([0-9]+) ([0-9]+)\z`)

type blockKey struct {
	file string
	span string
}

type block struct {
	statements int64
	covered    bool
}

// parseProfile totals the covered and total statements of every package in
// a text coverage profile, keyed by import path.
func parseProfile(text, name string) (map[string]coverage, error) {
	blocks := make(map[blockKey]*block)
	mode := ""
	for i, line := range strings.Split(text, "\n") {
		lineNo := i + 1
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		if m, ok := strings.CutPrefix(line, "mode: "); ok {
			switch m {
			case "set", "count", "atomic":
			default:
				return nil, fmt.Errorf("%s:%d: unknown coverage mode %q", name, lineNo, m)
			}
			if mode != "" && m != mode {
				return nil, fmt.Errorf("%s:%d: coverage mode %q conflicts with earlier mode %q", name, lineNo, m, mode)
			}
			mode = m
			continue
		}
		if mode == "" {
			return nil, fmt.Errorf("%s:%d: coverage block before the mode line", name, lineNo)
		}
		m := blockLine.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("%s:%d: malformed coverage block %q", name, lineNo, line)
		}
		statements, err := strconv.ParseInt(m[3], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: statement count: %w", name, lineNo, err)
		}
		count, err := strconv.ParseInt(m[4], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: execution count: %w", name, lineNo, err)
		}
		key := blockKey{file: m[1], span: m[2]}
		if b, ok := blocks[key]; ok {
			if b.statements != statements {
				return nil, fmt.Errorf("%s:%d: block %s:%s has %d statements, but an earlier entry has %d",
					name, lineNo, key.file, key.span, statements, b.statements)
			}
			b.covered = b.covered || count > 0
			continue
		}
		blocks[key] = &block{statements: statements, covered: count > 0}
	}
	if mode == "" {
		return nil, fmt.Errorf("%s: not a coverage profile: no mode line", name)
	}
	byPkg := make(map[string]coverage)
	for key, b := range blocks {
		pkg := path.Dir(key.file)
		c := byPkg[pkg]
		c.total += b.statements
		if b.covered {
			c.covered += b.statements
		}
		byPkg[pkg] = c
	}
	return byPkg, nil
}

// evaluate compares each requested package against the floor using exact
// rational arithmetic so that a package sitting exactly on the floor passes
// without IEEE-754 binary64 rounding error.
func evaluate(opts options, modulePath string, byPkg map[string]coverage) ([]result, error) {
	minRat, err := opts.minRatio()
	if err != nil {
		return nil, err
	}
	results := make([]result, 0, len(opts.pkgs))
	for _, p := range opts.pkgs {
		importPath := modulePath
		if p.rel != "" {
			importPath += "/" + p.rel
		}
		r := result{pkg: p.arg}
		cov, found := byPkg[importPath]
		r.cov = cov
		switch {
		case !found:
			r.status = statusMissing
		case cov.total == 0:
			r.status = statusNoStatements
		case new(big.Rat).SetFrac64(cov.covered, cov.total).Cmp(minRat) < 0:
			r.status = statusBelowFloor
		default:
			r.status = statusOK
		}
		results = append(results, r)
	}
	return results, nil
}

func aggregateCoverage(results []result) (coverage, string) {
	var total coverage
	failed := 0
	for _, r := range results {
		total.covered += r.cov.covered
		total.total += r.cov.total
		if r.status != statusOK {
			failed++
		}
	}
	if failed == 0 {
		return total, statusOK.String()
	}
	return total, fmt.Sprintf("%d of %d failed", failed, len(results))
}

func writeTable(w io.Writer, results []result) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PACKAGE\tCOVERAGE\tCOVERED\tSTATEMENTS\tSTATUS")
	for _, r := range results {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\n", r.pkg, r.percent(), r.cov.covered, r.cov.total, r.status)
	}
	agg, aggStatus := aggregateCoverage(results)
	_, _ = fmt.Fprintf(tw, "AGGREGATE\t%s\t%d\t%d\t%s\n", agg.percent(), agg.covered, agg.total, aggStatus)
	return tw.Flush()
}

func appendSummary(name string, minPercent float64, results []result) (err error) {
	var b strings.Builder
	fmt.Fprintf(&b, "### Package statement coverage (floor %.2f%%)\n\n", minPercent)
	b.WriteString("| Package | Coverage | Covered | Statements | Status |\n")
	b.WriteString("| --- | ---: | ---: | ---: | --- |\n")
	for _, r := range results {
		fmt.Fprintf(&b, "| `%s` | %s | %d | %d | %s |\n", r.pkg, r.percent(), r.cov.covered, r.cov.total, r.status)
	}
	agg, aggStatus := aggregateCoverage(results)
	fmt.Fprintf(&b, "| **Aggregate** | **%s** | **%d** | **%d** | **%s** |\n", agg.percent(), agg.covered, agg.total, aggStatus)
	b.WriteString("\n")

	f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	_, err = io.WriteString(f, b.String())
	return err
}
