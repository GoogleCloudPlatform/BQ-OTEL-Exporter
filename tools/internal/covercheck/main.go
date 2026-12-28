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
// symlinks to regular files); pipes and FIFOs are rejected.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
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
-profile (up to 64 MiB) and -gomod (up to 1 MiB) must be regular files; pipes
and FIFOs are not accepted.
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
	summary string
	goMod   string
	pkgs    []pkgArg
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
	data, err := readBoundedRegularFile(opts.profile, maxCoverProfileBytes)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "covercheck: %v\n", err)
		return exitUsage
	}
	byPkg, err := parseProfile(string(data), opts.profile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "covercheck: %v\n", err)
		return exitUsage
	}

	results := evaluate(opts, modulePath, byPkg)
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
	fs.StringVar(&opts.profile, "profile", "", "coverage profile written by go test -coverprofile (required)")
	fs.Float64Var(&opts.min, "min", 80, "minimum statement coverage percent for each package, in (0, 100]")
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
	if math.IsNaN(opts.min) || opts.min <= 0 || opts.min > 100 {
		return opts, fmt.Errorf("-min=%v must be greater than 0 and at most 100", opts.min)
	}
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
	data, err := readBoundedRegularFile(goMod, maxGoModBytes)
	if err != nil {
		return "", err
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

// evaluate compares each requested package against the floor. A package
// passes when covered/total >= min/100, compared without division so that a
// package sitting exactly on the floor passes.
func evaluate(opts options, modulePath string, byPkg map[string]coverage) []result {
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
		case float64(cov.covered)*100 < opts.min*float64(cov.total):
			r.status = statusBelowFloor
		default:
			r.status = statusOK
		}
		results = append(results, r)
	}
	return results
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
		return nil, fmt.Errorf("%s: invalid maximum file size %d", path, maxBytes)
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
		return nil, fmt.Errorf("%s: path is a directory", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: path is not a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%s: file size %d exceeds maximum size of %d bytes", path, info.Size(), maxBytes)
	}
	// Prime lazy file-ID lookup on Windows (os.Stat uses GetFileAttributesEx
	// and resolves volume/index on the first os.SameFile call) before opening.
	if !sameFileFn(info, info) {
		return nil, fmt.Errorf("%s: file changed or is not a regular file", path)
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
		return nil, fmt.Errorf("%s: file changed or is not a regular file", path)
	}
	if fInfo.Size() > maxBytes {
		return nil, fmt.Errorf("%s: file size %d exceeds maximum size of %d bytes", path, fInfo.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s: content exceeds maximum size of %d bytes", path, maxBytes)
	}
	return data, nil
}
