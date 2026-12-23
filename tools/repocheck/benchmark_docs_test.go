// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	v010BenchmarkDocRelPath = "docs/benchmarks/v0.1.0-performance-envelope.md"
	v040BenchmarkDocRelPath = "docs/benchmarks/v0.4.0-performance-envelope.md"
	v100BenchmarkDocRelPath = "docs/benchmarks/v1.0.0-performance-envelope.md"

	outreachGovernanceDocRelPath = "docs/upstream/outreach-and-governance.md"
	changelogDocRelPath          = "CHANGELOG.md"

	benchmarkFreshnessMaxDays   = 30
	coverageMathTolerancePct    = 0.02
	v100BenchmarkBaselineCommit = "1d52da94"
)

var (
	// v100BenchmarkReleaseRefDate anchors the <30-day freshness check before
	// CHANGELOG.md contains a dated ## [1.0.0] - YYYY-MM-DD release heading.
	// Once v1.0.0 is released in CHANGELOG.md, v100BenchmarkFreshnessRef uses
	// the release date from CHANGELOG.md automatically.
	v100BenchmarkReleaseRefDate = time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

	// v100MeasuredCoreCoveragePackages pins the exact 11 canonical core
	// packages measured for the dated 1d52da94 (2026-12-22) snapshot in
	// docs/benchmarks/v1.0.0-performance-envelope.md and
	// docs/upstream/outreach-and-governance.md so adding a future core package
	// to ciCoreCoveragePackages does not retroactively break historical dated
	// snapshots. README.md's live core-package count remains tied to
	// ciCoreCoveragePackages.
	v100MeasuredCoreCoveragePackages = []string{
		".", "./internal/bigquery", "./internal/clientinfo", "./internal/googlehttp",
		"./internal/metadata", "./internal/offload", "./internal/otlpjson",
		"./internal/protoenc", "./internal/redact", "./internal/schema",
		"./internal/transform",
	}

	benchmarkChangelogV100HeadingRE = regexp.MustCompile(`(?m)^##[ \t]+\[1\.0\.0\](?:[ \t].*)?$`)
	benchmarkChangelogV100DatedRE   = regexp.MustCompile(`^##[ \t]+\[1\.0\.0\][ \t]+-[ \t]+([0-9]{4}-[0-9]{2}-[0-9]{2})[ \t]*$`)
	benchmarkMeasurementDateRE      = regexp.MustCompile(`(?i)measurement\s+date[^0-9\n]*([0-9]{4}-[0-9]{2}-[0-9]{2})`)
	benchmarkCoverageRowRE          = regexp.MustCompile("(?m)^\\|\\s*`([^`]+)`\\s*\\|\\s*`?([0-9]+(?:\\.[0-9]+)?)%`?\\s*\\|\\s*`?([0-9,]+)\\s*/\\s*([0-9,]+)`?\\s*\\|")
	benchmarkAggregateRowRE         = regexp.MustCompile("(?m)^\\|\\s*\\*\\*Aggregate[^|]*\\|\\s*\\*\\*`?([0-9]+(?:\\.[0-9]+)?)%`?\\*\\*\\s*\\|\\s*\\*\\*`?([0-9,]+)\\s*/\\s*([0-9,]+)`?\\*\\*\\s*\\|")
	benchmarkReadmeAggCovRE         = regexp.MustCompile("`([0-9]+(?:\\.[0-9]+)?)%`\\s+aggregate")
	benchmarkReadmeStmtCountRE      = regexp.MustCompile("`([0-9,]+)\\s*/\\s*([0-9,]+)`\\s+statements")
	benchmarkReadmeCovRangeRE       = regexp.MustCompile("`([0-9]+(?:\\.[0-9]+)?)%`[–-]`([0-9]+(?:\\.[0-9]+)?)%`")
	benchmarkOutreachCovHeadingRE   = regexp.MustCompile(`(?m)^## Core library test coverage for contrib review[ \t]*$`)
	benchmarkMDLinkStripRE          = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
)

var benchmarkDocForbiddenPatterns = []struct {
	label string
	re    *regexp.Regexp
}{
	{label: "email address", re: regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`)},
	{label: "local linux home path", re: regexp.MustCompile(`(?i)/home/[A-Za-z0-9._-]+/`)},
	{label: "local macOS home path", re: regexp.MustCompile(`(?i)/Users/[A-Za-z0-9._-]+/`)},
	{label: "local Windows home path", re: regexp.MustCompile(`(?i)\b[A-Za-z]:\\Users\\`)},
	{label: "private/corporate hostname", re: regexp.MustCompile(`(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:corp|internal|local|lan)\b`)},
	{label: "FQDN hostname metadata", re: regexp.MustCompile(`(?i)\bhost(?:name)?\s*[:=]\s*[a-z0-9-]+(?:\.[a-z0-9-]+){2,}`)},
	{label: "local scratch or hidden directory", re: regexp.MustCompile(`(?i)/scratch/|/\.[a-z0-9_-]+/`)},
}

// benchmarkStripHTMLComments removes CommonMark HTML comments outside fenced
// code blocks, indented code blocks, and inline code spans by delegating to
// package repocheck's CommonMark block/comment walker (dfxWalkComments):
//   - Fenced code blocks (``` or ~~~, including inside blockquotes and lists)
//     are preserved verbatim unless hidden by an enclosing HTML comment.
//   - Line-start HTML comment blocks (up to 3 leading spaces before "<!--")
//     hide subsequent lines until "-->" (or container close / EOF if unclosed),
//     while self-closing "<!-->" and "<!--->" close on the opening line.
//   - Mid-paragraph "<!--" outside matched (including multi-line) CommonMark
//     backtick code spans strips only when closed by "-->" within the same
//     CommonMark paragraph (never crossing ATX headings, lists, blockquotes,
//     thematic breaks, fences, or blank lines).
func benchmarkStripHTMLComments(doc string) string {
	lines := strings.Split(docsNormalizeEOL(doc), "\n")
	walked := dfxWalkComments(lines, false /*initialInParagraph*/, false /*maskWithSpaces*/, true /*useRawLine*/)
	out := make([]string, len(walked))
	for i, w := range walked {
		out[i] = w.visible
	}
	return strings.Join(out, "\n")
}

// benchmarkVisibleProse returns Markdown prose outside fenced and indented
// code blocks and outside CommonMark HTML comments in a single pass via
// dfxWalkComments, so commented-out or code-block snippets cannot spoof
// freshness dates, coverage tables, or links and container-scoped fences
// (blockquotes, list items) cannot hide prose or expose commented blocks.
func benchmarkVisibleProse(doc string) string {
	lines := strings.Split(docsNormalizeEOL(doc), "\n")
	walked := dfxWalkComments(lines, false /*initialInParagraph*/, false /*maskWithSpaces*/, true /*useRawLine*/)
	out := make([]string, len(walked))
	for i, w := range walked {
		switch w.step.kind {
		case dfxEventFenceOpen, dfxEventFenceLine, dfxEventFenceClose, dfxEventIndentedCode:
			out[i] = ""
		default:
			out[i] = w.visible
		}
	}
	return strings.Join(out, "\n")
}

// benchmarkVisibleProseWithoutInlineCode returns Markdown prose outside fenced
// and indented code blocks, CommonMark HTML comments, and Markdown inline code
// spans (single- or multi-backtick) in a single dfxWalkComments pass. Grouping
// paragraphs using the first pass's own block-parser steps preserves wrapped
// inline code spans across blockquote `>` continuation lines while preventing
// space-padded Type 2 HTML comment tails (`<!-- c --> tail`) from being
// re-parsed as paragraph continuations or bridging dangling backticks across
// blank lines, HTML blocks, headings, lists, blockquotes, or code fences.
func benchmarkVisibleProseWithoutInlineCode(doc string) string {
	lines := strings.Split(docsNormalizeEOL(doc), "\n")
	walked := dfxWalkComments(lines, false /*initialInParagraph*/, false /*maskWithSpaces*/, true /*useRawLine*/)
	out := make([]string, 0, len(walked))
	for i := 0; i < len(walked); {
		switch walked[i].step.kind {
		case dfxEventFenceOpen, dfxEventFenceLine, dfxEventFenceClose, dfxEventIndentedCode:
			out = append(out, "")
			i++
		case dfxEventProse:
			runEnd := i + 1
			for runEnd < len(walked) &&
				walked[runEnd].step.kind == dfxEventProse &&
				walked[runEnd].step.continuesParagraph &&
				!walked[runEnd].step.closedContainers &&
				!walked[runEnd].step.openedContainers {
				runEnd++
			}
			block := make([]string, runEnd-i)
			for j := i; j < runEnd; j++ {
				block[j-i] = walked[j].visible
			}
			out = append(out, stripInlineCodeSpansInBlock(strings.Join(block, "\n")))
			i = runEnd
		default:
			out = append(out, stripInlineCodeSpansInBlock(walked[i].visible))
			i++
		}
	}
	return strings.Join(out, "\n")
}

func stripInlineCodeSpansInBlock(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	i := 0
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || s[i+1] == '`') {
			out.WriteString(s[i : i+2])
			i += 2
			continue
		}
		if s[i] != '`' {
			out.WriteByte(s[i])
			i++
			continue
		}
		runEnd := i
		for runEnd < len(s) && s[runEnd] == '`' {
			runEnd++
		}
		delim := s[i:runEnd]
		search := runEnd
		closed := -1
		for search < len(s) {
			idx := strings.Index(s[search:], delim)
			if idx < 0 {
				break
			}
			pos := search + idx
			after := pos + len(delim)
			if (pos == runEnd || s[pos-1] != '`') && (after == len(s) || s[after] != '`') {
				closed = after
				break
			}
			search = pos + 1
		}
		if closed < 0 {
			out.WriteString(delim)
			i = runEnd
			continue
		}
		out.WriteByte(' ')
		i = closed
	}
	return out.String()
}

// v100BenchmarkFreshnessRef resolves the reference date for the <30-day
// benchmark freshness gate from CHANGELOG.md (read-only): if CHANGELOG.md
// contains an unindented "## [1.0.0]" heading outside code fences and HTML
// comments, it must carry a valid " - YYYY-MM-DD" ISO date (failing closed on
// missing dates, en-dashes, or malformed dates); otherwise pre-release CI falls
// back to v100BenchmarkReleaseRefDate.
func v100BenchmarkFreshnessRef(changelog string) (time.Time, error) {
	visible := benchmarkVisibleProse(changelog)
	heading := benchmarkChangelogV100HeadingRE.FindString(visible)
	if heading == "" {
		return v100BenchmarkReleaseRefDate, nil
	}
	m := benchmarkChangelogV100DatedRE.FindStringSubmatch(strings.TrimSpace(heading))
	if m == nil {
		return time.Time{}, fmt.Errorf("%s has a [1.0.0] heading %q without a valid ' - YYYY-MM-DD' release date", changelogDocRelPath, strings.TrimSpace(heading))
	}
	parsed, err := time.Parse(time.DateOnly, m[1])
	if err != nil {
		return time.Time{}, fmt.Errorf("%s has invalid 1.0.0 release date %q: %w", changelogDocRelPath, m[1], err)
	}
	return parsed, nil
}

func benchmarkDocProblems(doc string) []string {
	norm := docsNormalizeEOL(doc)
	lower := strings.ToLower(norm)
	var probs []string

	requiredTokens := []struct {
		desc  string
		token string
	}{
		{desc: "baseline commit 02b5055", token: "02b5055"},
		{desc: "Go toolchain version go1.27.5", token: "go1.27.5"},
		{desc: "OS/architecture metadata linux/amd64", token: "linux/amd64"},
		{desc: "GOMAXPROCS=24 metadata", token: "GOMAXPROCS=24"},
		{desc: "v0.1.0 historical comparison reference", token: "v0.1.0-performance-envelope.md"},
		{desc: "go test benchmark command", token: "go test"},
		{desc: "benchmark memory flag (-benchmem)", token: "-benchmem"},
		{desc: "benchmark statistical sample count (-count=6)", token: "-count=6"},
		{desc: "bigquery internal package benchmarks", token: "./internal/bigquery"},
		{desc: "transform internal package benchmarks", token: "./internal/transform"},
		{desc: "protoenc internal package benchmarks", token: "./internal/protoenc"},
		{desc: "redact internal package benchmarks", token: "./internal/redact"},
		{desc: "bq-otel-testbench loopback command", token: "./cmd/bq-otel-testbench"},
		{desc: "ns/op benchmark column", token: "ns/op"},
		{desc: "B/op benchmark column", token: "B/op"},
		{desc: "allocs/op benchmark column", token: "allocs/op"},
	}
	for _, req := range requiredTokens {
		if !strings.Contains(norm, req.token) {
			probs = append(probs, fmt.Sprintf("%s is missing %s (%q)", v040BenchmarkDocRelPath, req.desc, req.token))
		}
	}

	// Verify explicit caveat distinguishing offline microbenchmarks / bqfake from live BigQuery Storage Write API throughput.
	hasOfflineTerm := strings.Contains(lower, "offline") && (strings.Contains(lower, "microbenchmark") || strings.Contains(lower, "bqfake"))
	hasLiveBQCaveat := strings.Contains(lower, "live bigquery") || strings.Contains(lower, "live gcp") || strings.Contains(lower, "storage write api")
	hasScopeNotice := strings.Contains(lower, "do not measure") || strings.Contains(lower, "does not measure") ||
		strings.Contains(lower, "separate from live") || strings.Contains(lower, "not a substitute")
	if !hasOfflineTerm || !hasLiveBQCaveat || !hasScopeNotice {
		probs = append(probs, fmt.Sprintf("%s must include an explicit caveat distinguishing offline microbenchmarks/bqfake loopback from live BigQuery Storage Write API throughput", v040BenchmarkDocRelPath))
	}

	for _, forbidden := range benchmarkDocForbiddenPatterns {
		if match := forbidden.re.FindString(norm); match != "" {
			probs = append(probs, fmt.Sprintf("%s leaks %s (%q)", v040BenchmarkDocRelPath, forbidden.label, match))
		}
	}
	return probs
}

func benchmarkDocFreshnessProblems(relPath, doc string, freshnessRef time.Time) []string {
	visible := benchmarkVisibleProse(doc)
	m := benchmarkMeasurementDateRE.FindStringSubmatch(visible)
	if m == nil {
		return []string{fmt.Sprintf("%s is missing an ISO Measurement Date (YYYY-MM-DD) in visible prose", relPath)}
	}
	measured, err := time.Parse(time.DateOnly, m[1])
	if err != nil {
		return []string{fmt.Sprintf("%s has an invalid Measurement Date %q: %v", relPath, m[1], err)}
	}
	ref := time.Date(freshnessRef.Year(), freshnessRef.Month(), freshnessRef.Day(), 0, 0, 0, 0, time.UTC)
	if measured.After(ref) {
		return []string{fmt.Sprintf("%s Measurement Date %s is in the future relative to reference date %s", relPath, m[1], ref.Format(time.DateOnly))}
	}
	ageDays := int(ref.Sub(measured).Hours() / 24)
	if ageDays >= benchmarkFreshnessMaxDays {
		return []string{fmt.Sprintf("%s Measurement Date %s is %d days old relative to %s (must be < %d days)", relPath, m[1], ageDays, ref.Format(time.DateOnly), benchmarkFreshnessMaxDays)}
	}
	return nil
}

func parseCommaInt(s string) (int, error) {
	return strconv.Atoi(strings.ReplaceAll(strings.TrimSpace(s), ",", ""))
}

func formatCommaInt(n int) string {
	neg := n < 0
	if neg {
		n = -n
	}
	s := strconv.Itoa(n)
	if len(s) <= 3 {
		if neg {
			return "-" + s
		}
		return s
	}
	var out strings.Builder
	if neg {
		out.WriteByte('-')
	}
	rem := len(s) % 3
	if rem > 0 {
		out.WriteString(s[:rem])
	}
	for i := rem; i < len(s); i += 3 {
		if i > 0 {
			out.WriteByte(',')
		}
		out.WriteString(s[i : i+3])
	}
	return out.String()
}

func normalizeCoreCoveragePkg(pkg string) string {
	trimmed := strings.TrimSpace(pkg)
	if trimmed == "." {
		return "."
	}
	if strings.HasPrefix(trimmed, "internal/") {
		return "./" + trimmed
	}
	return trimmed
}

type coverageRowStats struct {
	pct     float64
	pctText string
	covered int
	total   int
}

type coverageSummary struct {
	rows       map[string]coverageRowStats
	aggPct     float64
	aggPctText string
	sumCovered int
	sumTotal   int
	minPctText string
	maxPctText string
}

// meetsCoverageFloor reports whether the exact statement ratio covered/total
// meets floorPct (in [0, 100]), matching tools/internal/covercheck's raw-ratio
// floor check rather than comparing rounded display percentages (e.g.,
// 79,995 / 100,000 displays as 80.00% yet is strictly below an 80% floor).
func meetsCoverageFloor(covered, total int, floorPct float64) bool {
	if total <= 0 || covered < 0 || covered > total || math.IsNaN(floorPct) || floorPct < 0 || floorPct > 100 {
		return false
	}
	if math.Trunc(floorPct) == floorPct {
		floorInt := int64(floorPct)
		c, t := int64(covered), int64(total)
		if c <= math.MaxInt64/100 && t <= math.MaxInt64/100 {
			return c*100 >= t*floorInt
		}
	}
	return float64(covered)*100.0 >= float64(total)*floorPct
}

func coreCoverageTableProblems(relPath, doc string, expectedPkgs []string) (coverageSummary, []string) {
	visible := benchmarkVisibleProse(doc)
	found := map[string]coverageRowStats{}
	var probs []string

	for _, m := range benchmarkCoverageRowRE.FindAllStringSubmatch(visible, -1) {
		pkg := normalizeCoreCoveragePkg(m[1])
		pct, err := strconv.ParseFloat(m[2], 64)
		if err != nil {
			probs = append(probs, fmt.Sprintf("%s has unparseable coverage percentage %q for %s", relPath, m[2], pkg))
			continue
		}
		covered, err := parseCommaInt(m[3])
		if err != nil {
			probs = append(probs, fmt.Sprintf("%s has unparseable covered statements %q for %s", relPath, m[3], pkg))
			continue
		}
		total, err := parseCommaInt(m[4])
		if err != nil || total <= 0 || covered < 0 || covered > total {
			probs = append(probs, fmt.Sprintf("%s has invalid covered/total statements %s / %s for %s", relPath, m[3], m[4], pkg))
			continue
		}
		if _, dup := found[pkg]; dup {
			probs = append(probs, fmt.Sprintf("%s coverage table duplicates package %q", relPath, pkg))
			continue
		}
		expectedPct := float64(covered) * 100.0 / float64(total)
		if math.Abs(pct-expectedPct) > coverageMathTolerancePct {
			probs = append(probs, fmt.Sprintf("%s reports %s coverage %.2f%%, which disagrees with %d / %d (%.2f%%)", relPath, pkg, pct, covered, total, expectedPct))
		}
		found[pkg] = coverageRowStats{pct: pct, pctText: m[2], covered: covered, total: total}
	}

	expectedSet := make(map[string]bool, len(expectedPkgs))
	sumCovered, sumTotal := 0, 0
	minPct, maxPct := math.Inf(1), math.Inf(-1)
	minPctText, maxPctText := "", ""
	for _, pkg := range expectedPkgs {
		expectedSet[pkg] = true
		st, ok := found[pkg]
		if !ok {
			probs = append(probs, fmt.Sprintf("%s coverage table is missing canonical core package %q", relPath, pkg))
			continue
		}
		if !meetsCoverageFloor(st.covered, st.total, ciCoverageFloorPercent) || st.pct < ciCoverageFloorPercent {
			probs = append(probs, fmt.Sprintf("%s reports %s coverage %.2f%%, below %.2f%% floor (%d / %d)", relPath, pkg, st.pct, ciCoverageFloorPercent, st.covered, st.total))
		}
		if st.pct < minPct {
			minPct = st.pct
			minPctText = st.pctText
		}
		if st.pct > maxPct {
			maxPct = st.pct
			maxPctText = st.pctText
		}
		sumCovered += st.covered
		sumTotal += st.total
	}
	var unexpected []string
	for pkg := range found {
		if !expectedSet[pkg] {
			unexpected = append(unexpected, pkg)
		}
	}
	slices.Sort(unexpected)
	for _, pkg := range unexpected {
		probs = append(probs, fmt.Sprintf("%s coverage table contains unexpected package %q", relPath, pkg))
	}

	summary := coverageSummary{
		rows:       found,
		sumCovered: sumCovered,
		sumTotal:   sumTotal,
		minPctText: minPctText,
		maxPctText: maxPctText,
	}

	aggMatches := benchmarkAggregateRowRE.FindAllStringSubmatch(visible, -1)
	if len(aggMatches) == 0 {
		probs = append(probs, fmt.Sprintf("%s coverage table is missing an Aggregate row", relPath))
		return summary, probs
	}
	if len(aggMatches) > 1 {
		probs = append(probs, fmt.Sprintf("%s coverage table has %d Aggregate rows (expected 1)", relPath, len(aggMatches)))
	}
	aggPct, err := strconv.ParseFloat(aggMatches[0][1], 64)
	if err != nil {
		probs = append(probs, fmt.Sprintf("%s has unparseable Aggregate coverage percentage %q", relPath, aggMatches[0][1]))
		return summary, probs
	}
	summary.aggPct = aggPct
	summary.aggPctText = aggMatches[0][1]
	aggCovered, err1 := parseCommaInt(aggMatches[0][2])
	aggTotal, err2 := parseCommaInt(aggMatches[0][3])
	if err1 != nil || err2 != nil || aggTotal <= 0 || aggCovered < 0 || aggCovered > aggTotal {
		probs = append(probs, fmt.Sprintf("%s has invalid Aggregate covered/total statements %s / %s", relPath, aggMatches[0][2], aggMatches[0][3]))
		return summary, probs
	}
	if !meetsCoverageFloor(aggCovered, aggTotal, ciCoverageFloorPercent) || aggPct < ciCoverageFloorPercent {
		probs = append(probs, fmt.Sprintf("%s reports Aggregate coverage %.2f%%, below %.2f%% floor (%d / %d)", relPath, aggPct, ciCoverageFloorPercent, aggCovered, aggTotal))
	}
	if sumTotal > 0 {
		if aggCovered != sumCovered || aggTotal != sumTotal {
			probs = append(probs, fmt.Sprintf("%s Aggregate statements %d / %d do not match sum of core packages %d / %d", relPath, aggCovered, aggTotal, sumCovered, sumTotal))
		}
		expectedAgg := float64(sumCovered) * 100.0 / float64(sumTotal)
		if math.Abs(aggPct-expectedAgg) > coverageMathTolerancePct {
			probs = append(probs, fmt.Sprintf("%s Aggregate coverage %.2f%% disagrees with %d / %d (%.2f%%)", relPath, aggPct, sumCovered, sumTotal, expectedAgg))
		}
	}
	return summary, probs
}

// benchmarkHasOddTrailingBackslashes reports whether s ends with an odd run of
// backslashes (a shell line continuation rather than an escaped backslash).
func benchmarkHasOddTrailingBackslashes(s string) bool {
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

// benchmarkTrimTrailingUnescapedSpace trims trailing unescaped spaces and tabs
// from a single physical shell line fragment, preserving a trailing space or
// tab escaped by an odd run of backslashes (e.g. `foo\  ` -> `foo\ `) so a
// dangling backslash is never left behind.
func benchmarkTrimTrailingUnescapedSpace(s string) string {
	end := len(s)
	for end > 0 && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	if end < len(s) && benchmarkHasOddTrailingBackslashes(s[:end]) {
		return s[:end+1]
	}
	return s[:end]
}

// benchmarkHasTrailingBackslashWhitespace reports whether a single physical
// shell line (with no inline comment) ends with an odd run of backslashes
// followed by one or more spaces or tabs (e.g. `cmd \   ` or `cmd \` + tab).
// In bash, that escapes the first trailing whitespace character instead of
// continuing the line.
func benchmarkHasTrailingBackslashWhitespace(raw string) bool {
	trimmed := strings.TrimRight(raw, " \t")
	return len(trimmed) < len(raw) && benchmarkHasOddTrailingBackslashes(trimmed)
}

// benchmarkIsStandaloneTrailingBackslashWhitespace reports whether a line
// matching benchmarkHasTrailingBackslashWhitespace has whitespace or start of
// line immediately before its trailing backslash run (e.g. `cmd \  ` or
// `cmd \\\  `), rather than attaching the backslash run to an existing token
// like `flag=val\ `.
func benchmarkIsStandaloneTrailingBackslashWhitespace(raw string) bool {
	trimmed := strings.TrimRight(raw, " \t")
	bsStart := len(trimmed)
	for bsStart > 0 && trimmed[bsStart-1] == '\\' {
		bsStart--
	}
	return bsStart == 0 || trimmed[bsStart-1] == ' ' || trimmed[bsStart-1] == '\t'
}

// benchmarkStartsSeparateCommand reports whether a shell command (possibly
// joined across line continuations) starts a separate `go ...` command
// (optionally preceded by `VAR=val` env assignments and/or an `env` prefix) or
// a shell list operator (`&&`, `||`, `;`) rather than an orphaned flag or
// argument continuation line.
func benchmarkStartsSeparateCommand(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if strings.HasPrefix(trimmed, "&&") || strings.HasPrefix(trimmed, "||") || strings.HasPrefix(trimmed, ";") {
		return true
	}
	words := shellWords(trimmed)
	i := 0
	for i < len(words) && isShellEnvAssignment(words[i]) {
		i++
	}
	if i < len(words) && words[i] == "env" {
		i++
		for i < len(words) {
			w := words[i]
			if w == "--" {
				i++
				break
			}
			if isShellEnvAssignment(w) {
				i++
				continue
			}
			if w == "-i" || w == "-" || w == "-0" || w == "--ignore-environment" || w == "--null" {
				i++
				continue
			}
			if w == "-u" || w == "--unset" || w == "-C" || w == "--chdir" {
				i += 2
				continue
			}
			if strings.HasPrefix(w, "--unset=") || strings.HasPrefix(w, "--chdir=") || ((strings.HasPrefix(w, "-u") || strings.HasPrefix(w, "-C")) && len(w) > 2) {
				i++
				continue
			}
			break
		}
	}
	return i < len(words) && words[i] == "go"
}

// benchmarkStripShellComment strips any unquoted `# ...` shell comment from a
// single physical line. When atWordStart is false (an unindented continuation
// line immediately following a line without trailing unescaped whitespace), a
// leading `#` continues the previous word instead of starting a comment,
// matching bash.
func benchmarkStripShellComment(raw string, atWordStart bool) string {
	if atWordStart || raw == "" {
		return tsStripUnquotedShellComment(raw)
	}
	return tsStripUnquotedShellComment("x" + raw)[1:]
}

// benchmarkStripFenceIndent removes up to fenceIndent leading spaces from a
// top-level CommonMark fenced code line (0-3 spaces per CommonMark).
func benchmarkStripFenceIndent(raw string, fenceIndent int) string {
	n := 0
	for n < fenceIndent && n < len(raw) && raw[n] == ' ' {
		n++
	}
	return raw[n:]
}

// benchmarkHasCoverProfileArgFrom walks args using the same `go test` flag and
// package-list boundary rules as parseBenchmarkGoTestInvocation (`--`, `-args`,
// `--args`, known value flags, `cmdflag.ParseOne` non-flag tokens including
// `---...`, `-=...`, and `--=...`, and positional termination after a
// post-package or unknown flag) and reports whether any flag token at index
// >= startIdx before flag termination (`--`, `-args`, `--args`, or a prior
// post-package positional) is `-coverprofile` / `-test.coverprofile` (including
// a `---coverprofile` / `---test.coverprofile` typo).
func benchmarkHasCoverProfileArgFrom(args []string, startIdx int) bool {
	hasPkgList := false
	inPkgList := false
	afterFlagWithoutValue := false
	for i := 0; i < len(args); i++ {
		wasAfterFlagWithoutValue := afterFlagWithoutValue
		afterFlagWithoutValue = false
		tok := args[i]

		if tok == "--" || tok == "-args" || tok == "--args" {
			return false
		}
		isNonFlag := !strings.HasPrefix(tok, "-") || tok == "-" ||
			strings.HasPrefix(tok, "---") || strings.HasPrefix(tok, "-=") || strings.HasPrefix(tok, "--=")
		if isNonFlag {
			if i >= startIdx && isBenchmarkCoverProfileFlagToken(tok) {
				return true
			}
			if !inPkgList && hasPkgList {
				if wasAfterFlagWithoutValue {
					continue
				}
				return false
			}
			inPkgList = true
			hasPkgList = true
			continue
		}

		inPkgList = false
		if i >= startIdx && isBenchmarkCoverProfileFlagToken(tok) {
			return true
		}
		name, _, hasEq := normalizeBenchmarkGoTestFlagToken(tok)
		isValFlag := benchmarkGoTestValueFlag(name)
		isBoolFlag := benchmarkGoTestBoolFlags[name]
		if !isValFlag && !isBoolFlag {
			hasPkgList = true
			if !hasEq {
				afterFlagWithoutValue = true
			}
			continue
		}
		if isValFlag && !hasEq {
			i++
		}
	}
	return false
}

// fencedShellCommand holds a joined shell command extracted from a fenced code
// block together with broken-continuation metadata for diagnostics.
type fencedShellCommand struct {
	cmd                    string
	trailingBackslashSpace bool
	orphanedContinuation   string
}

// orphanedHasCoverProfile reports whether orphaned continuation lines following
// a broken backslash-whitespace line contain a `-coverprofile` /
// `-test.coverprofile` flag token within `go test` flag-parsing boundaries
// (before `--`, `-args`, `--args`, or a terminating post-package positional
// argument, and not consumed as the value of a preceding known value flag such
// as `-run`).
func (c fencedShellCommand) orphanedHasCoverProfile() bool {
	if c.orphanedContinuation == "" {
		return false
	}
	orphanArgs := shellWords(c.orphanedContinuation)
	if len(orphanArgs) == 0 {
		return false
	}
	// Walk the truncated `go test` command prefix together with the orphaned
	// continuation tokens using the same flag/package-list boundary rules as
	// parseBenchmarkGoTestInvocation.
	cmdWords := shellWords(c.cmd)
	idx := 0
	for idx < len(cmdWords) && isShellEnvAssignment(cmdWords[idx]) {
		idx++
	}
	var prefixArgs []string
	if idx+1 < len(cmdWords) && cmdWords[idx] == "go" && cmdWords[idx+1] == "test" {
		prefixArgs = cmdWords[idx+2:]
		if c.trailingBackslashSpace && len(prefixArgs) > 0 && benchmarkIsStandaloneTrailingBackslashWhitespace(c.cmd) {
			// Drop only a single-character standalone trailing-backslash-whitespace
			// junk word (`" "` or `"\t"` from a bare `\  `), never an attached
			// token (`''\  `), an escaped-space value (`foo\ \  `, `\ \  `), or an
			// escaped-backslash run (`\\\  ` -> `"\\ "`).
			last := prefixArgs[len(prefixArgs)-1]
			if len(last) == 1 && (last[0] == ' ' || last[0] == '\t') {
				prefixArgs = prefixArgs[:len(prefixArgs)-1]
			}
		}
	}
	combined := make([]string, 0, len(prefixArgs)+len(orphanArgs))
	combined = append(combined, prefixArgs...)
	combined = append(combined, orphanArgs...)
	return benchmarkHasCoverProfileArgFrom(combined, len(prefixArgs))
}

// extractFencedShellCommands extracts every shell command line from uncommented
// CommonMark shell-fenced code blocks (both backtick and tilde fences with an
// empty or shell language info string: "", sh, bash, shell, zsh, console) whose
// trimmed text starts with prefix.
//
// Comment stripping runs per physical line, so multiline quoted arguments
// spanning a line continuation are out of scope. For top-level fences,
// continuation lines (unstripped lines ending in an odd number of backslashes
// immediately before the newline, with no trailing spaces or tabs) preserve
// content indentation after removing the opening fence's 0-3 space CommonMark
// indent and join with POSIX `\<newline>` elision: a word-separator space is
// inserted only when either side has unescaped horizontal whitespace, so
// mid-word breaks (`foo\` + newline + `bar`) and unindented breaks right after
// an escaped space (`a\ \` + newline + `b`) stay joined without an extra space.
// Inside nested Markdown containers (blockquotes and lists, containerDepth != 0),
// leading indentation on fence lines is stripped by the CommonMark container
// walker and is not visible here, so continuation parts fall back to inserting
// a word-separator space; mid-word breaks inside nested containers are out of
// scope and are reported rather than silently glued.
func extractFencedShellCommands(doc, prefix string) []string {
	detailed := extractFencedShellCommandsDetailed(doc, prefix)
	cmds := make([]string, len(detailed))
	for i, c := range detailed {
		cmds[i] = c.cmd
	}
	return cmds
}

// extractFencedShellCommandsDetailed is the detailed counterpart to
// extractFencedShellCommands that also records broken backslash-whitespace
// continuations and any immediately following orphaned continuation lines.
func extractFencedShellCommandsDetailed(doc, prefix string) []fencedShellCommand {
	var cmds []fencedShellCommand
	var blockLines []string
	indentUnknown := false

	// joinFrom joins physical lines starting at start across shell line
	// continuations. When followBroken is true (used only when peeking orphaned
	// lines after a broken continuation), it also bridges subsequent lines
	// ending in backslash+whitespace until a blank/comment line or separate
	// command is reached.
	var joinFrom func(start int, followBroken bool) (cmd string, endIdx int, trailingBS bool)
	startsSeparateCommandAt := func(idx int) bool {
		if idx >= len(blockLines) {
			return false
		}
		if strings.TrimSpace(tsStripUnquotedShellComment(blockLines[idx])) == "" {
			return false
		}
		joined, _, _ := joinFrom(idx, false)
		return benchmarkStartsSeparateCommand(joined)
	}
	joinFrom = func(start int, followBroken bool) (cmd string, endIdx int, trailingBS bool) {
		var combined strings.Builder
		prevHadTrailingUnescapedWS := false
		for i := start; i < len(blockLines); i++ {
			raw := blockLines[i]
			hasLeadingWS := indentUnknown || (len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t'))
			atWordStart := i == start || prevHadTrailingUnescapedWS || hasLeadingWS
			stripped := benchmarkStripShellComment(raw, atWordStart)
			// An inline comment always runs to the end of the line, so a
			// stripped line never continues; otherwise only an odd run of
			// trailing backslashes at the physical end of the line (with no
			// trailing spaces/tabs) is a shell line continuation.
			cont := stripped == raw && benchmarkHasOddTrailingBackslashes(raw)
			brokenCont := !cont && stripped == raw && benchmarkHasTrailingBackslashWhitespace(raw)
			keepFollowingBroken := false
			if brokenCont && followBroken && i+1 < len(blockLines) {
				nextTrimmed := strings.TrimSpace(tsStripUnquotedShellComment(blockLines[i+1]))
				keepFollowingBroken = nextTrimmed != "" && !startsSeparateCommandAt(i+1)
			}
			body := stripped
			if cont {
				body = body[:len(body)-1]
			} else if keepFollowingBroken {
				body = strings.TrimRight(body, " \t")
				body = body[:len(body)-1]
			}
			trimmedBody := benchmarkTrimTrailingUnescapedSpace(body)
			hadTrailingUnescapedWS := len(trimmedBody) < len(body)
			part := strings.TrimLeft(trimmedBody, " \t")
			if part != "" {
				if combined.Len() > 0 && (prevHadTrailingUnescapedWS || hasLeadingWS) {
					combined.WriteByte(' ')
				}
				combined.WriteString(part)
				prevHadTrailingUnescapedWS = hadTrailingUnescapedWS
			} else {
				prevHadTrailingUnescapedWS = prevHadTrailingUnescapedWS || hasLeadingWS || hadTrailingUnescapedWS
			}
			if !cont && !keepFollowingBroken {
				return combined.String(), i, brokenCont
			}
		}
		return combined.String(), len(blockLines) - 1, false
	}

	flush := func() {
		for i := 0; i < len(blockLines); i++ {
			trimmed := strings.TrimSpace(tsStripUnquotedShellComment(blockLines[i]))
			if !strings.HasPrefix(trimmed, prefix) {
				continue
			}
			cmd, endIdx, trailingBS := joinFrom(i, false)
			var orphaned string
			nextTrimmed := ""
			if endIdx+1 < len(blockLines) {
				nextTrimmed = strings.TrimSpace(tsStripUnquotedShellComment(blockLines[endIdx+1]))
			}
			// Treat trailing backslash+whitespace as a broken continuation when
			// the backslash run is standalone (preceded by whitespace/SOL) or
			// when an immediate non-blank, non-comment line that does not start
			// a separate command follows. Known heuristic limitation: an
			// intentional attached trailing escaped space (`flag=val\ `)
			// immediately followed by an unrelated non-`go` command line on the
			// very next line is also treated as a broken continuation.
			hasOrphanNextLine := nextTrimmed != "" && !startsSeparateCommandAt(endIdx+1)
			standaloneBS := trailingBS && benchmarkIsStandaloneTrailingBackslashWhitespace(blockLines[endIdx])
			trailingBackslashSpace := trailingBS && (standaloneBS || hasOrphanNextLine)
			if trailingBackslashSpace && hasOrphanNextLine {
				orphaned, _, _ = joinFrom(endIdx+1, true)
			}
			cmds = append(cmds, fencedShellCommand{
				cmd:                    cmd,
				trailingBackslashSpace: trailingBackslashSpace,
				orphanedContinuation:   orphaned,
			})
			i = endIdx
		}
		blockLines = blockLines[:0]
	}

	lines := strings.Split(docsNormalizeEOL(doc), "\n")
	walked := dfxWalkComments(lines, false /*initialInParagraph*/, false /*maskWithSpaces*/, false /*useRawLine*/)
	inShellFence := false
	fenceIndent := 0
	for idx, w := range walked {
		if w.step.closedFence {
			flush()
			inShellFence = false
			fenceIndent = 0
			indentUnknown = false
		}
		switch w.step.kind {
		case dfxEventFenceOpen:
			flush()
			inShellFence = strings.TrimSpace(w.step.fenceLang) == "" || isShellFenceLang(w.step.fenceLang)
			fenceIndent = 0
			indentUnknown = inShellFence && w.step.containerDepth != 0
			if inShellFence && w.step.containerDepth == 0 {
				fenceIndent = len(lines[idx]) - len(strings.TrimLeft(lines[idx], " "))
			}
		case dfxEventFenceLine:
			if inShellFence {
				line := w.visible
				if w.visible != "" && w.step.containerDepth == 0 && w.visible == w.step.text {
					line = benchmarkStripFenceIndent(lines[idx], fenceIndent)
				}
				blockLines = append(blockLines, line)
			}
		case dfxEventFenceClose:
			flush()
			inShellFence = false
			fenceIndent = 0
			indentUnknown = false
		}
	}
	flush()
	return cmds
}

var benchmarkGoTestBoolFlags = map[string]bool{
	"-a": true, "-asan": true, "-artifacts": true, "-benchmem": true,
	"-buildvcs": true, "-c": true, "-cover": true, "-failfast": true,
	"-fullpath": true, "-json": true, "-linkshared": true, "-modcacherw": true,
	"-msan": true, "-n": true, "-race": true, "-short": true,
	"-trimpath": true, "-v": true, "-work": true, "-x": true,
}

var benchmarkGoTestPassToTestFlags = map[string]bool{
	"-artifacts": true, "-bench": true, "-benchmem": true, "-benchtime": true,
	"-blockprofile": true, "-blockprofilerate": true, "-count": true,
	"-coverprofile": true, "-cpu": true, "-cpuprofile": true, "-failfast": true,
	"-fullpath": true, "-fuzz": true, "-fuzzminimizetime": true, "-fuzztime": true,
	"-list": true, "-memprofile": true, "-memprofilerate": true,
	"-mutexprofile": true, "-mutexprofilefraction": true, "-outputdir": true,
	"-parallel": true, "-run": true, "-short": true, "-shuffle": true,
	"-skip": true, "-timeout": true, "-trace": true, "-v": true,
}

func benchmarkGoTestValueFlag(name string) bool {
	return name != "-buildvcs" && goTestValueFlags[name]
}

func isBenchmarkCoverProfileFlagToken(tok string) bool {
	if !strings.HasPrefix(tok, "-") {
		return false
	}
	trimmed := strings.TrimLeft(tok, "-")
	name, _, _ := strings.Cut(trimmed, "=")
	return name == "coverprofile" || name == "test.coverprofile"
}

func normalizeBenchmarkGoTestFlagToken(tok string) (name, val string, hasEq bool) {
	norm := tok
	if strings.HasPrefix(norm, "--") {
		norm = norm[1:]
	}
	name, val, hasEq = strings.Cut(norm, "=")
	if strings.HasPrefix(name, "-test.") {
		cand := "-" + strings.TrimPrefix(name, "-test.")
		if benchmarkGoTestPassToTestFlags[cand] {
			name = cand
		}
	}
	return name, val, hasEq
}

type benchmarkGoTestParse struct {
	inv               goTestInvocation
	ok                bool
	sawCoverProfile   bool
	coverProfileSplit bool
	timeoutInvalid    bool
	err               error
}

// parseBenchmarkGoTestInvocation parses a documented `go test` invocation
// following cmd/go/internal/test/testflag.go's flag-scanning state machine:
//   - Unquoted inline shell comments are stripped before tokenizing so `# ...`
//     tails neither spoof flags nor mask missing flag values, while quoted `#`
//     remains intact.
//   - Known `go test` value and boolean flags (including boolean `-buildvcs`)
//     are parsed before and after the contiguous package list until `-args`,
//     `--`, or the first trailing non-flag argument after a post-package flag.
//   - Any unknown flag (such as a custom test-binary flag) closes package-list
//     collection, so subsequent positional arguments are not treated as covered
//     packages.
//   - Negative `-timeout` durations (such as `-timeout=-1s`) are rejected as an
//     intentional docs policy stricter than `cmd/go` (which accepts negative
//     timeouts).
func parseBenchmarkGoTestInvocation(cmd string) benchmarkGoTestParse {
	words := shellWords(tsStripUnquotedShellComment(cmd))
	idx := 0
	hasGOFLAGS := false
	for idx < len(words) && isShellEnvAssignment(words[idx]) {
		if strings.HasPrefix(words[idx], "GOFLAGS=") {
			hasGOFLAGS = true
		}
		idx++
	}
	if idx+1 >= len(words) || words[idx] != "go" || words[idx+1] != "test" {
		return benchmarkGoTestParse{}
	}

	args := words[idx+2:]
	var inv goTestInvocation
	if hasGOFLAGS {
		inv.disallowedFlag = "GOFLAGS"
	}

	var pkgNames []string
	inPkgList := false
	afterFlagWithoutValue := false
	sawCoverProfile := false
	coverProfileSplit := false
	countParseInvalid := false
	timeoutInvalid := false
	for i := 0; i < len(args); i++ {
		wasAfterFlagWithoutValue := afterFlagWithoutValue
		afterFlagWithoutValue = false
		tok := args[i]

		if tok == "--" {
			if i < len(args)-1 {
				inv.disallowedFlag = tok
			}
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" || strings.HasPrefix(tok, "-=") || strings.HasPrefix(tok, "--=") {
			if !inPkgList && pkgNames != nil {
				if wasAfterFlagWithoutValue {
					continue
				}
				break
			}
			inPkgList = true
			pkgNames = append(pkgNames, tok)
			continue
		}

		inPkgList = false
		if tok == "-args" || tok == "--args" {
			inv.disallowedFlag = tok
			break
		}
		if strings.HasPrefix(tok, "---") {
			if !sawCoverProfile {
				sawCoverProfile = benchmarkHasCoverProfileArgFrom(args, i)
			}
			return benchmarkGoTestParse{
				inv:             inv,
				sawCoverProfile: sawCoverProfile,
				err:             fmt.Errorf("invalid flag syntax %q", tok),
			}
		}

		name, val, hasEq := normalizeBenchmarkGoTestFlagToken(tok)
		if name == "-coverprofile" {
			sawCoverProfile = true
		}

		isValFlag := benchmarkGoTestValueFlag(name)
		isBoolFlag := benchmarkGoTestBoolFlags[name]
		if !isValFlag && !isBoolFlag {
			if pkgNames == nil {
				pkgNames = []string{}
			}
			if !hasEq {
				afterFlagWithoutValue = true
			}
			continue
		}
		if isValFlag && !hasEq {
			if i+1 >= len(args) {
				return benchmarkGoTestParse{
					inv:             inv,
					sawCoverProfile: sawCoverProfile,
					err:             fmt.Errorf("flag %q is missing a value", tok),
				}
			}
			i++
			val = args[i]
		}

		switch name {
		case "-n", "-c":
			if !hasEq {
				inv.disallowedFlag = name
			} else if b, err := strconv.ParseBool(val); err != nil || b {
				inv.disallowedFlag = name
			}
		case "-list", "-exec", "-C":
			inv.disallowedFlag = name
		case "-run":
			inv.hasRun = true
		case "-skip":
			inv.hasSkip = true
		case "-race":
			if !hasEq {
				inv.race = true
			} else if b, err := strconv.ParseBool(val); err == nil {
				inv.race = b
			} else {
				inv.race = false
			}
		case "-cover":
			if !hasEq {
				inv.cover = true
			} else if b, err := strconv.ParseBool(val); err == nil {
				inv.cover = b
			} else {
				inv.cover = false
			}
		case "-count":
			inv.hasCount = true
			n, err := strconv.ParseInt(val, 0, strconv.IntSize)
			if err != nil || n < 0 {
				countParseInvalid = true
				inv.countValid = false
				inv.countVal = 0
			} else if !countParseInvalid {
				inv.countVal = int(n)
				inv.countValid = n > 0
			}
		case "-timeout":
			if d, err := time.ParseDuration(val); err == nil && d >= 0 {
				if !timeoutInvalid {
					inv.hasTimeout = true
					inv.timeout = d
				}
			} else {
				timeoutInvalid = true
				inv.hasTimeout = false
				inv.timeout = 0
			}
		case "-tags":
			inv.tags = strings.FieldsFunc(val, func(r rune) bool {
				return r == ',' || r == ' ' || r == '\t'
			})
		case "-coverprofile":
			inv.coverProfile = val
			coverProfileSplit = !hasEq && i == len(args)-1
		case "-coverpkg":
			inv.hasCoverPkg = true
		case "-outputdir":
			inv.hasOutputDir = true
		}
	}
	inv.packages = pkgNames
	return benchmarkGoTestParse{
		inv:               inv,
		ok:                true,
		sawCoverProfile:   sawCoverProfile,
		coverProfileSplit: coverProfileSplit,
		timeoutInvalid:    timeoutInvalid,
	}
}

func covercheckCommandProblems(relPath, doc string, expectedPkgs []string) []string {
	var probs []string

	// Validate the `go test ... -coverprofile=...` coverage producer command(s)
	// so the producer covers every required package, uses literal "." / "./"
	// paths, and writes to the same profile path that covercheck reads.
	type producerEntry struct {
		parsed                 benchmarkGoTestParse
		trailingBackslashSpace bool
	}
	var producers []producerEntry
	for _, entry := range extractFencedShellCommandsDetailed(doc, "go test") {
		parsed := parseBenchmarkGoTestInvocation(entry.cmd)
		if parsed.err != nil {
			if parsed.sawCoverProfile {
				probs = append(probs, fmt.Sprintf("%s has invalid coverage producer command %q: %v", relPath, entry.cmd, parsed.err))
				if entry.trailingBackslashSpace {
					probs = append(probs, fmt.Sprintf("%s coverage producer command %q has trailing whitespace after a continuation backslash (trailing spaces/tabs after '\\' prevent line continuation in bash)", relPath, entry.cmd))
				}
			} else if entry.trailingBackslashSpace && entry.orphanedHasCoverProfile() {
				probs = append(probs, fmt.Sprintf("%s coverage producer command %q has trailing whitespace after a continuation backslash before -coverprofile (trailing spaces/tabs after '\\' prevent line continuation in bash)", relPath, entry.cmd))
			}
			continue
		}
		if !parsed.ok || strings.TrimSpace(parsed.inv.coverProfile) == "" {
			if entry.trailingBackslashSpace {
				if parsed.sawCoverProfile {
					if parsed.coverProfileSplit {
						probs = append(probs, fmt.Sprintf("%s coverage producer command %q has trailing whitespace after a continuation backslash between -coverprofile and its value (trailing spaces/tabs after '\\' prevent line continuation in bash)", relPath, entry.cmd))
					} else {
						probs = append(probs, fmt.Sprintf("%s coverage producer command %q has trailing whitespace after a continuation backslash (trailing spaces/tabs after '\\' prevent line continuation in bash)", relPath, entry.cmd))
					}
				} else if entry.orphanedHasCoverProfile() {
					probs = append(probs, fmt.Sprintf("%s coverage producer command %q has trailing whitespace after a continuation backslash before -coverprofile (trailing spaces/tabs after '\\' prevent line continuation in bash)", relPath, entry.cmd))
				}
			}
			continue
		}
		producers = append(producers, producerEntry{
			parsed:                 parsed,
			trailingBackslashSpace: entry.trailingBackslashSpace,
		})
	}
	producerProfiles := map[string]bool{}
	if len(producers) == 0 {
		probs = append(probs, fmt.Sprintf("%s is missing a fenced `go test ... -coverprofile=...` coverage producer command", relPath))
	}
	for idx, prod := range producers {
		parsed := prod.parsed
		inv := parsed.inv
		producerProfiles[inv.coverProfile] = true
		if prod.trailingBackslashSpace {
			probs = append(probs, fmt.Sprintf("%s coverage producer command #%d has trailing whitespace after a continuation backslash (trailing spaces/tabs after '\\' prevent line continuation in bash)", relPath, idx+1))
		}
		if !inv.race {
			probs = append(probs, fmt.Sprintf("%s coverage producer command #%d must pass -race", relPath, idx+1))
		}
		if inv.hasCoverPkg {
			probs = append(probs, fmt.Sprintf("%s coverage producer command #%d must not pass -coverpkg", relPath, idx+1))
		}
		if inv.hasOutputDir {
			probs = append(probs, fmt.Sprintf("%s coverage producer command #%d must not pass -outputdir", relPath, idx+1))
		}
		if inv.hasRun || inv.hasSkip || inv.disallowedFlag != "" {
			probs = append(probs, fmt.Sprintf("%s coverage producer command #%d must run unfiltered tests (no -run, -skip, or disallowed flags)", relPath, idx+1))
		}
		if inv.hasCount && !inv.countValid {
			probs = append(probs, fmt.Sprintf("%s coverage producer command #%d must pass a positive -count when -count is set", relPath, idx+1))
		}
		if parsed.timeoutInvalid {
			probs = append(probs, fmt.Sprintf("%s coverage producer command #%d must pass a valid non-negative -timeout duration when -timeout is set", relPath, idx+1))
		}
		for _, pkg := range inv.packages {
			if pkg != "." && !strings.HasPrefix(pkg, "./") {
				probs = append(probs, fmt.Sprintf("%s coverage producer command #%d package argument %q must be \".\" or start with \"./\"", relPath, idx+1, pkg))
			}
		}
		for _, reqPkg := range expectedPkgs {
			if !goPackagePatternsMatch(inv.packages, ciPackageDir(reqPkg)) {
				probs = append(probs, fmt.Sprintf("%s coverage producer command #%d does not cover required core package %q", relPath, idx+1, reqPkg))
			}
		}
	}

	sortedProducerProfiles := make([]string, 0, len(producerProfiles))
	for p := range producerProfiles {
		sortedProducerProfiles = append(sortedProducerProfiles, p)
	}
	slices.Sort(sortedProducerProfiles)

	cmds := extractFencedShellCommandsDetailed(doc, "go run ./tools/internal/covercheck")
	if len(cmds) == 0 {
		probs = append(probs, fmt.Sprintf("%s is missing a fenced `go run ./tools/internal/covercheck ...` reproduction command", relPath))
		return probs
	}
	for idx, entry := range cmds {
		raw := entry.cmd
		if entry.trailingBackslashSpace {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d has trailing whitespace after a continuation backslash (trailing spaces/tabs after '\\' prevent line continuation in bash)", relPath, idx+1))
		}
		fields := shellWords(raw)
		if len(fields) < 3 || fields[0] != "go" || fields[1] != "run" || fields[2] != "./tools/internal/covercheck" {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d has unexpected prefix %q", relPath, idx+1, raw))
			continue
		}
		flags, pkgs, err := parseCICoverageCheckArgs(fields[3:])
		if err != nil {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d has invalid arguments: %v", relPath, idx+1, err))
			continue
		}
		profile := flags["profile"]
		if strings.TrimSpace(profile) == "" {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d must set -profile", relPath, idx+1))
		} else if len(producerProfiles) > 0 && !producerProfiles[profile] {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d -profile=%q does not match go test -coverprofile (%s)", relPath, idx+1, profile, strings.Join(sortedProducerProfiles, ", ")))
		}
		minRaw, ok := flags["min"]
		if !ok {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d must set -min", relPath, idx+1))
		} else {
			minVal, err := strconv.ParseFloat(minRaw, 64)
			if err != nil || math.IsNaN(minVal) || minVal < ciCoverageFloorPercent || minVal > 100 {
				probs = append(probs, fmt.Sprintf("%s covercheck command #%d has -min=%q outside [%.2f, 100]", relPath, idx+1, minRaw, ciCoverageFloorPercent))
			}
		}
		seen := map[string]bool{}
		for _, pkg := range pkgs {
			if pkg != "." && (!strings.HasPrefix(pkg, "./") || !isCleanPackageDir(pkg[2:])) {
				probs = append(probs, fmt.Sprintf("%s covercheck command #%d package argument %q must be \".\" or a clean \"./\"-prefixed path", relPath, idx+1, pkg))
				continue
			}
			if seen[pkg] {
				probs = append(probs, fmt.Sprintf("%s covercheck command #%d repeats package %q", relPath, idx+1, pkg))
				continue
			}
			seen[pkg] = true
		}
		for _, reqPkg := range expectedPkgs {
			if !seen[reqPkg] {
				probs = append(probs, fmt.Sprintf("%s covercheck command #%d is missing positional core package %q", relPath, idx+1, reqPkg))
			}
		}
		if len(seen) != len(expectedPkgs) {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d lists %d packages (want exact %d canonical core packages)", relPath, idx+1, len(seen), len(expectedPkgs)))
		}
	}
	return probs
}

// firstMarkdownTableAfterHeading extracts the first contiguous Markdown table
// block under headingPrefix (bounded by the next ###/## heading and stopping
// before any "**Exploratory" secondary subsection), so secondary tables such as
// the exploratory pool sweep cannot mask missing rows or a deleted primary
// Suite A n=5 table.
func firstMarkdownTableAfterHeading(visible, headingPrefix string) (string, bool) {
	idx := strings.Index(visible, headingPrefix)
	if idx < 0 {
		return "", false
	}
	rest := visible[idx+len(headingPrefix):]
	if next := strings.Index(rest, "\n### "); next >= 0 {
		rest = rest[:next]
	}
	if next := strings.Index(rest, "\n## "); next >= 0 {
		rest = rest[:next]
	}
	if next := strings.Index(rest, "\n**Exploratory"); next >= 0 {
		rest = rest[:next]
	}
	var table strings.Builder
	inTable := false
	for _, line := range strings.Split(rest, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "|") {
			inTable = true
			table.WriteString(line)
			table.WriteByte('\n')
			continue
		}
		if inTable {
			break
		}
	}
	if !inTable {
		return "", false
	}
	return table.String(), true
}

func bqfakeThreeSignalParityProblems(relPath, doc string) []string {
	visible := benchmarkVisibleProse(doc)
	requiredHeadings := []string{
		"### 3.1 Suite A",
		"### 3.2 Suite B",
	}
	var probs []string
	for _, headingPrefix := range requiredHeadings {
		table, ok := firstMarkdownTableAfterHeading(visible, headingPrefix)
		if !ok {
			probs = append(probs, fmt.Sprintf("%s is missing primary Markdown table under section %q", relPath, headingPrefix))
			continue
		}
		headerLine, _, _ := strings.Cut(table, "\n")
		if !strings.Contains(headerLine, "n=5") {
			probs = append(probs, fmt.Sprintf("%s primary table in %q must be the n=5 median table (header %q missing \"n=5\")", relPath, headingPrefix, strings.TrimSpace(headerLine)))
		}
		for _, sig := range []string{"traces", "logs", "metrics"} {
			marker := fmt.Sprintf("| `%s` |", sig)
			if !strings.Contains(table, marker) {
				probs = append(probs, fmt.Sprintf("%s primary table in %q is missing bqfake row for signal %q (%s)", relPath, headingPrefix, sig, marker))
			}
		}
	}
	return probs
}

func v100BenchmarkDocProblems(doc string, freshnessRef time.Time, expectedPkgs []string) (coverageSummary, []string) {
	norm := docsNormalizeEOL(doc)
	uncommented := benchmarkStripHTMLComments(norm)
	visible := benchmarkVisibleProse(norm)
	lowerVisible := strings.ToLower(visible)
	var probs []string

	requiredVisibleTokens := []struct {
		desc  string
		token string
	}{
		{desc: "baseline commit " + v100BenchmarkBaselineCommit, token: v100BenchmarkBaselineCommit},
		{desc: "Go toolchain version go1.27.5", token: "go1.27.5"},
		{desc: "OS/architecture metadata linux/amd64", token: "linux/amd64"},
		{desc: "GOMAXPROCS=24 metadata", token: "GOMAXPROCS=24"},
		{desc: "v0.4.0 historical reference", token: "v0.4.0-performance-envelope.md"},
		{desc: "v0.1.0 historical reference", token: "v0.1.0-performance-envelope.md"},
		{desc: "benchmark memory flag (-benchmem)", token: "-benchmem"},
		{desc: "benchmark statistical sample count (-count=6)", token: "-count=6"},
		{desc: "traces root pipeline benchmark", token: "BenchmarkConsumeTraces"},
		{desc: "logs root pipeline benchmark", token: "BenchmarkConsumeLogs"},
		{desc: "metrics root pipeline benchmark", token: "BenchmarkConsumeMetrics"},
		{desc: "routing-disabled fast-path benchmark", token: "BenchmarkSingleDestinationRoutingDisabled"},
		{desc: "dynamic routing LRU benchmark", token: "BenchmarkDynamicRoutingAppend"},
		{desc: "metric transform benchmark", token: "BenchmarkMetricRows"},
		{desc: "bigquery internal package benchmarks", token: "./internal/bigquery"},
		{desc: "transform internal package benchmarks", token: "./internal/transform"},
		{desc: "protoenc internal package benchmarks", token: "./internal/protoenc"},
		{desc: "redact internal package benchmarks", token: "./internal/redact"},
		{desc: "otlpjson internal package benchmarks", token: "./internal/otlpjson"},
		{desc: "ns/op benchmark column", token: "ns/op"},
		{desc: "B/op benchmark column", token: "B/op"},
		{desc: "allocs/op benchmark column", token: "allocs/op"},
	}
	for _, req := range requiredVisibleTokens {
		if !strings.Contains(visible, req.token) {
			probs = append(probs, fmt.Sprintf("%s is missing %s (%q) in visible prose", v100BenchmarkDocRelPath, req.desc, req.token))
		}
	}

	requiredCommandTokens := []struct {
		desc  string
		token string
	}{
		{desc: "go test benchmark command", token: "go test"},
		{desc: "bq-otel-testbench loopback command", token: "./cmd/bq-otel-testbench"},
		{desc: "covercheck reproduction command", token: "./tools/internal/covercheck"},
		{desc: "80% coverage floor flag", token: "-min=80"},
	}
	for _, req := range requiredCommandTokens {
		if !strings.Contains(uncommented, req.token) {
			probs = append(probs, fmt.Sprintf("%s is missing %s (%q) outside HTML comments", v100BenchmarkDocRelPath, req.desc, req.token))
		}
	}

	probs = append(probs, benchmarkDocFreshnessProblems(v100BenchmarkDocRelPath, norm, freshnessRef)...)
	summary, covProbs := coreCoverageTableProblems(v100BenchmarkDocRelPath, norm, expectedPkgs)
	probs = append(probs, covProbs...)
	probs = append(probs, covercheckCommandProblems(v100BenchmarkDocRelPath, norm, expectedPkgs)...)
	probs = append(probs, bqfakeThreeSignalParityProblems(v100BenchmarkDocRelPath, norm)...)

	hasOfflineTerm := strings.Contains(lowerVisible, "offline") && (strings.Contains(lowerVisible, "microbenchmark") || strings.Contains(lowerVisible, "bqfake"))
	hasLiveBQCaveat := strings.Contains(lowerVisible, "live bigquery") || strings.Contains(lowerVisible, "live gcp") || strings.Contains(lowerVisible, "storage write api")
	hasScopeNotice := strings.Contains(lowerVisible, "do not measure") || strings.Contains(lowerVisible, "does not measure") ||
		strings.Contains(lowerVisible, "separate from live") || strings.Contains(lowerVisible, "not a substitute")
	if !hasOfflineTerm || !hasLiveBQCaveat || !hasScopeNotice {
		probs = append(probs, fmt.Sprintf("%s must include an explicit caveat in visible prose distinguishing offline microbenchmarks/bqfake loopback from live BigQuery Storage Write API throughput", v100BenchmarkDocRelPath))
	}

	for _, forbidden := range benchmarkDocForbiddenPatterns {
		if match := forbidden.re.FindString(norm); match != "" {
			probs = append(probs, fmt.Sprintf("%s leaks %s (%q)", v100BenchmarkDocRelPath, forbidden.label, match))
		}
	}
	return summary, probs
}

func markdownLinksOutsideCodeFences(doc string) map[string]bool {
	visible := benchmarkVisibleProseWithoutInlineCode(doc)
	links := map[string]bool{}
	for _, m := range tsMDLinkRE.FindAllStringSubmatch(visible, -1) {
		target := m[1]
		if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
			continue
		}
		filePart, _, _ := strings.Cut(target, "#")
		if filePart == "" {
			continue
		}
		links[path.Clean(filePart)] = true
	}
	return links
}

// githubHeadingAnchors computes GitHub-style heading anchors for a Markdown
// document, stripping inline link URLs ("[text](url)" -> "text") before
// slugging and ignoring both backtick and tilde code fences.
func githubHeadingAnchors(markdown string) map[string]bool {
	anchors := map[string]bool{}
	counts := map[string]int{}
	visible := benchmarkVisibleProse(markdown)
	for _, line := range strings.Split(visible, "\n") {
		m := tsMDHeadingRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		headingText := benchmarkMDLinkStripRE.ReplaceAllString(m[1], "$1")
		base := dashSlug(headingText)
		if base == "" {
			continue
		}
		n := counts[base]
		counts[base] = n + 1
		if n == 0 {
			anchors[base] = true
		} else {
			anchors[fmt.Sprintf("%s-%d", base, n)] = true
		}
	}
	return anchors
}

// benchmarkRelativeLinkProblems checks every relative Markdown link and anchor
// outside fences, HTML comments, and inline code spans against the repository.
func benchmarkRelativeLinkProblems(repoRoot, docRel, markdown string) []string {
	var probs []string
	visible := benchmarkVisibleProseWithoutInlineCode(markdown)
	anchorCache := map[string]map[string]bool{
		docRel: githubHeadingAnchors(markdown),
	}
	for _, m := range tsMDLinkRE.FindAllStringSubmatch(visible, -1) {
		target := m[1]
		if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
			continue
		}
		filePart, anchor, hasAnchor := strings.Cut(target, "#")
		resolved := docRel
		if filePart != "" {
			resolved = path.Join(path.Dir(docRel), filePart)
		}
		diskPath := filepath.Join(repoRoot, filepath.FromSlash(resolved))
		if resolved != docRel {
			info, err := os.Stat(diskPath)
			if err != nil {
				probs = append(probs, fmt.Sprintf("%s: broken link %q (missing %s)", docRel, target, resolved))
				continue
			}
			if hasAnchor && info.IsDir() {
				probs = append(probs, fmt.Sprintf("%s: link %q has anchor #%s on directory %s", docRel, target, anchor, resolved))
				continue
			}
		}
		if !hasAnchor {
			continue
		}
		if !strings.HasSuffix(resolved, ".md") {
			probs = append(probs, fmt.Sprintf("%s: link %q has anchor #%s on non-Markdown file %s", docRel, target, anchor, resolved))
			continue
		}
		anchors, ok := anchorCache[resolved]
		if !ok {
			raw, err := os.ReadFile(diskPath)
			if err != nil {
				probs = append(probs, fmt.Sprintf("%s: reading %s for anchor #%s: %v", docRel, resolved, anchor, err))
				continue
			}
			anchors = githubHeadingAnchors(string(raw))
			anchorCache[resolved] = anchors
		}
		if !anchors[anchor] {
			probs = append(probs, fmt.Sprintf("%s: link %q points to missing heading anchor #%s in %s", docRel, target, anchor, resolved))
		}
	}
	return probs
}

func benchmarkOutreachCoverageProblems(outreach string, expected coverageSummary, expectedPkgs []string) []string {
	visible := benchmarkVisibleProse(outreach)
	links := markdownLinksOutsideCodeFences(outreach)
	var probs []string
	if !benchmarkOutreachCovHeadingRE.MatchString(visible) {
		probs = append(probs, fmt.Sprintf("%s must keep heading \"## Core library test coverage for contrib review\" in visible prose", outreachGovernanceDocRelPath))
	}
	if !links["../benchmarks/v1.0.0-performance-envelope.md"] {
		probs = append(probs, fmt.Sprintf("%s must link ../benchmarks/v1.0.0-performance-envelope.md via Markdown link outside code fences", outreachGovernanceDocRelPath))
	}
	got, covProbs := coreCoverageTableProblems(outreachGovernanceDocRelPath, outreach, expectedPkgs)
	probs = append(probs, covProbs...)
	for _, pkg := range expectedPkgs {
		wantRow, wantOK := expected.rows[pkg]
		gotRow, gotOK := got.rows[pkg]
		if !wantOK || !gotOK {
			continue
		}
		if gotRow.covered != wantRow.covered || gotRow.total != wantRow.total || gotRow.pctText != wantRow.pctText {
			probs = append(probs, fmt.Sprintf(
				"%s row for %s (%s%%, %d / %d) does not match %s (%s%%, %d / %d)",
				outreachGovernanceDocRelPath, pkg, gotRow.pctText, gotRow.covered, gotRow.total,
				v100BenchmarkDocRelPath, wantRow.pctText, wantRow.covered, wantRow.total,
			))
		}
	}
	if expected.aggPctText != "" && got.aggPctText != "" && got.aggPctText != expected.aggPctText {
		probs = append(probs, fmt.Sprintf("%s Aggregate coverage %s%% does not match %s (%s%%)", outreachGovernanceDocRelPath, got.aggPctText, v100BenchmarkDocRelPath, expected.aggPctText))
	}
	return probs
}

func benchmarkReadmeProblems(readme string, expected coverageSummary, expectedLivePkgCount int) []string {
	links := markdownLinksOutsideCodeFences(readme)
	visible := benchmarkVisibleProse(readme)

	var probs []string
	if !links[v100BenchmarkDocRelPath] {
		probs = append(probs, fmt.Sprintf("README.md must link %s via Markdown link outside code fences", v100BenchmarkDocRelPath))
	}
	if !links[v040BenchmarkDocRelPath] {
		probs = append(probs, fmt.Sprintf("README.md must retain Markdown link to historical %s outside code fences", v040BenchmarkDocRelPath))
	}
	if !links[v010BenchmarkDocRelPath] {
		probs = append(probs, fmt.Sprintf("README.md must retain Markdown link to historical %s outside code fences", v010BenchmarkDocRelPath))
	}
	pkgCountRE := regexp.MustCompile(fmt.Sprintf(`(?i)(?:^|[^0-9A-Za-z])%d[ \t]+canonical[ \t]+core\b`, expectedLivePkgCount))
	if !pkgCountRE.MatchString(visible) {
		probs = append(probs, fmt.Sprintf("README.md must document the %d canonical core library packages in visible prose", expectedLivePkgCount))
	}
	aggMatches := benchmarkReadmeAggCovRE.FindAllStringSubmatch(visible, -1)
	if len(aggMatches) == 0 {
		probs = append(probs, fmt.Sprintf("README.md must cite the aggregate core coverage percentage (`%s%%` aggregate) matching %s", expected.aggPctText, v100BenchmarkDocRelPath))
	}
	for _, m := range aggMatches {
		if m[1] != expected.aggPctText {
			probs = append(probs, fmt.Sprintf("README.md cites aggregate coverage %q%%, which does not match %s (%s%%)", m[1], v100BenchmarkDocRelPath, expected.aggPctText))
		}
	}
	if expected.sumTotal > 0 {
		wantCovered := formatCommaInt(expected.sumCovered)
		wantTotal := formatCommaInt(expected.sumTotal)
		stmtMatches := benchmarkReadmeStmtCountRE.FindAllStringSubmatch(visible, -1)
		if len(stmtMatches) == 0 {
			probs = append(probs, fmt.Sprintf("README.md must cite exact core statement counts (`%s / %s` statements) matching %s", wantCovered, wantTotal, v100BenchmarkDocRelPath))
		}
		for _, m := range stmtMatches {
			if m[1] != wantCovered || m[2] != wantTotal {
				probs = append(probs, fmt.Sprintf("README.md cites core statement counts `%s / %s`, which does not match %s (`%s / %s`)", m[1], m[2], v100BenchmarkDocRelPath, wantCovered, wantTotal))
			}
		}
	}
	if expected.minPctText != "" && expected.maxPctText != "" {
		rangeMatches := benchmarkReadmeCovRangeRE.FindAllStringSubmatch(visible, -1)
		if len(rangeMatches) == 0 {
			probs = append(probs, fmt.Sprintf("README.md must cite exact per-package coverage range (`%s%%`–`%s%%`) matching %s", expected.minPctText, expected.maxPctText, v100BenchmarkDocRelPath))
		}
		for _, m := range rangeMatches {
			if m[1] != expected.minPctText || m[2] != expected.maxPctText {
				probs = append(probs, fmt.Sprintf("README.md cites per-package coverage range `%s%%`–`%s%%`, which does not match %s (`%s%%`–`%s%%`)", m[1], m[2], v100BenchmarkDocRelPath, expected.minPctText, expected.maxPctText))
			}
		}
	}
	return probs
}

func TestBenchmarkDocs(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)

	for _, rel := range []string{v010BenchmarkDocRelPath, v040BenchmarkDocRelPath, v100BenchmarkDocRelPath} {
		if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("required benchmark doc %s missing: %v", rel, err)
		}
	}

	v040Doc := testsupport.ReadRepoText(t, v040BenchmarkDocRelPath)
	for _, p := range benchmarkDocProblems(v040Doc) {
		t.Error(p)
	}
	for _, p := range troubleshootingLinkProblems(repoRoot, v040BenchmarkDocRelPath, v040Doc) {
		t.Error(p)
	}

	changelog := testsupport.ReadRepoText(t, changelogDocRelPath)
	freshnessRef, err := v100BenchmarkFreshnessRef(changelog)
	if err != nil {
		t.Fatal(err)
	}

	v100Doc := testsupport.ReadRepoText(t, v100BenchmarkDocRelPath)
	summary, v100Probs := v100BenchmarkDocProblems(v100Doc, freshnessRef, v100MeasuredCoreCoveragePackages)
	for _, p := range v100Probs {
		t.Error(p)
	}
	for _, p := range troubleshootingLinkProblems(repoRoot, v100BenchmarkDocRelPath, v100Doc) {
		t.Error(p)
	}

	readme := testsupport.ReadRepoText(t, readmeDocRelPath)
	for _, p := range benchmarkReadmeProblems(readme, summary, len(ciCoreCoveragePackages)) {
		t.Error(p)
	}
	for _, p := range troubleshootingLinkProblems(repoRoot, readmeDocRelPath, readme) {
		t.Error(p)
	}

	outreach := testsupport.ReadRepoText(t, outreachGovernanceDocRelPath)
	for _, p := range benchmarkOutreachCoverageProblems(outreach, summary, v100MeasuredCoreCoveragePackages) {
		t.Error(p)
	}
	// Verify every relative link and GitHub heading anchor across the full
	// outreach document (using full-doc anchor resolution so valid intra-doc
	// links to any heading in the file resolve cleanly).
	for _, p := range benchmarkRelativeLinkProblems(repoRoot, outreachGovernanceDocRelPath, outreach) {
		t.Error(p)
	}
}

func hasProblemContaining(probs []string, substr string) bool {
	for _, p := range probs {
		if strings.Contains(p, substr) {
			return true
		}
	}
	return false
}

func TestBenchmarkDocsRejectsMutations(t *testing.T) {
	validDoc := strings.Join([]string{
		"# Pre-v0.4.0 Performance Envelope",
		"Baseline commit `02b5055`, Go toolchain `go1.27.5`, OS/Arch `linux/amd64`, `GOMAXPROCS=24`.",
		"Caveat: These offline microbenchmarks and `bqfake` loopback runs do not measure live BigQuery Storage Write API throughput; historical live BigQuery figures remain in [v0.1.0-performance-envelope.md](v0.1.0-performance-envelope.md).",
		"Reproduce: `go test -run='^$' -bench=. -benchmem -count=6 . ./internal/bigquery ./internal/transform ./internal/protoenc ./internal/redact`",
		"Harness: `go run ./cmd/bq-otel-testbench --mode=bqfake`",
		"| Benchmark | ns/op | B/op | allocs/op |",
	}, "\n")
	if probs := benchmarkDocProblems(validDoc); len(probs) != 0 {
		t.Fatalf("synthetic validDoc produced unexpected problems: %v", probs)
	}

	// Fixed reference date for the synthetic fixture below, decoupled from
	// v100BenchmarkReleaseRefDate so future live-doc refreshes do not trip
	// synthetic mutation tests.
	syntheticV100RefDate := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

	validV100Doc := strings.Join([]string{
		"# Pre-v1.0.0 Performance Envelope",
		"Baseline commit `" + v100BenchmarkBaselineCommit + "`, Measurement Date: `2026-12-22`, Go toolchain `go1.27.5`, OS/Arch `linux/amd64`, `GOMAXPROCS=24`, `-benchmem -count=6`.",
		"Caveat: These offline microbenchmarks and `bqfake` loopback runs do not measure live BigQuery Storage Write API throughput; compare with [v0.4.0-performance-envelope.md](v0.4.0-performance-envelope.md) and [v0.1.0-performance-envelope.md](v0.1.0-performance-envelope.md).",
		"Packages: `./internal/bigquery`, `./internal/transform`, `./internal/protoenc`, `./internal/redact`, `./internal/otlpjson`.",
		"```bash",
		"go test -run='^$' -bench=. -benchmem -count=6 .",
		"go run ./cmd/bq-otel-testbench --mode=bqfake",
		"```",
		"| Benchmark | ns/op | B/op | allocs/op |",
		"| `BenchmarkConsumeTraces` | 1 | 1 | 1 |",
		"| `BenchmarkConsumeLogs` | 1 | 1 | 1 |",
		"| `BenchmarkConsumeMetrics` | 1 | 1 | 1 |",
		"| `BenchmarkSingleDestinationRoutingDisabled` | 1 | 1 | 1 |",
		"| `BenchmarkDynamicRoutingAppend` | 1 | 1 | 1 |",
		"| `BenchmarkMetricRows` | 1 | 1 | 1 |",
		"### 3.1 Suite A",
		"| Signal (`pool=4`, `n=5`) | Rows/s |",
		"| --- | ---: |",
		"| `traces` | 1 |",
		"| `logs` | 1 |",
		"| `metrics` | 1 |",
		"",
		"**Exploratory sweep**:",
		"",
		"| Signal | Pool | Rows/s |",
		"| --- | ---: | ---: |",
		"| `traces` | 1 | 1 |",
		"| `logs` | 1 | 1 |",
		"| `metrics` | 1 | 1 |",
		"### 3.2 Suite B",
		"| Signal (`pool=4`, `n=5`) | Rows/s |",
		"| --- | ---: |",
		"| `traces` | 1 |",
		"| `logs` | 1 |",
		"| `metrics` | 1 |",
		"### 5.1 Reproduction Commands",
		"```bash",
		"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out \\",
		"  . ./internal/bigquery ./internal/clientinfo ./internal/googlehttp \\",
		"  ./internal/metadata ./internal/offload ./internal/otlpjson \\",
		"  ./internal/protoenc ./internal/redact ./internal/schema ./internal/transform",
		"",
		"go run ./tools/internal/covercheck \\",
		"  -profile=/tmp/core-coverage.out \\",
		"  -min=80 \\",
		"  . ./internal/bigquery ./internal/clientinfo ./internal/googlehttp \\",
		"  ./internal/metadata ./internal/offload ./internal/otlpjson \\",
		"  ./internal/protoenc ./internal/redact ./internal/schema ./internal/transform",
		"```",
		"| `.` | `90.74%` | `3,363 / 3,706` | `ok` |",
		"| `./internal/bigquery` | `91.12%` | `2,410 / 2,645` | `ok` |",
		"| `./internal/clientinfo` | `96.12%` | `99 / 103` | `ok` |",
		"| `./internal/googlehttp` | `91.34%` | `306 / 335` | `ok` |",
		"| `./internal/metadata` | `95.21%` | `159 / 167` | `ok` |",
		"| `./internal/offload` | `89.19%` | `635 / 712` | `ok` |",
		"| `./internal/otlpjson` | `99.01%` | `200 / 202` | `ok` |",
		"| `./internal/protoenc` | `84.42%` | `645 / 764` | `ok` |",
		"| `./internal/redact` | `88.18%` | `2,178 / 2,470` | `ok` |",
		"| `./internal/schema` | `88.34%` | `538 / 609` | `ok` |",
		"| `./internal/transform` | `94.96%` | `3,204 / 3,374` | `ok` |",
		"| **Aggregate (11 core packages)** | **`91.05%`** | **`13,737 / 15,087`** | **`ok`** |",
	}, "\n")
	summary, probs := v100BenchmarkDocProblems(validV100Doc, syntheticV100RefDate, v100MeasuredCoreCoveragePackages)
	if len(probs) != 0 {
		t.Fatalf("synthetic validV100Doc produced unexpected problems: %v", probs)
	}
	// Boundary check: 29 days old is strictly < 30 days and must pass.
	if _, probs := v100BenchmarkDocProblems(validV100Doc, syntheticV100RefDate.AddDate(0, 0, 29), v100MeasuredCoreCoveragePackages); len(probs) != 0 {
		t.Fatalf("synthetic validV100Doc at 29-day boundary rejected unexpectedly: %v", probs)
	}

	// Hermetic synthetic CHANGELOG.md release-date freshness anchor tests.
	t.Run("changelog/unreleased_fallback", func(t *testing.T) {
		untaggedChangelog := "# Changelog\n\n## [Unreleased]\n"
		ref, err := v100BenchmarkFreshnessRef(untaggedChangelog)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !ref.Equal(v100BenchmarkReleaseRefDate) {
			t.Fatalf("got ref %s, want %s", ref.Format(time.DateOnly), v100BenchmarkReleaseRefDate.Format(time.DateOnly))
		}
	})
	t.Run("changelog/commented_and_fenced_v1.0.0_ignored", func(t *testing.T) {
		untaggedChangelog := strings.Join([]string{
			"# Changelog",
			"",
			"<!-- ## [1.0.0] -->",
			"<!--",
			"## [1.0.0] - 2027-01-15",
			"-->",
			"```markdown",
			"## [1.0.0] - 2027-01-16",
			"```",
			"~~~markdown",
			"## [1.0.0] - 2027-01-17",
			"~~~",
			"## [Unreleased]",
			"",
		}, "\n")
		ref, err := v100BenchmarkFreshnessRef(untaggedChangelog)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !ref.Equal(v100BenchmarkReleaseRefDate) {
			t.Fatalf("got ref %s, want %s", ref.Format(time.DateOnly), v100BenchmarkReleaseRefDate.Format(time.DateOnly))
		}
	})
	t.Run("changelog/multiline_split_heading_not_matched", func(t *testing.T) {
		// "##\n[1.0.0] - 2027-02-01" is not a valid single-line H2 heading and
		// must not spoof a release date.
		splitHeading := "# Changelog\n\n##\n[1.0.0] - 2027-02-01\n"
		ref, err := v100BenchmarkFreshnessRef(splitHeading)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !ref.Equal(v100BenchmarkReleaseRefDate) {
			t.Fatalf("got ref %s, want fallback %s", ref.Format(time.DateOnly), v100BenchmarkReleaseRefDate.Format(time.DateOnly))
		}
	})
	t.Run("changelog/unclosed_mid_paragraph_comment_does_not_swallow_heading", func(t *testing.T) {
		// In CommonMark, an ATX heading interrupts the preceding paragraph, so
		// an unmatched mid-paragraph "<!--" must not pair with a later "-->"
		// and hide the rendered ## [1.0.0] heading.
		cl := "# Changelog\nIntro note with literal <!-- marker\n## [1.0.0] - 2027-03-01\n- Entry mentioning `-->` token.\n"
		ref, err := v100BenchmarkFreshnessRef(cl)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
		if !ref.Equal(want) {
			t.Fatalf("got ref %s, want %s", ref.Format(time.DateOnly), want.Format(time.DateOnly))
		}
	})
	t.Run("changelog/leading_html_comment_before_heading_not_atx_heading", func(t *testing.T) {
		// CommonMark renders "<!-- c -->## [1.0.0] - 2027-03-01" as a Type 2
		// HTML block rather than an ATX heading; column preservation keeps it
		// from spoofing a column-0 release heading.
		cl := "# Changelog\n\n<!-- c -->## [1.0.0] - 2027-03-01\n"
		ref, err := v100BenchmarkFreshnessRef(cl)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !ref.Equal(v100BenchmarkReleaseRefDate) {
			t.Fatalf("got ref %s, want fallback %s", ref.Format(time.DateOnly), v100BenchmarkReleaseRefDate.Format(time.DateOnly))
		}
	})
	t.Run("changelog/v1.0.0_within_30d_passes", func(t *testing.T) {
		taggedChangelog := "# Changelog\n\n## [1.0.0] - 2027-01-20\n"
		ref, err := v100BenchmarkFreshnessRef(taggedChangelog)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, probs := v100BenchmarkDocProblems(validV100Doc, ref, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
			t.Fatalf("expected 29-day CHANGELOG release anchor to pass, got: %v", probs)
		}
	})
	t.Run("changelog/v1.0.0_stale_2027_02_01_fails", func(t *testing.T) {
		taggedChangelog := "# Changelog\n\n## [1.0.0] - 2027-02-01\n"
		ref, err := v100BenchmarkFreshnessRef(taggedChangelog)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, probs := v100BenchmarkDocProblems(validV100Doc, ref, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "days old relative to 2027-02-01") {
			t.Fatalf("expected stale benchmark failure for 2027-02-01, got: %v", probs)
		}
	})
	t.Run("changelog/v1.0.0_exact_30d_fails", func(t *testing.T) {
		taggedChangelog := "# Changelog\n\n## [1.0.0] - 2027-01-21\n"
		ref, err := v100BenchmarkFreshnessRef(taggedChangelog)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, probs := v100BenchmarkDocProblems(validV100Doc, ref, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "30 days old relative to 2027-01-21") {
			t.Fatalf("expected 30-day stale benchmark failure for 2027-01-21, got: %v", probs)
		}
	})
	for _, badCL := range []struct {
		name      string
		changelog string
		want      string
		forbid    string
	}{
		{name: "missing_date", changelog: "# Changelog\n\n## [1.0.0]\n", want: "without a valid ' - YYYY-MM-DD'"},
		{name: "missing_date_followed_by_subheading", changelog: "# Changelog\n\n## [1.0.0]\n### Added\n", want: "without a valid ' - YYYY-MM-DD'", forbid: "### Added"},
		{name: "date_on_next_line", changelog: "# Changelog\n\n## [1.0.0]\n- 2026-12-22\n", want: "without a valid ' - YYYY-MM-DD'"},
		{name: "date_on_next_line_lone_cr", changelog: "# Changelog\r## [1.0.0]\r- 2026-12-22\r", want: "without a valid ' - YYYY-MM-DD'"},
		{name: "en_dash", changelog: "# Changelog\n\n## [1.0.0] – 2027-01-10\n", want: "without a valid ' - YYYY-MM-DD'"},
		{name: "malformed_date", changelog: "# Changelog\n\n## [1.0.0] - 2027-13-40\n", want: "invalid 1.0.0 release date"},
	} {
		t.Run("changelog/fail_closed_"+badCL.name, func(t *testing.T) {
			_, err := v100BenchmarkFreshnessRef(badCL.changelog)
			if err == nil || !strings.Contains(err.Error(), badCL.want) {
				t.Fatalf("v100BenchmarkFreshnessRef(%s) = %v, want error containing %q", badCL.name, err, badCL.want)
			}
			if badCL.forbid != "" && strings.Contains(err.Error(), badCL.forbid) {
				t.Fatalf("v100BenchmarkFreshnessRef(%s) error %q unexpectedly swallowed %q", badCL.name, err.Error(), badCL.forbid)
			}
		})
	}

	validReadme := strings.Join([]string{
		"11 canonical core library packages (`91.05%` aggregate, `13,737 / 15,087` statements, ranging `84.42%`–`99.01%`).",
		"Under `-race` (`91.05%` aggregate, `13,737 / 15,087` statements, `84.42%`–`99.01%` per package).",
		"See [v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md), [v0.4.0](docs/benchmarks/v0.4.0-performance-envelope.md), and [v0.1.0](docs/benchmarks/v0.1.0-performance-envelope.md).",
	}, "\n")
	if probs := benchmarkReadmeProblems(validReadme, summary, len(v100MeasuredCoreCoveragePackages)); len(probs) != 0 {
		t.Fatalf("synthetic validReadme produced unexpected problems: %v", probs)
	}

	validOutreach := strings.Join([]string{
		"## Core library test coverage for contrib review",
		"See [pre-`v1.0.0` report](../benchmarks/v1.0.0-performance-envelope.md).",
		"| `.` | `90.74%` | `3,363 / 3,706` | `ok` |",
		"| `./internal/bigquery` | `91.12%` | `2,410 / 2,645` | `ok` |",
		"| `./internal/clientinfo` | `96.12%` | `99 / 103` | `ok` |",
		"| `./internal/googlehttp` | `91.34%` | `306 / 335` | `ok` |",
		"| `./internal/metadata` | `95.21%` | `159 / 167` | `ok` |",
		"| `./internal/offload` | `89.19%` | `635 / 712` | `ok` |",
		"| `./internal/otlpjson` | `99.01%` | `200 / 202` | `ok` |",
		"| `./internal/protoenc` | `84.42%` | `645 / 764` | `ok` |",
		"| `./internal/redact` | `88.18%` | `2,178 / 2,470` | `ok` |",
		"| `./internal/schema` | `88.34%` | `538 / 609` | `ok` |",
		"| `./internal/transform` | `94.96%` | `3,204 / 3,374` | `ok` |",
		"| **Aggregate (11 core packages)** | **`91.05%`** | **`13,737 / 15,087`** | **`ok`** |",
	}, "\n")
	if probs := benchmarkOutreachCoverageProblems(validOutreach, summary, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
		t.Fatalf("synthetic validOutreach produced unexpected problems: %v", probs)
	}

	// Verify dated 11-package snapshots stay green when validated against their
	// pinned measured package list, fail closed if passed a larger future live
	// list, and README's live package-count check catches drift to 12 packages.
	t.Run("decoupled_dated_snapshots_from_live_core_packages", func(t *testing.T) {
		futureLivePkgs := append(slices.Clone(v100MeasuredCoreCoveragePackages), "./internal/future")
		if _, probs := v100BenchmarkDocProblems(validV100Doc, syntheticV100RefDate, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
			t.Fatalf("dated v1.0.0 doc unexpectedly failed for pinned measured packages: %v", probs)
		}
		_, futureProbs := v100BenchmarkDocProblems(validV100Doc, syntheticV100RefDate, futureLivePkgs)
		if !hasProblemContaining(futureProbs, `missing canonical core package "./internal/future"`) {
			t.Fatalf("expected v1.0.0 doc check to fail when passed futureLivePkgs, got: %v", futureProbs)
		}
		if !hasProblemContaining(futureProbs, `does not cover required core package "./internal/future"`) {
			t.Fatalf("expected v1.0.0 doc producer command check to fail when passed futureLivePkgs, got: %v", futureProbs)
		}
		if !hasProblemContaining(futureProbs, `missing positional core package "./internal/future"`) {
			t.Fatalf("expected v1.0.0 doc covercheck command check to fail when passed futureLivePkgs, got: %v", futureProbs)
		}
		if probs := benchmarkOutreachCoverageProblems(validOutreach, summary, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
			t.Fatalf("dated outreach snapshot unexpectedly failed for pinned measured packages: %v", probs)
		}
		if probs := benchmarkOutreachCoverageProblems(validOutreach, summary, futureLivePkgs); !hasProblemContaining(probs, `missing canonical core package "./internal/future"`) {
			t.Fatalf("expected outreach snapshot check to fail when passed futureLivePkgs, got: %v", probs)
		}
		if probs := benchmarkReadmeProblems(validReadme, summary, len(futureLivePkgs)); !hasProblemContaining(probs, "12 canonical core library packages") {
			t.Fatalf("expected README live package-count check to require 12 packages, got: %v", probs)
		}
	})

	// Verify raw-ratio coverage floor enforcement (covered*100 >= total*floor),
	// including boundary ratios whose rounded 2-decimal display equals 80.00%.
	t.Run("coverage/raw_ratio_floor_boundaries", func(t *testing.T) {
		onePkg := []string{"."}
		makeTable := func(pct string, cov, tot string) string {
			return fmt.Sprintf(
				"| `.` | `%s%%` | `%s / %s` | `ok` |\n| **Aggregate (1 core package)** | **`%s%%`** | **`%s / %s`** | **`ok`** |\n",
				pct, cov, tot, pct, cov, tot,
			)
		}
		// 7,999 / 10,000 = 79.99% -> strictly below 80% floor.
		if _, probs := coreCoverageTableProblems("boundary.md", makeTable("79.99", "7,999", "10,000"), onePkg); !hasProblemContaining(probs, "below 80.00% floor (7999 / 10000)") {
			t.Fatalf("expected 7999/10000 to fail floor, got: %v", probs)
		}
		// 79,995 / 100,000 displays as 80.00% (within 0.02% tolerance) yet its
		// raw ratio is 79.995% < 80% and must fail both per-package and Aggregate checks.
		_, probs := coreCoverageTableProblems("boundary.md", makeTable("80.00", "79,995", "100,000"), onePkg)
		if !hasProblemContaining(probs, "reports . coverage 80.00%, below 80.00% floor (79995 / 100000)") {
			t.Fatalf("expected 79995/100000 per-package row to fail raw-ratio floor, got: %v", probs)
		}
		if !hasProblemContaining(probs, "reports Aggregate coverage 80.00%, below 80.00% floor (79995 / 100000)") {
			t.Fatalf("expected 79995/100000 Aggregate row to fail raw-ratio floor, got: %v", probs)
		}
		// 80,000 / 100,000 = 80.00% exact boundary -> passes cleanly.
		if _, probs := coreCoverageTableProblems("boundary.md", makeTable("80.00", "80,000", "100,000"), onePkg); len(probs) != 0 {
			t.Fatalf("expected exact 80000/100000 boundary to pass, got: %v", probs)
		}
		// Standalone meetsCoverageFloor invariants (including covered > total).
		for _, tc := range []struct {
			name    string
			covered int
			total   int
			floor   float64
			want    bool
		}{
			{name: "covered_exceeds_total", covered: 101, total: 100, floor: 80, want: false},
			{name: "negative_covered", covered: -1, total: 100, floor: 80, want: false},
			{name: "zero_total", covered: 0, total: 0, floor: 80, want: false},
			{name: "nan_floor", covered: 80, total: 100, floor: math.NaN(), want: false},
			{name: "negative_floor", covered: 80, total: 100, floor: -1, want: false},
			{name: "neg_inf_floor", covered: 80, total: 100, floor: math.Inf(-1), want: false},
			{name: "above_100_floor", covered: 100, total: 100, floor: 101, want: false},
			{name: "pos_inf_floor", covered: 100, total: 100, floor: math.Inf(1), want: false},
			{name: "below_floor_rounds_to_80", covered: 79995, total: 100000, floor: 80, want: false},
			{name: "exact_80_floor", covered: 80000, total: 100000, floor: 80, want: true},
			{name: "max_int_no_overflow", covered: math.MaxInt, total: math.MaxInt, floor: 80, want: true},
		} {
			if got := meetsCoverageFloor(tc.covered, tc.total, tc.floor); got != tc.want {
				t.Fatalf("meetsCoverageFloor(%d, %d, %v) [%s] = %v, want %v", tc.covered, tc.total, tc.floor, tc.name, got, tc.want)
			}
		}
	})

	// Verify unexpected coverage table package errors are reported in deterministic sorted order.
	t.Run("coverage/unexpected_packages_sorted", func(t *testing.T) {
		doc := strings.Join([]string{
			"| `.` | `90.00%` | `90 / 100` | `ok` |",
			"| `./internal/zeta` | `90.00%` | `90 / 100` | `ok` |",
			"| `./internal/alpha` | `90.00%` | `90 / 100` | `ok` |",
			"| **Aggregate (1 core package)** | **`90.00%`** | **`90 / 100`** | **`ok`** |",
		}, "\n")
		_, probs := coreCoverageTableProblems("unexpected.md", doc, []string{"."})
		want := []string{
			`unexpected.md coverage table contains unexpected package "./internal/alpha"`,
			`unexpected.md coverage table contains unexpected package "./internal/zeta"`,
		}
		if !slices.Equal(probs, want) {
			t.Fatalf("unexpected package order = %v, want sorted %v", probs, want)
		}
	})

	// Verify HTML comments inside separate code fences do not swallow intervening
	// prose or commands, while an unclosed line-start HTML comment hides the rest
	// of the document.
	t.Run("html_comments/fences_and_unclosed_block", func(t *testing.T) {
		withFencedComments := validV100Doc + "\n```xml\n<!-- opening inside fence\n```\nVisible prose between fences.\n```xml\nclosing inside fence -->\n```\n"
		if _, probs := v100BenchmarkDocProblems(withFencedComments, syntheticV100RefDate, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
			t.Fatalf("expected HTML comment markers inside separate fences not to break valid doc, got: %v", probs)
		}
		between := "```xml\n<!--\n```\nKeepThisToken\n```xml\n-->\n```\n"
		if !strings.Contains(benchmarkVisibleProse(between), "KeepThisToken") {
			t.Fatalf("benchmarkVisibleProse swallowed prose between fenced comment markers: %q", benchmarkVisibleProse(between))
		}
		unclosed := "# Title\n<!--\nMeasurement Date: `2026-12-22`\n"
		if probs := benchmarkDocFreshnessProblems("unclosed.md", unclosed, syntheticV100RefDate); !hasProblemContaining(probs, "missing an ISO Measurement Date") {
			t.Fatalf("expected unclosed line-start HTML comment to hide Measurement Date, got: %v", probs)
		}
		// An unclosed fenced block inside a list item closes when the list
		// item ends, so a following top-level HTML comment must still hide a
		// commented-out Aggregate row.
		listFenceThenComment := strings.Join([]string{
			"- Example snippet:",
			"  ```bash",
			"  echo hi",
			"<!--",
			"| **Aggregate (1 core package)** | **`90.00%`** | **`90 / 100`** | **`ok`** |",
			"-->",
			"| `.` | `90.00%` | `90 / 100` | `ok` |",
			"",
		}, "\n")
		listSummary, probs := coreCoverageTableProblems("list-fence.md", listFenceThenComment, []string{"."})
		if !hasProblemContaining(probs, "missing an Aggregate row") {
			t.Fatalf("expected commented-out Aggregate row after unclosed list-item fence to stay hidden, got: %v", probs)
		}
		if hasProblemContaining(probs, "missing canonical core package") || listSummary.rows["."].covered != 90 {
			t.Fatalf("expected trailing `.` coverage row after commented-out Aggregate row to be parsed, got summary=%+v probs=%v", listSummary.rows["."], probs)
		}
	})

	// Verify benchmarkVisibleProseWithoutInlineCode does not pair backticks
	// across blank lines (both empty "\n\n" and whitespace-only "\n   \n" / "\n\t \n").
	t.Run("inline_code_does_not_span_blank_lines", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			sep  string
		}{
			{name: "empty_blank_line", sep: "\n\n"},
			{name: "spaces_only_blank_line", sep: "\n   \n"},
			{name: "tab_and_space_blank_line", sep: "\n\t \n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				text := "Dangling `backtick in paragraph one." + tc.sep + "See [v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md) and another `backtick.\n"
				links := markdownLinksOutsideCodeFences(text)
				if !links[v100BenchmarkDocRelPath] {
					t.Fatalf("expected link in second paragraph to survive unclosed backtick across %q; got %v", tc.sep, links)
				}
			})
		}
	})

	docMutants := []struct {
		name       string
		wantSubstr string
		mutate     func(string) string
	}{
		{
			name:       "missing baseline commit",
			wantSubstr: "baseline commit 02b5055",
			mutate:     func(s string) string { return strings.ReplaceAll(s, "02b5055", "deadbeef") },
		},
		{
			name:       "missing go version",
			wantSubstr: "Go toolchain version go1.27.5",
			mutate:     func(s string) string { return strings.ReplaceAll(s, "go1.27.5", "go1.x") },
		},
		{
			name:       "missing benchmem flag",
			wantSubstr: "benchmark memory flag (-benchmem)",
			mutate:     func(s string) string { return strings.ReplaceAll(s, "-benchmem", "-bench=. ") },
		},
		{
			name:       "missing offline vs live caveat",
			wantSubstr: "explicit caveat distinguishing offline",
			mutate:     func(s string) string { return strings.ReplaceAll(s, "do not measure live BigQuery", "compare") },
		},
		{
			name:       "leaks email address",
			wantSubstr: "leaks email address",
			mutate:     func(s string) string { return s + "\nowner: engineer@example.com\n" },
		},
		{
			name:       "leaks local linux home path",
			wantSubstr: "leaks local linux home path",
			mutate:     func(s string) string { return s + "\npath: /home/engineer/tmp\n" },
		},
		{
			name:       "leaks local macOS home path",
			wantSubstr: "leaks local macOS home path",
			mutate:     func(s string) string { return s + "\npath: /Users/engineer/tmp\n" },
		},
		{
			name:       "leaks local Windows home path",
			wantSubstr: "leaks local Windows home path",
			mutate:     func(s string) string { return s + "\npath: C:\\Users\\engineer\\work\n" },
		},
		{
			name:       "leaks private hostname",
			wantSubstr: "leaks private/corporate hostname",
			mutate:     func(s string) string { return s + "\nhost: devbox.internal\n" },
		},
		{
			name:       "leaks FQDN hostname metadata",
			wantSubstr: "leaks FQDN hostname metadata",
			mutate:     func(s string) string { return s + "\nhost: build-7.eu-west.example.net\n" },
		},
		{
			name:       "leaks local scratch directory",
			wantSubstr: "leaks local scratch or hidden directory",
			mutate:     func(s string) string { return s + "\nwork: /tmp/scratch/run1\n" },
		},
		{
			name:       "leaks local hidden directory",
			wantSubstr: "leaks local scratch or hidden directory",
			mutate:     func(s string) string { return s + "\ncache: /var/tmp/.toolcache/out\n" },
		},
	}
	for _, tc := range docMutants {
		t.Run("doc/"+tc.name, func(t *testing.T) {
			mutated := tc.mutate(validDoc)
			if mutated == validDoc {
				t.Fatalf("benchmarkDocProblems mutant %q did not change fixture", tc.name)
			}
			probs := benchmarkDocProblems(mutated)
			if !hasProblemContaining(probs, tc.wantSubstr) {
				t.Fatalf("benchmarkDocProblems mutant %q: got %v, want substring %q", tc.name, probs, tc.wantSubstr)
			}
		})
	}

	v100Mutants := []struct {
		name       string
		ref        time.Time
		wantSubstr string
		mutate     func(string) string
	}{
		{
			name:       "missing baseline commit",
			ref:        syntheticV100RefDate,
			wantSubstr: "baseline commit " + v100BenchmarkBaselineCommit,
			mutate:     func(s string) string { return strings.ReplaceAll(s, v100BenchmarkBaselineCommit, "deadbeef") },
		},
		{
			name:       "missing measurement date",
			ref:        syntheticV100RefDate,
			wantSubstr: "missing an ISO Measurement Date",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "Measurement Date: `2026-12-22`", "Measured recently")
			},
		},
		{
			name:       "measurement date hidden in HTML comment",
			ref:        syntheticV100RefDate,
			wantSubstr: "missing an ISO Measurement Date",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "Measurement Date: `2026-12-22`", "<!-- Measurement Date: `2026-12-22` -->")
			},
		},
		{
			name:       "invalid measurement date",
			ref:        syntheticV100RefDate,
			wantSubstr: "invalid Measurement Date",
			mutate:     func(s string) string { return strings.ReplaceAll(s, "2026-12-22", "2026-13-40") },
		},
		{
			name:       "stale measurement date (30 days old)",
			ref:        syntheticV100RefDate.AddDate(0, 0, 30),
			wantSubstr: "30 days old",
			mutate:     func(s string) string { return s },
		},
		{
			name:       "future measurement date",
			ref:        syntheticV100RefDate.AddDate(0, 0, -1),
			wantSubstr: "in the future relative to",
			mutate:     func(s string) string { return s },
		},
		{
			name:       "missing metrics benchmark",
			ref:        syntheticV100RefDate,
			wantSubstr: "BenchmarkConsumeMetrics",
			mutate:     func(s string) string { return strings.ReplaceAll(s, "BenchmarkConsumeMetrics", "BenchmarkOther") },
		},
		{
			name:       "missing routing-disabled benchmark",
			ref:        syntheticV100RefDate,
			wantSubstr: "BenchmarkSingleDestinationRoutingDisabled",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "BenchmarkSingleDestinationRoutingDisabled", "BenchmarkOther")
			},
		},
		{
			name:       "missing dynamic routing benchmark",
			ref:        syntheticV100RefDate,
			wantSubstr: "BenchmarkDynamicRoutingAppend",
			mutate:     func(s string) string { return strings.ReplaceAll(s, "BenchmarkDynamicRoutingAppend", "BenchmarkOther") },
		},
		{
			name:       "covercheck fence wrapped in HTML comment",
			ref:        syntheticV100RefDate,
			wantSubstr: "missing a fenced `go run ./tools/internal/covercheck ...`",
			mutate: func(s string) string {
				s = strings.Replace(
					s,
					"### 5.1 Reproduction Commands\n```bash\ngo test -race -cover",
					"### 5.1 Reproduction Commands\n<!--\n```bash\ngo test -race -cover",
					1,
				)
				return strings.Replace(
					s,
					"  ./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n```",
					"  ./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n```\n-->",
					1,
				)
			},
		},
		{
			name:       "coverage producer command missing -coverprofile",
			ref:        syntheticV100RefDate,
			wantSubstr: "missing a fenced `go test ... -coverprofile=...` coverage producer command",
			mutate: func(s string) string {
				return strings.Replace(s, " -coverprofile=/tmp/core-coverage.out", "", 1)
			},
		},
		{
			name:       "coverage producer command drops -race",
			ref:        syntheticV100RefDate,
			wantSubstr: "coverage producer command #1 must pass -race",
			mutate: func(s string) string {
				return strings.Replace(s, "go test -race -cover", "go test -cover", 1)
			},
		},
		{
			name:       "coverage producer command passes -coverpkg",
			ref:        syntheticV100RefDate,
			wantSubstr: "coverage producer command #1 must not pass -coverpkg",
			mutate: func(s string) string {
				return strings.Replace(s, "go test -race -cover", "go test -race -cover -coverpkg=./...", 1)
			},
		},
		{
			name:       "coverage producer command passes -outputdir",
			ref:        syntheticV100RefDate,
			wantSubstr: "coverage producer command #1 must not pass -outputdir",
			mutate: func(s string) string {
				return strings.Replace(s, "go test -race -cover", "go test -race -cover -outputdir=/tmp", 1)
			},
		},
		{
			name:       "unclosed HTML comment before reproduction commands",
			ref:        syntheticV100RefDate,
			wantSubstr: "missing a fenced `go run ./tools/internal/covercheck ...`",
			mutate: func(s string) string {
				return strings.Replace(
					s,
					"### 5.1 Reproduction Commands",
					"<!--\n### 5.1 Reproduction Commands",
					1,
				)
			},
		},
		{
			name:       "coverage producer command filters tests with -run",
			ref:        syntheticV100RefDate,
			wantSubstr: "coverage producer command #1 must run unfiltered tests",
			mutate: func(s string) string {
				return strings.Replace(s, "go test -race -cover", "go test -race -cover -run=TestSmoke", 1)
			},
		},
		{
			name:       "coverage producer command filters tests with -skip",
			ref:        syntheticV100RefDate,
			wantSubstr: "coverage producer command #1 must run unfiltered tests",
			mutate: func(s string) string {
				return strings.Replace(s, "go test -race -cover", "go test -race -cover -skip=TestSlow", 1)
			},
		},
		{
			name:       "coverage producer command passes disallowed -args",
			ref:        syntheticV100RefDate,
			wantSubstr: "coverage producer command #1 must run unfiltered tests",
			mutate: func(s string) string {
				return strings.Replace(s, "./internal/transform\n\ngo run", "./internal/transform -args -foo\n\ngo run", 1)
			},
		},
		{
			name:       "coverage producer command passes disallowed --",
			ref:        syntheticV100RefDate,
			wantSubstr: "coverage producer command #1 must run unfiltered tests",
			mutate: func(s string) string {
				return strings.Replace(s, "./internal/transform\n\ngo run", "./internal/transform -- -foo\n\ngo run", 1)
			},
		},
		{
			name:       "coverage producer command passes -count=0",
			ref:        syntheticV100RefDate,
			wantSubstr: "coverage producer command #1 must pass a positive -count",
			mutate: func(s string) string {
				return strings.Replace(s, "go test -race -cover -count=1", "go test -race -cover -count=0", 1)
			},
		},
		{
			name:       "coverage producer command interleaves -v between packages",
			ref:        syntheticV100RefDate,
			wantSubstr: `coverage producer command #1 does not cover required core package "./internal/bigquery"`,
			mutate: func(s string) string {
				return strings.Replace(s, "-coverprofile=/tmp/core-coverage.out \\\n  . ./internal/bigquery", "-coverprofile=/tmp/core-coverage.out \\\n  . -v ./internal/bigquery", 1)
			},
		},
		{
			name:       "coverage producer command interleaves -count=1 between packages",
			ref:        syntheticV100RefDate,
			wantSubstr: `coverage producer command #1 does not cover required core package "./internal/bigquery"`,
			mutate: func(s string) string {
				return strings.Replace(
					s,
					"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out \\\n  . ./internal/bigquery",
					"go test -race -cover -timeout=25m -coverprofile=/tmp/core-coverage.out \\\n  . -count=1 ./internal/bigquery",
					1,
				)
			},
		},
		{
			name:       "coverage producer command passes -buildvcs before -run",
			ref:        syntheticV100RefDate,
			wantSubstr: "coverage producer command #1 must run unfiltered tests",
			mutate: func(s string) string {
				return strings.Replace(
					s,
					"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out",
					"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out -buildvcs -run=TestOnly",
					1,
				)
			},
		},
		{
			name:       "coverage producer command passes unknown pre-package flag",
			ref:        syntheticV100RefDate,
			wantSubstr: `coverage producer command #1 does not cover required core package "."`,
			mutate: func(s string) string {
				return strings.Replace(
					s,
					"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out",
					"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out -customflag",
					1,
				)
			},
		},
		{
			name:       "coverage producer command hides -race after post-package positional arg",
			ref:        syntheticV100RefDate,
			wantSubstr: "coverage producer command #1 must pass -race",
			mutate: func(s string) string {
				s = strings.Replace(s, "go test -race -cover", "go test -cover", 1)
				return strings.Replace(s, "./internal/transform\n\ngo run", "./internal/transform -v extra_arg -race\n\ngo run", 1)
			},
		},
		{
			name:       "coverage producer command hides -coverprofile after post-package positional arg",
			ref:        syntheticV100RefDate,
			wantSubstr: "missing a fenced `go test ... -coverprofile=...` coverage producer command",
			mutate: func(s string) string {
				s = strings.Replace(s, "go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out", "go test -cover -count=1 -timeout=25m", 1)
				return strings.Replace(s, "./internal/transform\n\ngo run", "./internal/transform -v extra_arg -race -coverprofile=/tmp/core-coverage.out\n\ngo run", 1)
			},
		},
		{
			name:       "coverage producer command drops required core package",
			ref:        syntheticV100RefDate,
			wantSubstr: `coverage producer command #1 does not cover required core package "./internal/protoenc"`,
			mutate: func(s string) string {
				return strings.Replace(s, "./internal/protoenc ./internal/redact", "./internal/redact", 1)
			},
		},
		{
			name:       "coverage producer command drops ./ prefix",
			ref:        syntheticV100RefDate,
			wantSubstr: `coverage producer command #1 package argument "internal/bigquery" must be "." or start with "./"`,
			mutate: func(s string) string {
				return strings.Replace(s, "-coverprofile=/tmp/core-coverage.out \\\n  . ./internal/bigquery", "-coverprofile=/tmp/core-coverage.out \\\n  . internal/bigquery", 1)
			},
		},
		{
			name:       "coverage producer and covercheck profile path mismatch",
			ref:        syntheticV100RefDate,
			wantSubstr: `covercheck command #1 -profile="/tmp/other-coverage.out" does not match go test -coverprofile (/tmp/core-coverage.out)`,
			mutate: func(s string) string {
				return strings.Replace(s, "-profile=/tmp/core-coverage.out", "-profile=/tmp/other-coverage.out", 1)
			},
		},
		{
			name:       "covercheck quoted -profile with surrounding whitespace",
			ref:        syntheticV100RefDate,
			wantSubstr: `covercheck command #1 -profile=" /tmp/core-coverage.out " does not match go test -coverprofile (/tmp/core-coverage.out)`,
			mutate: func(s string) string {
				return strings.Replace(s, "-profile=/tmp/core-coverage.out", `-profile=" /tmp/core-coverage.out "`, 1)
			},
		},
		{
			name:       "coverage producer quoted -coverprofile with surrounding whitespace",
			ref:        syntheticV100RefDate,
			wantSubstr: `covercheck command #1 -profile="/tmp/core-coverage.out" does not match go test -coverprofile ( /tmp/core-coverage.out )`,
			mutate: func(s string) string {
				return strings.Replace(s, "-coverprofile=/tmp/core-coverage.out", `-coverprofile=" /tmp/core-coverage.out "`, 1)
			},
		},
		{
			name:       "covercheck drops ./ prefix required by CLI",
			ref:        syntheticV100RefDate,
			wantSubstr: `covercheck command #1 package argument "internal/bigquery" must be "." or a clean "./"-prefixed path`,
			mutate: func(s string) string {
				return strings.Replace(s, "-min=80 \\\n  . ./internal/bigquery", "-min=80 \\\n  . internal/bigquery", 1)
			},
		},
		{
			name:       "covercheck uses unsupported -packages flag",
			ref:        syntheticV100RefDate,
			wantSubstr: "flag -packages is not one of",
			mutate: func(s string) string {
				return strings.Replace(
					s,
					"-min=80 \\\n  . ./internal/bigquery",
					"-min=80 \\\n  -packages=.,./internal/bigquery",
					1,
				)
			},
		},
		{
			name:       "covercheck uses unknown -bogus flag",
			ref:        syntheticV100RefDate,
			wantSubstr: "flag -bogus is not one of",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "-min=80 \\", "-min=80 -bogus=1 \\")
			},
		},
		{
			name:       "covercheck -min below 80 floor",
			ref:        syntheticV100RefDate,
			wantSubstr: `has -min="79" outside [80.00, 100]`,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "-min=80", "-min=79")
			},
		},
		{
			name:       "covercheck -min is NaN",
			ref:        syntheticV100RefDate,
			wantSubstr: `has -min="NaN" outside [80.00, 100]`,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "-min=80", "-min=NaN")
			},
		},
		{
			name:       "covercheck -min exceeds 100",
			ref:        syntheticV100RefDate,
			wantSubstr: `has -min="101" outside [80.00, 100]`,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "-min=80", "-min=101")
			},
		},
		{
			name:       "covercheck missing -profile flag",
			ref:        syntheticV100RefDate,
			wantSubstr: "must set -profile",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "  -profile=/tmp/core-coverage.out \\\n", "")
			},
		},
		{
			name:       "covercheck drops core package from positional args",
			ref:        syntheticV100RefDate,
			wantSubstr: `missing positional core package "./internal/protoenc"`,
			mutate: func(s string) string {
				return strings.Replace(
					s,
					"./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n```",
					"./internal/redact ./internal/schema ./internal/transform\n```",
					1,
				)
			},
		},
		{
			name:       "unexpected package row in coverage table",
			ref:        syntheticV100RefDate,
			wantSubstr: `coverage table contains unexpected package "./internal/extra"`,
			mutate: func(s string) string {
				return s + "\n| `./internal/extra` | `90.00%` | `90 / 100` | `ok` |\n"
			},
		},
		{
			name:       "missing core package from coverage table",
			ref:        syntheticV100RefDate,
			wantSubstr: `missing canonical core package "./internal/protoenc"`,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "| `./internal/protoenc` | `84.42%` | `645 / 764` | `ok` |", "")
			},
		},
		{
			name:       "coverage row hidden in HTML comment",
			ref:        syntheticV100RefDate,
			wantSubstr: `missing canonical core package "./internal/protoenc"`,
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"| `./internal/protoenc` | `84.42%` | `645 / 764` | `ok` |",
					"<!-- | `./internal/protoenc` | `84.42%` | `645 / 764` | `ok` | -->",
				)
			},
		},
		{
			name:       "core package below 80% floor",
			ref:        syntheticV100RefDate,
			wantSubstr: "below 80.00% floor",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "`84.42%` | `645 / 764`", "`79.99%` | `611 / 764`")
			},
		},
		{
			name:       "coverage percentage math mismatch (1 / 3,706)",
			ref:        syntheticV100RefDate,
			wantSubstr: "disagrees with 1 / 3706",
			mutate:     func(s string) string { return strings.ReplaceAll(s, "`3,363 / 3,706`", "`1 / 3,706`") },
		},
		{
			name:       "bad aggregate percentage (71.00%)",
			ref:        syntheticV100RefDate,
			wantSubstr: "Aggregate coverage 71.00%, below 80.00% floor",
			mutate:     func(s string) string { return strings.ReplaceAll(s, "**`91.05%`**", "**`71.00%`**") },
		},
		{
			name:       "duplicate shadowed core package row",
			ref:        syntheticV100RefDate,
			wantSubstr: `duplicates package "./internal/protoenc"`,
			mutate: func(s string) string {
				return s + "\n| `./internal/protoenc` | `84.42%` | `645 / 764` | `ok` |\n"
			},
		},
		{
			name:       "missing metrics row in Suite A primary n=5 table despite exploratory sweep",
			ref:        syntheticV100RefDate,
			wantSubstr: `primary table in "### 3.1 Suite A" is missing bqfake row for signal "metrics"`,
			mutate: func(s string) string {
				return strings.Replace(s, "| `metrics` | 1 |", "| `other` | 1 |", 1)
			},
		},
		{
			name:       "entire Suite A primary n=5 table deleted leaving exploratory sweep intact",
			ref:        syntheticV100RefDate,
			wantSubstr: `missing primary Markdown table under section "### 3.1 Suite A"`,
			mutate: func(s string) string {
				primary := strings.Join([]string{
					"| Signal (`pool=4`, `n=5`) | Rows/s |",
					"| --- | ---: |",
					"| `traces` | 1 |",
					"| `logs` | 1 |",
					"| `metrics` | 1 |",
				}, "\n")
				return strings.Replace(s, primary, "", 1)
			},
		},
		{
			name:       "Suite A primary table replaced with non-n=5 header",
			ref:        syntheticV100RefDate,
			wantSubstr: `primary table in "### 3.1 Suite A" must be the n=5 median table`,
			mutate: func(s string) string {
				return strings.Replace(s, "| Signal (`pool=4`, `n=5`) | Rows/s |", "| Signal | Pool | Rows/s |", 1)
			},
		},
		{
			name:       "missing offline vs live caveat",
			ref:        syntheticV100RefDate,
			wantSubstr: "explicit caveat in visible prose",
			mutate:     func(s string) string { return strings.ReplaceAll(s, "do not measure live BigQuery", "compare") },
		},
		{
			name:       "leaks private hostname",
			ref:        syntheticV100RefDate,
			wantSubstr: "leaks private/corporate hostname",
			mutate:     func(s string) string { return s + "\nhost: bench-1.internal\n" },
		},
		{
			name:       "leaks local home path",
			ref:        syntheticV100RefDate,
			wantSubstr: "leaks local linux home path",
			mutate:     func(s string) string { return s + "\npath: /home/engineer/tmp\n" },
		},
	}
	for _, tc := range v100Mutants {
		t.Run("v100/"+tc.name, func(t *testing.T) {
			mutated := tc.mutate(validV100Doc)
			if tc.ref.Equal(syntheticV100RefDate) && mutated == validV100Doc {
				t.Fatalf("v100BenchmarkDocProblems mutant %q did not change fixture", tc.name)
			}
			_, probs := v100BenchmarkDocProblems(mutated, tc.ref, v100MeasuredCoreCoveragePackages)
			if !hasProblemContaining(probs, tc.wantSubstr) {
				t.Fatalf("v100BenchmarkDocProblems mutant %q: got %v, want substring %q", tc.name, probs, tc.wantSubstr)
			}
		})
	}
	t.Run("v100/quoted_coverprofile_and_profile_paths_match", func(t *testing.T) {
		quoted := strings.Replace(validV100Doc, "-coverprofile=/tmp/core-coverage.out", `-coverprofile="/tmp/core-coverage.out"`, 1)
		quoted = strings.Replace(quoted, "-profile=/tmp/core-coverage.out", `-profile="/tmp/core-coverage.out"`, 1)
		if quoted == validV100Doc {
			t.Fatal("quoted profile test fixture did not change")
		}
		if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, quoted, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
			t.Fatalf("expected shell-quoted -coverprofile and -profile paths to match, got: %v", probs)
		}
	})
	t.Run("v100/producer_flags_before_packages_and_positive_count_pass", func(t *testing.T) {
		withFlags := strings.Replace(validV100Doc, "go test -race -cover -count=1", "go test -race -cover -v -count=5", 1)
		if withFlags == validV100Doc {
			t.Fatal("producer flags fixture did not change")
		}
		if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, withFlags, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
			t.Fatalf("expected flags before package list and -count=5 to pass, got: %v", probs)
		}
	})
	t.Run("v100/producer_buildvcs_and_two_word_value_flags_pass", func(t *testing.T) {
		withBuildVCS := strings.Replace(
			validV100Doc,
			"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out",
			"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out -buildvcs",
			1,
		)
		if withBuildVCS == validV100Doc {
			t.Fatal("buildvcs fixture did not change")
		}
		if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, withBuildVCS, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
			t.Fatalf("expected bare -buildvcs before package list to pass, got: %v", probs)
		}
		twoWordFlags := strings.Replace(
			validV100Doc,
			"-timeout=25m -coverprofile=/tmp/core-coverage.out",
			"-timeout 25m -coverprofile /tmp/core-coverage.out",
			1,
		)
		if twoWordFlags == validV100Doc {
			t.Fatal("two-word value flags fixture did not change")
		}
		if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, twoWordFlags, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
			t.Fatalf("expected two-word pre-package value flags to pass, got: %v", probs)
		}
	})
	t.Run("v100/malformed_coverprofile_producer_flagged_even_with_valid_producer", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			extraCmd string
			want     string
		}{
			{
				name:     "dangling_run_flag_after_packages",
				extraCmd: "go test -race -coverprofile=/tmp/extra-coverage.out . -run",
				want:     `flag "-run" is missing a value`,
			},
			{
				name:     "dangling_coverprofile_flag",
				extraCmd: "go test -race . -coverprofile",
				want:     `flag "-coverprofile" is missing a value`,
			},
			{
				name:     "dangling_test_prefixed_run_flag",
				extraCmd: "go test -race -coverprofile=/tmp/extra-coverage.out . -test.run",
				want:     `flag "-test.run" is missing a value`,
			},
			{
				name:     "triple_dash_flag_before_coverprofile",
				extraCmd: "go test -race ---bad -coverprofile=/tmp/extra-coverage.out .",
				want:     `invalid flag syntax "---bad"`,
			},
			{
				name:     "triple_dash_flag_before_packages_then_coverprofile",
				extraCmd: "go test -race ---bad . ./internal/... -coverprofile=/tmp/extra-coverage.out",
				want:     `invalid flag syntax "---bad"`,
			},
			{
				name:     "triple_dash_eq_flag_before_package_then_coverprofile",
				extraCmd: "go test -race ---count=1 ./internal/schema -coverprofile=/tmp/extra-coverage.out",
				want:     `invalid flag syntax "---count=1"`,
			},
			{
				name:     "triple_dash_flag_after_package_then_packages_and_coverprofile",
				extraCmd: "go test -race ./internal/schema ---bad foo bar -coverprofile=/tmp/extra-coverage.out",
				want:     `invalid flag syntax "---bad"`,
			},
			{
				name:     "triple_dash_coverprofile_token",
				extraCmd: "go test -race ---coverprofile=/tmp/extra-coverage.out .",
				want:     `invalid flag syntax "---coverprofile=/tmp/extra-coverage.out"`,
			},
			{
				name:     "triple_dash_coverprofile_after_post_package_flag",
				extraCmd: "go test -race ./internal/schema -v ---coverprofile=/tmp/extra-coverage.out",
				want:     `invalid flag syntax "---coverprofile=/tmp/extra-coverage.out"`,
			},
			{
				name:     "triple_dash_test_coverprofile_after_post_package_flag",
				extraCmd: "go test -race ./internal/schema -v ---test.coverprofile=/tmp/extra-coverage.out",
				want:     `invalid flag syntax "---test.coverprofile=/tmp/extra-coverage.out"`,
			},
			{
				name:     "triple_dash_flag_before_test_coverprofile",
				extraCmd: "go test -race ---bad -test.coverprofile=/tmp/extra-coverage.out .",
				want:     `invalid flag syntax "---bad"`,
			},
			{
				name:     "triple_dash_flag_before_double_dash_test_coverprofile",
				extraCmd: "go test -race ---bad --test.coverprofile=/tmp/extra-coverage.out .",
				want:     `invalid flag syntax "---bad"`,
			},
			{
				name:     "triple_dash_flag_before_eq_value_flag_then_coverprofile",
				extraCmd: "go test -race ---bad -run=-coverprofile -coverprofile=/tmp/extra-coverage.out .",
				want:     `invalid flag syntax "---bad"`,
			},
			{
				name:     "triple_dash_flag_before_space_coverprofile",
				extraCmd: "go test -race ---bad -coverprofile /tmp/extra-coverage.out .",
				want:     `invalid flag syntax "---bad"`,
			},
			{
				name:     "triple_dash_flag_before_space_run_then_coverprofile",
				extraCmd: "go test -race ---bad -run x -coverprofile=/tmp/extra-coverage.out .",
				want:     `invalid flag syntax "---bad"`,
			},
			{
				name:     "triple_dash_flag_before_buildvcs_then_coverprofile",
				extraCmd: "go test -race ---bad -buildvcs -coverprofile=/tmp/extra-coverage.out .",
				want:     `invalid flag syntax "---bad"`,
			},
			{
				name:     "triple_dash_flag_before_run_consuming_double_dash_then_coverprofile",
				extraCmd: "go test -race ---bad -run -- -coverprofile=/tmp/extra-coverage.out .",
				want:     `invalid flag syntax "---bad"`,
			},
			{
				name:     "dangling_timeout_flag_followed_by_inline_comment",
				extraCmd: "go test -race -coverprofile=/tmp/extra-coverage.out . -timeout # comment",
				want:     `flag "-timeout" is missing a value`,
			},
			{
				name:     "dangling_run_flag_followed_by_inline_comment",
				extraCmd: "go test -race -coverprofile=/tmp/extra-coverage.out . -run # comment",
				want:     `flag "-run" is missing a value`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				doc := validV100Doc + "\n```bash\n" + tc.extraCmd + "\n```\n"
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "has invalid coverage producer command") || !hasProblemContaining(probs, tc.want) {
					t.Fatalf("expected malformed coverage producer %q to be reported with %q, got: %v", tc.extraCmd, tc.want, probs)
				}
			})
		}
		// Unrelated malformed go test commands that only mention -coverprofile as
		// another flag's value, after a flag terminator, or inside an inline shell
		// comment must not trigger coverage producer errors.
		for _, tc := range []struct {
			name     string
			extraCmd string
		}{
			{
				name:     "eq_value_flag_mentioning_coverprofile",
				extraCmd: "go test -race -run=-coverprofile -timeout",
			},
			{
				name:     "space_value_flag_mentioning_coverprofile",
				extraCmd: "go test -race -run -coverprofile -timeout",
			},
			{
				name:     "inline_comment_mentioning_coverprofile_after_dangling_flag",
				extraCmd: "go test -race -timeout # -coverprofile=/tmp/extra-coverage.out",
			},
			{
				name:     "inline_comment_mentioning_coverprofile_after_triple_dash",
				extraCmd: "go test -race ---bad # -coverprofile=/tmp/extra-coverage.out",
			},
			{
				name:     "triple_dash_lookahead_stops_at_double_dash",
				extraCmd: "go test -race ---bad -- -coverprofile=/tmp/extra-coverage.out",
			},
			{
				name:     "triple_dash_lookahead_stops_at_single_dash_args",
				extraCmd: "go test -race ---bad -args -coverprofile=/tmp/extra-coverage.out",
			},
			{
				name:     "triple_dash_lookahead_stops_at_double_dash_args",
				extraCmd: "go test -race ---bad --args -coverprofile=/tmp/extra-coverage.out",
			},
			{
				name:     "triple_dash_lookahead_skips_run_value",
				extraCmd: "go test -race ---bad -run -coverprofile .",
			},
			{
				name:     "triple_dash_lookahead_skips_tags_value",
				extraCmd: "go test -race ---bad --tags -coverprofile .",
			},
			{
				name:     "triple_dash_lookahead_skips_test_run_value",
				extraCmd: "go test -race ---bad -test.run -coverprofile .",
			},
			{
				name:     "triple_dash_lookahead_ignores_non_flag_coverprofile_word",
				extraCmd: "go test -race ---bad coverprofile .",
			},
			{
				name:     "triple_dash_after_post_package_flag_stops_lookahead",
				extraCmd: "go test -race ./internal/schema -v ---bad -coverprofile=/tmp/not-a-flag.out",
			},
			{
				name:     "dash_eq_after_post_package_flag_stops_lookahead",
				extraCmd: "go test -race ./internal/schema -v -=bad -coverprofile=/tmp/not-a-flag.out",
			},
			{
				name:     "double_dash_eq_after_post_package_flag_stops_lookahead",
				extraCmd: "go test -race ./internal/schema -v --=bad -coverprofile=/tmp/not-a-flag.out",
			},
		} {
			t.Run("unrelated_"+tc.name, func(t *testing.T) {
				doc := validV100Doc + "\n```bash\n" + tc.extraCmd + "\n```\n"
				if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
					t.Fatalf("expected unrelated go test command %q without -coverprofile flag to be ignored, got: %v", tc.extraCmd, probs)
				}
			})
		}
		for _, tc := range []struct {
			name string
			doc  string
			want string
		}{
			{
				name: "single_line_dash_eq_before_packages_and_coverprofile",
				doc:  validV100Doc + "\n```bash\ngo test -race -=bad . ./internal/... -coverprofile=/tmp/extra-coverage.out\n```\n",
				want: `package argument "-=bad" must be "." or start with "./"`,
			},
			{
				name: "single_line_double_dash_eq_before_packages_and_coverprofile",
				doc:  validV100Doc + "\n```bash\ngo test -race --=bad . ./internal/... -coverprofile=/tmp/extra-coverage.out\n```\n",
				want: `package argument "--=bad" must be "." or start with "./"`,
			},
			{
				name: "primary_producer_trailing_dash_eq_package_argument",
				doc: mustReplace(
					t,
					validV100Doc,
					"./internal/transform\n\ngo run",
					"./internal/transform -=bad\n\ngo run",
					1,
				),
				want: `package argument "-=bad" must be "." or start with "./"`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, tc.doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, tc.want) {
					t.Fatalf("expected %s to report %q, got: %v", tc.name, tc.want, probs)
				}
			})
		}
	})
	t.Run("v100/producer_inline_shell_comments", func(t *testing.T) {
		t.Run("trailing_inline_comment_on_valid_producer_passes", func(t *testing.T) {
			withComment := mustReplace(
				t,
				validV100Doc,
				"./internal/transform\n\ngo run",
				"./internal/transform # run core coverage\n\ngo run",
				1,
			)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, withComment, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected valid producer with trailing inline shell comment to pass, got: %v", probs)
			}
		})
		t.Run("inline_comment_mentioning_coverprofile_is_not_a_producer", func(t *testing.T) {
			doc := validV100Doc + "\n```bash\ngo test -race . # -coverprofile=/tmp/ignored.out\n```\n"
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected inline comment mentioning -coverprofile not to register a coverage producer, got: %v", probs)
			}
		})
		t.Run("quoted_hash_in_run_flag_preserved", func(t *testing.T) {
			for _, tc := range []struct {
				name string
				flag string
			}{
				{name: "double_quoted", flag: `-run="foo # bar"`},
				{name: "single_quoted", flag: `-run='foo # bar'`},
			} {
				t.Run(tc.name, func(t *testing.T) {
					doc := mustReplace(
						t,
						validV100Doc,
						"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out",
						"go test -race -cover "+tc.flag+" -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out",
						1,
					)
					probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
					if !hasProblemContaining(probs, "coverage producer command #1 must run unfiltered tests") {
						t.Fatalf("expected quoted # in %s not to truncate -coverprofile or mask -run, got: %v", tc.flag, probs)
					}
					parsed := parseBenchmarkGoTestInvocation("go test -race " + tc.flag + " -coverprofile=/tmp/c.out .")
					if !parsed.ok || parsed.err != nil || !parsed.inv.hasRun || parsed.inv.coverProfile != "/tmp/c.out" {
						t.Fatalf("parseBenchmarkGoTestInvocation(%s) = (ok=%v, err=%v, hasRun=%v, coverProfile=%q), want (true, nil, true, /tmp/c.out)", tc.flag, parsed.ok, parsed.err, parsed.inv.hasRun, parsed.inv.coverProfile)
					}
				})
			}
		})
		t.Run("quoted_hash_in_coverprofile_path_preserved", func(t *testing.T) {
			quoted := mustReplace(t, validV100Doc, "-coverprofile=/tmp/core-coverage.out", `-coverprofile="/tmp/core # 1.out"`, 1)
			quoted = mustReplace(t, quoted, "-profile=/tmp/core-coverage.out", `-profile="/tmp/core # 1.out"`, 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, quoted, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected quoted # in -coverprofile and -profile path to be preserved and match, got: %v", probs)
			}
		})
		t.Run("mid_word_and_escaped_hash_preserved", func(t *testing.T) {
			midWord := mustReplace(t, validV100Doc, "-coverprofile=/tmp/core-coverage.out", "-coverprofile=/tmp/core#1.out", 1)
			midWord = mustReplace(t, midWord, "-profile=/tmp/core-coverage.out", "-profile=/tmp/core#1.out", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, midWord, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected mid-word # in -coverprofile and -profile path to be preserved and match, got: %v", probs)
			}
			parsedMid := parseBenchmarkGoTestInvocation("go test -race -coverprofile=/tmp/core#1.out .")
			if !parsedMid.ok || parsedMid.err != nil || parsedMid.inv.coverProfile != "/tmp/core#1.out" {
				t.Fatalf("parseBenchmarkGoTestInvocation(mid-word #) = (ok=%v, err=%v, coverProfile=%q), want (true, nil, /tmp/core#1.out)", parsedMid.ok, parsedMid.err, parsedMid.inv.coverProfile)
			}

			escapedHash := mustReplace(t, validV100Doc, "-coverprofile=/tmp/core-coverage.out", `-coverprofile \#core.out`, 1)
			escapedHash = mustReplace(t, escapedHash, "-profile=/tmp/core-coverage.out", `-profile=\#core.out`, 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, escapedHash, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected escaped \\# in -coverprofile and -profile path to be preserved and match, got: %v", probs)
			}
			parsedEsc := parseBenchmarkGoTestInvocation(`go test -race -coverprofile \#core.out .`)
			if !parsedEsc.ok || parsedEsc.err != nil || parsedEsc.inv.coverProfile != "#core.out" {
				t.Fatalf("parseBenchmarkGoTestInvocation(escaped #) = (ok=%v, err=%v, coverProfile=%q), want (true, nil, #core.out)", parsedEsc.ok, parsedEsc.err, parsedEsc.inv.coverProfile)
			}
		})
		t.Run("trailing_inline_comment_on_covercheck_command_passes", func(t *testing.T) {
			withComment := mustReplace(
				t,
				validV100Doc,
				"./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n```",
				"./internal/protoenc ./internal/redact ./internal/schema ./internal/transform # enforce 80% floor\n```",
				1,
			)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, withComment, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected covercheck command with trailing inline shell comment to pass, got: %v", probs)
			}
		})
		t.Run("comment_ending_in_backslash_does_not_swallow_next_command", func(t *testing.T) {
			t.Run("unraced_producer_after_comment_backslash", func(t *testing.T) {
				doc := validV100Doc + "\n```bash\ngo test -race . # note \\\ngo test -coverprofile=/tmp/extra-coverage.out ./internal/x\n```\n"
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "coverage producer command #2 must pass -race") {
					t.Fatalf("expected producer after `# note \\` comment not to be swallowed, got: %v", probs)
				}
			})
			t.Run("filtered_producer_after_core_producer_comment_backslash", func(t *testing.T) {
				doc := mustReplace(
					t,
					validV100Doc,
					"./internal/transform\n\ngo run",
					"./internal/transform # core coverage \\\ngo test -race -coverprofile=/tmp/core-coverage.out -run=TestOnly .\n\ngo run",
					1,
				)
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "coverage producer command #2 must run unfiltered tests") {
					t.Fatalf("expected filtered producer after `# core coverage \\` not to be swallowed, got: %v", probs)
				}
			})
			t.Run("malformed_producer_after_core_producer_comment_backslash", func(t *testing.T) {
				doc := mustReplace(
					t,
					validV100Doc,
					"./internal/transform\n\ngo run",
					"./internal/transform # core coverage \\\ngo test -race ---bad -coverprofile=/tmp/extra-coverage.out .\n\ngo run",
					1,
				)
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "has invalid coverage producer command") || !hasProblemContaining(probs, `invalid flag syntax "---bad"`) {
					t.Fatalf("expected malformed producer after `# core coverage \\` not to be swallowed, got: %v", probs)
				}
			})
		})
		t.Run("backslash_before_inline_comment_or_even_backslashes_does_not_continue", func(t *testing.T) {
			t.Run("producer_backslash_spaces_before_comment", func(t *testing.T) {
				doc := mustReplace(
					t,
					validV100Doc,
					"-coverprofile=/tmp/core-coverage.out \\",
					"-coverprofile=/tmp/core-coverage.out \\  # core packages",
					1,
				)
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, `coverage producer command #1 does not cover required core package "."`) {
					t.Fatalf("expected backslash followed by spaces and inline comment not to continue producer line, got: %v", probs)
				}
			})
			t.Run("producer_backslash_tabs_before_comment", func(t *testing.T) {
				doc := mustReplace(
					t,
					validV100Doc,
					"-coverprofile=/tmp/core-coverage.out \\",
					"-coverprofile=/tmp/core-coverage.out \\\t\t# core packages",
					1,
				)
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, `coverage producer command #1 does not cover required core package "."`) {
					t.Fatalf("expected backslash followed by tabs and inline comment not to continue producer line, got: %v", probs)
				}
			})
			t.Run("covercheck_backslash_spaces_before_comment", func(t *testing.T) {
				doc := mustReplace(
					t,
					validV100Doc,
					"  -profile=/tmp/core-coverage.out \\",
					"  -profile=/tmp/core-coverage.out \\  # from producer",
					1,
				)
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "covercheck command #1 must set -min") {
					t.Fatalf("expected backslash followed by spaces and inline comment not to continue covercheck line, got: %v", probs)
				}
			})
			t.Run("even_trailing_backslashes_with_comment", func(t *testing.T) {
				doc := validV100Doc + "\n```bash\ngo test -race -coverprofile=/tmp/extra-coverage.out . ./internal/... -ldflags=-X\\\\ # note\ngo test -coverprofile=/tmp/extra2.out ./internal/x\n```\n"
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "coverage producer command #3 must pass -race") {
					t.Fatalf("expected even trailing backslashes with inline comment not to continue onto next producer, got: %v", probs)
				}
			})
			t.Run("even_trailing_backslashes_without_comment", func(t *testing.T) {
				doc := validV100Doc + "\n```bash\ngo test -race -coverprofile=/tmp/extra-coverage.out . ./internal/... -ldflags=-X\\\\\ngo test -coverprofile=/tmp/extra2.out ./internal/x\n```\n"
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "coverage producer command #3 must pass -race") {
					t.Fatalf("expected even trailing backslashes without comment not to continue onto next producer, got: %v", probs)
				}
			})
			t.Run("comment_only_line_ends_continuation", func(t *testing.T) {
				doc := validV100Doc + "\n```bash\ngo test -coverprofile=/tmp/extra-coverage.out ./internal/x \\\n# comment\n  -race\n```\n"
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "coverage producer command #2 must pass -race") {
					t.Fatalf("expected comment-only line to terminate continuation before -race, got: %v", probs)
				}
			})
			t.Run("blank_line_ends_continuation", func(t *testing.T) {
				doc := validV100Doc + "\n```bash\ngo test -coverprofile=/tmp/extra-coverage.out ./internal/x \\\n\n  -race\n```\n"
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "coverage producer command #2 must pass -race") {
					t.Fatalf("expected blank line to terminate continuation before -race, got: %v", probs)
				}
			})
			t.Run("legitimate_continuation_joins_next_line", func(t *testing.T) {
				doc := validV100Doc + "\n```bash\ngo test -coverprofile=/tmp/extra-coverage.out . ./internal/... \\\n  -race\n```\n"
				if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
					t.Fatalf("expected legitimate trailing-backslash continuation to join -race on next line, got: %v", probs)
				}
			})
			t.Run("producer_backslash_trailing_spaces_no_continuation", func(t *testing.T) {
				doc := mustReplace(
					t,
					validV100Doc,
					"-coverprofile=/tmp/core-coverage.out \\",
					"-coverprofile=/tmp/core-coverage.out \\   ",
					1,
				)
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "coverage producer command #1 has trailing whitespace after a continuation backslash") ||
					!hasProblemContaining(probs, `coverage producer command #1 package argument " " must be "." or start with "./"`) ||
					!hasProblemContaining(probs, `coverage producer command #1 does not cover required core package "."`) {
					t.Fatalf("expected backslash followed by trailing spaces to report trailing whitespace after continuation backslash and preserve escaped space arg, got: %v", probs)
				}
			})
			t.Run("producer_backslash_trailing_tab_no_continuation", func(t *testing.T) {
				doc := mustReplace(
					t,
					validV100Doc,
					"-coverprofile=/tmp/core-coverage.out \\",
					"-coverprofile=/tmp/core-coverage.out \\\t",
					1,
				)
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "coverage producer command #1 has trailing whitespace after a continuation backslash") ||
					!hasProblemContaining(probs, `coverage producer command #1 package argument "\t" must be "." or start with "./"`) ||
					!hasProblemContaining(probs, `coverage producer command #1 does not cover required core package "."`) {
					t.Fatalf("expected backslash followed by trailing tab to report trailing whitespace after continuation backslash and preserve escaped tab arg, got: %v", probs)
				}
			})
			t.Run("covercheck_backslash_trailing_spaces_no_continuation", func(t *testing.T) {
				doc := mustReplace(
					t,
					validV100Doc,
					"  -profile=/tmp/core-coverage.out \\",
					"  -profile=/tmp/core-coverage.out \\  ",
					1,
				)
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "covercheck command #1 has trailing whitespace after a continuation backslash") ||
					!hasProblemContaining(probs, "covercheck command #1 must set -min") ||
					!hasProblemContaining(probs, `covercheck command #1 package argument " " must be "." or a clean "./"-prefixed path`) {
					t.Fatalf("expected backslash followed by trailing spaces to report trailing whitespace after continuation backslash on covercheck line, got: %v", probs)
				}
			})
			t.Run("covercheck_attached_backslash_space_after_path_reports_trailing_whitespace", func(t *testing.T) {
				doc := mustReplace(
					t,
					validV100Doc,
					"go run ./tools/internal/covercheck \\",
					"go run ./tools/internal/covercheck\\  ",
					1,
				)
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "covercheck command #1 has trailing whitespace after a continuation backslash") ||
					!hasProblemContaining(probs, "covercheck command #1 has unexpected prefix") {
					t.Fatalf("expected attached backslash+space directly after covercheck path to report trailing whitespace before prefix short-circuit, got: %v", probs)
				}
			})
			t.Run("standalone_trailing_backslash_whitespace_at_end_of_fence", func(t *testing.T) {
				doc := "```bash\ngo test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out . ./internal/... \\  \n```\n\n```bash\ngo run ./tools/internal/covercheck -profile=/tmp/core-coverage.out -min=80 " + strings.Join(v100MeasuredCoreCoveragePackages, " ") + "\n```\n"
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, "coverage producer command #1 has trailing whitespace after a continuation backslash") ||
					!hasProblemContaining(probs, `coverage producer command #1 package argument " " must be "." or start with "./"`) {
					t.Fatalf("expected standalone trailing backslash+space with nothing after it to report trailing whitespace after continuation backslash, got: %v", probs)
				}
			})
			t.Run("second_producer_broken_continuation_before_coverprofile", func(t *testing.T) {
				t.Run("flags_orphaned_coverprofile_after_trailing_space_backslash", func(t *testing.T) {
					doc := validV100Doc + "\n```bash\ngo test -race -count=1 \\   \n  -coverprofile=/tmp/extra-coverage.out \\\n  . ./internal/...\n```\n"
					probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
					if !hasProblemContaining(probs, "has trailing whitespace after a continuation backslash before -coverprofile") {
						t.Fatalf("expected second go test with trailing whitespace after backslash before -coverprofile to be reported, got: %v", probs)
					}
				})
				t.Run("flags_orphaned_coverprofile_after_intermediate_flag_line", func(t *testing.T) {
					doc := validV100Doc + "\n```bash\ngo test -count=1 \\ \n  -race \\\n  -test.coverprofile=/tmp/extra-coverage.out .\n```\n"
					probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
					if !hasProblemContaining(probs, "has trailing whitespace after a continuation backslash before -coverprofile") {
						t.Fatalf("expected second go test with trailing whitespace before multi-line -test.coverprofile continuation to be reported, got: %v", probs)
					}
				})
				t.Run("flags_broken_continuation_between_coverprofile_flag_and_value", func(t *testing.T) {
					doc := validV100Doc + "\n```bash\ngo test -race -coverprofile \\  \n  /tmp/extra-coverage.out .\n```\n"
					probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
					if !hasProblemContaining(probs, "has trailing whitespace after a continuation backslash between -coverprofile and its value") ||
						hasProblemContaining(probs, "before -coverprofile") {
						t.Fatalf("expected broken continuation between -coverprofile and its value to report accurate split-flag wording, got: %v", probs)
					}
				})
				t.Run("flags_broken_continuation_after_explicitly_empty_coverprofile_equals", func(t *testing.T) {
					cases := []struct {
						name  string
						fence string
					}{
						{
							name:  "separate_trailing_backslash_after_equals",
							fence: "go test -race -coverprofile= \\  \n  /tmp/extra-coverage.out .",
						},
						{
							name:  "attached_trailing_backslash_after_equals_pins_not_hasEq",
							fence: "go test -race -coverprofile=\\  \n  /tmp/extra-coverage.out .",
						},
						{
							name:  "separate_empty_quoted_value_before_trailing_backslash_pins_last_arg",
							fence: "go test -race -coverprofile \"\" \\  \n  /tmp/extra-coverage.out .",
						},
					}
					for _, tc := range cases {
						t.Run(tc.name, func(t *testing.T) {
							doc := validV100Doc + "\n```bash\n" + tc.fence + "\n```\n"
							probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
							if !hasProblemContaining(probs, "has trailing whitespace after a continuation backslash (trailing spaces/tabs") ||
								hasProblemContaining(probs, "between -coverprofile and its value") ||
								hasProblemContaining(probs, "before -coverprofile") {
								t.Fatalf("expected %s not to misreport split-flag wording, got: %v", tc.name, probs)
							}
						})
					}
				})
				t.Run("flags_malformed_second_producer_broken_before_coverprofile", func(t *testing.T) {
					doc := validV100Doc + "\n```bash\ngo test -race ---bad \\  \n  -coverprofile=/tmp/extra-coverage.out .\n```\n"
					probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
					if !hasProblemContaining(probs, "has trailing whitespace after a continuation backslash before -coverprofile") {
						t.Fatalf("expected malformed second go test broken before -coverprofile to be reported, got: %v", probs)
					}
				})
				t.Run("flags_malformed_producer_already_having_coverprofile_and_trailing_backslash_space", func(t *testing.T) {
					doc := validV100Doc + "\n```bash\ngo test -race ---bad -coverprofile=/tmp/extra-coverage.out \\  \n  . ./internal/...\n```\n"
					probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
					if !hasProblemContaining(probs, "has invalid coverage producer command") ||
						!hasProblemContaining(probs, `invalid flag syntax "---bad"`) ||
						!hasProblemContaining(probs, "has trailing whitespace after a continuation backslash (trailing spaces/tabs") {
						t.Fatalf("expected malformed producer already having -coverprofile and trailing backslash+space to report both invalid syntax and trailing whitespace, got: %v", probs)
					}
				})
				t.Run("flags_orphaned_coverprofile_after_two_broken_lines", func(t *testing.T) {
					doc := validV100Doc + "\n```bash\ngo test -race \\  \n  -count=1 \\  \n  -coverprofile=/tmp/extra-coverage.out .\n```\n"
					probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
					if !hasProblemContaining(probs, "has trailing whitespace after a continuation backslash before -coverprofile") {
						t.Fatalf("expected second go test with two consecutive broken backslash-space lines before -coverprofile to be reported, got: %v", probs)
					}
				})
				t.Run("ignores_unrelated_non_producer_before_separate_go_test", func(t *testing.T) {
					doc := validV100Doc + "\n```bash\ngo test -race ./internal/schema \\  \ngo test -race -coverprofile=/tmp/extra-coverage.out . ./internal/...\n```\n"
					if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
						t.Fatalf("expected unrelated go test without orphaned -coverprofile before separate valid producer not to trigger false positive, got: %v", probs)
					}
				})
				t.Run("ignores_unrelated_non_producer_before_env_prefixed_go_test_or_list_op", func(t *testing.T) {
					cases := []struct {
						name       string
						fence      string
						wantOrphan string
					}{
						{
							name:  "single_line_env_assignment",
							fence: "go test -race ./internal/schema \\  \nGOFLAGS=-mod=readonly go test -race -coverprofile=/tmp/extra-coverage.out . ./internal/...",
						},
						{
							name:  "multiline_env_assignment",
							fence: "go test -race ./internal/schema \\  \nCGO_ENABLED=1 \\\n  go test -race -coverprofile=/tmp/extra-coverage.out . ./internal/...",
						},
						{
							name:  "multiline_env_prefix_command",
							fence: "go test -race ./internal/schema \\  \nenv -u GOFLAGS CGO_ENABLED=1 \\\n  go test -race -coverprofile=/tmp/extra-coverage.out . ./internal/...",
						},
						{
							name:  "multiline_env_attached_chdir_flag",
							fence: "go test -race ./internal/schema \\  \nenv -C. \\\n  go test -race -coverprofile=/tmp/extra-coverage.out . ./internal/...",
						},
						{
							name:       "two_broken_lines_before_multiline_env_assignment",
							fence:      "go test -race \\  \n  ./internal/schema \\  \nCGO_ENABLED=1 \\\n  go test -race -coverprofile=/tmp/extra-coverage.out . ./internal/...",
							wantOrphan: "./internal/schema \\ ",
						},
						{
							name:  "shell_list_operator",
							fence: "go test -race ./internal/schema \\  \n&& echo -coverprofile=/tmp/not-a-producer.out",
						},
					}
					for _, tc := range cases {
						t.Run(tc.name, func(t *testing.T) {
							snippet := "\n```bash\n" + tc.fence + "\n```\n"
							cmds := extractFencedShellCommandsDetailed(snippet, "go test")
							if len(cmds) == 0 {
								t.Fatalf("expected %s to extract initial go test command", tc.name)
							}
							if cmds[0].orphanedContinuation != tc.wantOrphan {
								t.Fatalf("expected %s orphanedContinuation=%q, got %q", tc.name, tc.wantOrphan, cmds[0].orphanedContinuation)
							}
							doc := validV100Doc + snippet
							if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
								t.Fatalf("expected %s not to be attributed as an orphan of prior go test, got: %v", tc.name, probs)
							}
						})
					}
				})
				t.Run("ignores_coverprofile_token_past_go_test_arg_boundaries", func(t *testing.T) {
					cases := []struct {
						name  string
						fence string
					}{
						{
							name:  "orphan_after_double_dash",
							fence: "go test -race ./internal/schema \\  \n  -- -coverprofile=/tmp/not-a-flag.out",
						},
						{
							name:  "orphan_after_args_flag",
							fence: "go test -race ./internal/schema \\  \n  -args -coverprofile=/tmp/not-a-flag.out",
						},
						{
							name:  "orphan_as_run_flag_value",
							fence: "go test -race ./internal/schema \\  \n  -run -coverprofile .",
						},
						{
							name:  "prefix_already_closed_by_args_flag",
							fence: "go test -race ./internal/schema -args \\  \n  -coverprofile=/tmp/not-a-flag.out",
						},
						{
							name:  "prefix_dangling_run_flag_consumes_orphan_token",
							fence: "go test -race ./internal/schema -run \\  \n  -coverprofile .",
						},
						{
							name:  "prefix_positional_after_post_package_flag",
							fence: "go test -race ./internal/schema -v foo \\  \n  -coverprofile=/tmp/not-a-flag.out",
						},
						{
							name:  "orphan_positional_after_post_package_flag",
							fence: "go test -race ./internal/schema \\  \n  -v foo -coverprofile=/tmp/not-a-flag.out",
						},
						{
							name:  "orphan_triple_dash_after_post_package_flag",
							fence: "go test -race ./internal/schema -v \\  \n  ---bad -coverprofile=/tmp/not-a-flag.out",
						},
						{
							name:  "prefix_triple_dash_after_post_package_flag",
							fence: "go test -race ./internal/schema -v ---bad \\  \n  -coverprofile=/tmp/not-a-flag.out",
						},
					}
					for _, tc := range cases {
						t.Run(tc.name, func(t *testing.T) {
							doc := validV100Doc + "\n```bash\n" + tc.fence + "\n```\n"
							if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
								t.Fatalf("expected %s not to be treated as a coverage producer flag, got: %v", tc.name, probs)
							}
						})
					}
				})
				t.Run("flags_orphaned_coverprofile_before_go_test_arg_boundaries_and_after_escaped_value_flags", func(t *testing.T) {
					cases := []struct {
						name  string
						fence string
					}{
						{
							name:  "tags_value_ending_in_escaped_space_before_trailing_backslash_spaces",
							fence: "go test -race -tags foo\\ \\  \n  -coverprofile=/tmp/extra-coverage.out . ./internal/...",
						},
						{
							name:  "timeout_value_ending_in_escaped_space_before_trailing_backslash_spaces",
							fence: "go test -race -timeout 5m\\ \\  \n  -coverprofile=/tmp/extra-coverage.out . ./internal/...",
						},
						{
							name:  "tags_escaped_space_only_value_before_trailing_backslash_spaces",
							fence: "go test -race -tags \\ \\  \n  -coverprofile=/tmp/extra-coverage.out . ./internal/...",
						},
						{
							name:  "tags_escaped_backslash_run_value_before_trailing_backslash_spaces",
							fence: "go test -race -tags \\\\\\  \n  -coverprofile=/tmp/extra-coverage.out . ./internal/...",
						},
						{
							name:  "tags_empty_quoted_value_with_attached_backslash_spaces",
							fence: "go test -race -tags ''\\  \n  -coverprofile=/tmp/extra-coverage.out . ./internal/...",
						},
						{
							name:  "orphan_coverprofile_after_contiguous_package_continuation",
							fence: "go test -race ./internal/schema \\  \n  ./internal/redact -coverprofile=/tmp/extra-coverage.out",
						},
						{
							name:  "orphan_coverprofile_after_post_package_bool_flag",
							fence: "go test -race ./internal/schema -v \\  \n  -coverprofile=/tmp/extra-coverage.out",
						},
						{
							name:  "orphan_triple_dash_coverprofile_after_post_package_flag",
							fence: "go test -race ./internal/schema -v \\  \n  ---coverprofile=/tmp/extra-coverage.out",
						},
						{
							name:  "triple_dash_before_packages_then_orphan_coverprofile",
							fence: "go test -race ---bad \\  \n  . ./internal/... -coverprofile=/tmp/extra-coverage.out",
						},
						{
							name:  "orphan_triple_dash_eq_before_package_then_coverprofile",
							fence: "go test -race \\  \n  ---count=1 ./internal/schema -coverprofile=/tmp/extra-coverage.out",
						},
						{
							name:  "orphan_dash_eq_before_package_then_coverprofile",
							fence: "go test -race \\  \n  -=x ./internal/schema -coverprofile=/tmp/extra-coverage.out",
						},
						{
							name:  "orphan_double_dash_eq_before_package_then_coverprofile",
							fence: "go test -race \\  \n  --=x ./internal/schema -coverprofile=/tmp/extra-coverage.out",
						},
						{
							name:  "prefix_dash_eq_before_orphan_package_then_coverprofile",
							fence: "go test -race -=x \\  \n  ./internal/schema -coverprofile=/tmp/extra-coverage.out",
						},
						{
							name:  "orphan_value_consumed_by_prefix_unknown_flag_before_coverprofile",
							fence: "go test -race ./internal/schema -custom \\  \n  foo -coverprofile=/tmp/extra-coverage.out",
						},
						{
							name:  "tags_value_before_standalone_trailing_backslash_spaces",
							fence: "go test -race -tags foo \\  \n  -coverprofile=/tmp/extra-coverage.out . ./internal/...",
						},
						{
							name:  "orphan_coverprofile_before_double_dash",
							fence: "go test -race ./internal/schema \\  \n  -coverprofile=/tmp/extra-coverage.out -- -v",
						},
						{
							name:  "orphan_coverprofile_before_args_flag",
							fence: "go test -race ./internal/schema \\  \n  -coverprofile=/tmp/extra-coverage.out -args -v",
						},
						{
							name:  "prefix_run_equals_value_does_not_swallow_orphan_coverprofile",
							fence: "go test -race ./internal/schema -run=Foo \\  \n  -coverprofile=/tmp/extra-coverage.out .",
						},
						{
							name:  "prefix_run_separate_value_does_not_swallow_orphan_coverprofile",
							fence: "go test -race ./internal/schema -run Foo \\  \n  -coverprofile=/tmp/extra-coverage.out .",
						},
					}
					for _, tc := range cases {
						t.Run(tc.name, func(t *testing.T) {
							doc := validV100Doc + "\n```bash\n" + tc.fence + "\n```\n"
							probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
							if !hasProblemContaining(probs, "has trailing whitespace after a continuation backslash before -coverprofile") {
								t.Fatalf("expected %s to report trailing whitespace before -coverprofile, got: %v", tc.name, probs)
							}
						})
					}
				})
				t.Run("flags_attached_backslash_space_before_continuation_line", func(t *testing.T) {
					doc := mustReplace(
						t,
						validV100Doc,
						"-coverprofile=/tmp/core-coverage.out \\",
						"-coverprofile=/tmp/core-coverage.out\\  ",
						1,
					)
					probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
					if !hasProblemContaining(probs, "coverage producer command #1 has trailing whitespace after a continuation backslash") {
						t.Fatalf("expected attached backslash followed by trailing spaces before next line to report trailing whitespace after continuation backslash, got: %v", probs)
					}
				})
				t.Run("allows_single_line_escaped_trailing_space_before_blank_line", func(t *testing.T) {
					doc := mustReplace(
						t,
						validV100Doc,
						"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out \\\n  . ./internal/bigquery ./internal/clientinfo ./internal/googlehttp \\\n  ./internal/metadata ./internal/offload ./internal/otlpjson \\\n  ./internal/protoenc ./internal/redact ./internal/schema ./internal/transform",
						"go test -race -cover -count=1 -timeout=25m . ./internal/... -coverprofile=/tmp/core-coverage.out\\ ",
						1,
					)
					doc = mustReplace(t, doc, "-profile=/tmp/core-coverage.out", `-profile="/tmp/core-coverage.out "`, 1)
					if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
						t.Fatalf("expected single-line command ending with intentional escaped space before blank line to pass, got: %v", probs)
					}
				})
				t.Run("allows_single_line_escaped_trailing_space_at_end_of_fence", func(t *testing.T) {
					doc := "```bash\ngo test -race -cover -count=1 -timeout=25m . ./internal/... -coverprofile=/tmp/core-coverage.out\\ \n```\n\n```bash\ngo run ./tools/internal/covercheck -profile=\"/tmp/core-coverage.out \" -min=80 " + strings.Join(v100MeasuredCoreCoveragePackages, " ") + "\n```\n"
					if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
						t.Fatalf("expected single-line command ending with intentional escaped space at end of fence to pass, got: %v", probs)
					}
				})
			})
			t.Run("escaped_space_before_inline_comment_preserved_in_flag_value", func(t *testing.T) {
				oneLineProducer := "go test -race -cover -count=1 -timeout=25m . ./internal/... -coverprofile=/tmp/core-coverage.out\\  # trailing escaped space"
				doc := mustReplace(
					t,
					validV100Doc,
					"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out \\\n  . ./internal/bigquery ./internal/clientinfo ./internal/googlehttp \\\n  ./internal/metadata ./internal/offload ./internal/otlpjson \\\n  ./internal/protoenc ./internal/redact ./internal/schema ./internal/transform",
					oneLineProducer,
					1,
				)
				probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
				if !hasProblemContaining(probs, `-profile="/tmp/core-coverage.out" does not match go test -coverprofile (/tmp/core-coverage.out )`) {
					t.Fatalf("expected escaped space before inline comment to remain part of -coverprofile value, got: %v", probs)
				}
				matchedDoc := mustReplace(t, doc, "-profile=/tmp/core-coverage.out", `-profile="/tmp/core-coverage.out "`, 1)
				if matchedProbs := covercheckCommandProblems(v100BenchmarkDocRelPath, matchedDoc, v100MeasuredCoreCoveragePackages); len(matchedProbs) != 0 {
					t.Fatalf("expected covercheck with matching trailing-space -profile to pass, got: %v", matchedProbs)
				}
			})
			t.Run("escaped_whitespace_and_backslashes_before_inline_comment", func(t *testing.T) {
				cases := []struct {
					name        string
					fenceBody   string
					wantCmd     string
					wantProfile string
					wantPkgs    []string
				}{
					{
						name:        "escaped_tab_before_comment",
						fenceBody:   "go test -race . -coverprofile=/tmp/a\\\t # note",
						wantCmd:     "go test -race . -coverprofile=/tmp/a\\\t",
						wantProfile: "/tmp/a\t",
						wantPkgs:    []string{"."},
					},
					{
						name:        "escaped_tab_then_tab_before_comment",
						fenceBody:   "go test -race . -coverprofile=/tmp/a\\\t\t# note",
						wantCmd:     "go test -race . -coverprofile=/tmp/a\\\t",
						wantProfile: "/tmp/a\t",
						wantPkgs:    []string{"."},
					},
					{
						name:        "escaped_space_immediately_before_hash_is_not_comment",
						fenceBody:   "go test -race . -coverprofile=/tmp/a\\ #notcomment",
						wantCmd:     "go test -race . -coverprofile=/tmp/a\\ #notcomment",
						wantProfile: "/tmp/a #notcomment",
						wantPkgs:    []string{"."},
					},
					{
						name:        "even_backslashes_before_space_and_comment",
						fenceBody:   "go test -race . -coverprofile=/tmp/a\\\\  # note",
						wantCmd:     "go test -race . -coverprofile=/tmp/a\\\\",
						wantProfile: `/tmp/a\`,
						wantPkgs:    []string{"."},
					},
					{
						name:        "odd_backslashes_before_space_and_comment",
						fenceBody:   "go test -race . -coverprofile=/tmp/a\\\\\\  # note",
						wantCmd:     "go test -race . -coverprofile=/tmp/a\\\\\\ ",
						wantProfile: `/tmp/a\ `,
						wantPkgs:    []string{"."},
					},
					{
						name:        "standalone_escaped_space_before_comment",
						fenceBody:   "go test -race -coverprofile=/tmp/c.out . \\  # note",
						wantCmd:     "go test -race -coverprofile=/tmp/c.out . \\ ",
						wantProfile: "/tmp/c.out",
						wantPkgs:    []string{".", " "},
					},
					{
						name:        "escaped_space_then_separator_before_continuation",
						fenceBody:   "go test -race -coverprofile=/tmp/a\\  \\\n  .",
						wantCmd:     "go test -race -coverprofile=/tmp/a\\  .",
						wantProfile: "/tmp/a ",
						wantPkgs:    []string{"."},
					},
					{
						name:        "escaped_space_continuation_unindented_joins_same_word",
						fenceBody:   "go test -race -coverprofile=/tmp/a\\ \\\nb.out .",
						wantCmd:     "go test -race -coverprofile=/tmp/a\\ b.out .",
						wantProfile: "/tmp/a b.out",
						wantPkgs:    []string{"."},
					},
					{
						name:        "escaped_space_continuation_indented_splits_word",
						fenceBody:   "go test -race -coverprofile=/tmp/a\\ \\\n  .",
						wantCmd:     "go test -race -coverprofile=/tmp/a\\  .",
						wantProfile: "/tmp/a ",
						wantPkgs:    []string{"."},
					},
					{
						name:        "midword_continuation_unindented_joins_without_space",
						fenceBody:   "go test -race -coverprofile=/tmp/foo\\\nbar.out .",
						wantCmd:     "go test -race -coverprofile=/tmp/foobar.out .",
						wantProfile: "/tmp/foobar.out",
						wantPkgs:    []string{"."},
					},
					{
						name:        "midword_continuation_indented_splits_word",
						fenceBody:   "go test -race -coverprofile=/tmp/foo\\\n  .",
						wantCmd:     "go test -race -coverprofile=/tmp/foo .",
						wantProfile: "/tmp/foo",
						wantPkgs:    []string{"."},
					},
					{
						name:        "midword_continuation_unindented_hash_not_comment",
						fenceBody:   "go test -race -coverprofile=/tmp/foo\\\n#part .",
						wantCmd:     "go test -race -coverprofile=/tmp/foo#part .",
						wantProfile: "/tmp/foo#part",
						wantPkgs:    []string{"."},
					},
					{
						name:        "midword_continuation_empty_and_spaced_backslash_lines",
						fenceBody:   "go test -race -coverprofile=/tmp/foo\\\n\\\nbar.out\\\n \\\n.",
						wantCmd:     "go test -race -coverprofile=/tmp/foobar.out .",
						wantProfile: "/tmp/foobar.out",
						wantPkgs:    []string{"."},
					},
				}
				for _, tc := range cases {
					t.Run(tc.name, func(t *testing.T) {
						cmds := extractFencedShellCommands("```bash\n"+tc.fenceBody+"\n```\n", "go test")
						if len(cmds) != 1 || cmds[0] != tc.wantCmd {
							t.Fatalf("extractFencedShellCommands(%q) = %q, want [%q]", tc.fenceBody, cmds, tc.wantCmd)
						}
						parsed := parseBenchmarkGoTestInvocation(cmds[0])
						if !parsed.ok || parsed.err != nil || parsed.inv.coverProfile != tc.wantProfile || !slices.Equal(parsed.inv.packages, tc.wantPkgs) {
							t.Fatalf("parseBenchmarkGoTestInvocation(%q) = (ok=%v, err=%v, coverProfile=%q, pkgs=%q), want (true, nil, %q, %q)", cmds[0], parsed.ok, parsed.err, parsed.inv.coverProfile, parsed.inv.packages, tc.wantProfile, tc.wantPkgs)
						}
					})
				}
				t.Run("escaped_space_continuation_unindented_matches_covercheck_profile", func(t *testing.T) {
					doc := mustReplace(
						t,
						validV100Doc,
						"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out \\\n  . ./internal/bigquery ./internal/clientinfo ./internal/googlehttp \\\n  ./internal/metadata ./internal/offload ./internal/otlpjson \\\n  ./internal/protoenc ./internal/redact ./internal/schema ./internal/transform",
						"go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core\\ \\\ncoverage.out . ./internal/...",
						1,
					)
					doc = mustReplace(t, doc, "-profile=/tmp/core-coverage.out", `-profile="/tmp/core coverage.out"`, 1)
					if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
						t.Fatalf("expected unindented continuation after escaped space to match covercheck profile without extra space, got: %v", probs)
					}
				})
				t.Run("indented_opening_fence_strips_commonmark_indent_only", func(t *testing.T) {
					md := "  ```bash\n  go test -race -coverprofile=/tmp/foo\\\n  bar.out .\n  ```\n"
					cmds := extractFencedShellCommands(md, "go test")
					want := "go test -race -coverprofile=/tmp/foobar.out ."
					if len(cmds) != 1 || cmds[0] != want {
						t.Fatalf("extractFencedShellCommands(indented fence) = %q, want [%q]", cmds, want)
					}
				})
				t.Run("nested_container_continuations_preserve_word_separation", func(t *testing.T) {
					covercheckFence := "\n```bash\ngo run ./tools/internal/covercheck -profile=/tmp/core-coverage.out -min=80 " + strings.Join(v100MeasuredCoreCoveragePackages, " ") + "\n```\n"
					containers := []struct {
						name   string
						prefix string
						cont   string
					}{
						{name: "list_item", prefix: "- ", cont: "  "},
						{name: "blockquote", prefix: "> ", cont: "> "},
					}
					for _, ctr := range containers {
						t.Run(ctr.name+"_broken_midword_indented_flagged", func(t *testing.T) {
							doc := strings.Join([]string{
								ctr.prefix + "```bash",
								ctr.cont + "go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-\\",
								ctr.cont + "  coverage.out \\",
								ctr.cont + "  . ./internal/...",
								ctr.cont + "```",
							}, "\n") + covercheckFence
							probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages)
							if !hasProblemContaining(probs, `coverage producer command #1 package argument "coverage.out" must be "." or start with "./"`) ||
								!hasProblemContaining(probs, `-profile="/tmp/core-coverage.out" does not match go test -coverprofile (/tmp/core-)`) {
								t.Fatalf("expected nested %s fence with broken mid-word indented continuation to be flagged, got: %v", ctr.name, probs)
							}
						})
						t.Run(ctr.name+"_valid_unspaced_indented_passes", func(t *testing.T) {
							doc := strings.Join([]string{
								ctr.prefix + "```bash",
								ctr.cont + "go test -race -cover -count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out\\",
								ctr.cont + "  . ./internal/...",
								ctr.cont + "```",
							}, "\n") + covercheckFence
							if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
								t.Fatalf("expected nested %s fence with valid unspaced indented continuation to pass, got: %v", ctr.name, probs)
							}
						})
					}
				})
			})
		})
		t.Run("direct_parser_strips_inline_comment", func(t *testing.T) {
			parsed := parseBenchmarkGoTestInvocation("go test -race -coverprofile=/tmp/c.out . # -run=TestNever")
			if !parsed.ok || parsed.err != nil || parsed.inv.hasRun || parsed.inv.coverProfile != "/tmp/c.out" || len(parsed.inv.packages) != 1 || parsed.inv.packages[0] != "." {
				t.Fatalf("parseBenchmarkGoTestInvocation(inline comment) = (ok=%v, err=%v, hasRun=%v, coverProfile=%q, pkgs=%v), want (true, nil, false, /tmp/c.out, [.])", parsed.ok, parsed.err, parsed.inv.hasRun, parsed.inv.coverProfile, parsed.inv.packages)
			}
			dangling := parseBenchmarkGoTestInvocation("go test -race -coverprofile=/tmp/c.out -timeout # trailing")
			if dangling.err == nil || !dangling.sawCoverProfile {
				t.Fatalf("parseBenchmarkGoTestInvocation(dangling -timeout + comment) = (err=%v, sawCoverProfile=%v), want (non-nil, true)", dangling.err, dangling.sawCoverProfile)
			}
		})
	})
	t.Run("v100/producer_count_flag_int_semantics", func(t *testing.T) {
		t.Run("hex_0x1_passes", func(t *testing.T) {
			hexCount := mustReplace(t, validV100Doc, "go test -race -cover -count=1", "go test -race -cover -count=0x1", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, hexCount, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected hex -count=0x1 to pass like Go flag.Int, got: %v", probs)
			}
		})
		t.Run("octal_010_passes_as_8", func(t *testing.T) {
			octalCount := mustReplace(t, validV100Doc, "go test -race -cover -count=1", "go test -race -cover -count=010", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, octalCount, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected octal -count=010 to pass like Go flag.Int, got: %v", probs)
			}
			parsed := parseBenchmarkGoTestInvocation("go test -race -count=010 -coverprofile=/tmp/c.out .")
			if !parsed.ok || parsed.err != nil || !parsed.inv.countValid || parsed.inv.countVal != 8 {
				t.Fatalf("parseBenchmarkGoTestInvocation(-count=010) = (ok=%v, err=%v, valid=%v, val=%d), want (true, nil, true, 8)", parsed.ok, parsed.err, parsed.inv.countValid, parsed.inv.countVal)
			}
		})
		t.Run("repeated_valid_counts_pass", func(t *testing.T) {
			repeatedCount := mustReplace(t, validV100Doc, "go test -race -cover -count=1", "go test -race -cover -count=1 -test.count=5", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, repeatedCount, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected repeated valid -count flags to pass, got: %v", probs)
			}
			parsed := parseBenchmarkGoTestInvocation("go test -race -count=1 -test.count=5 -coverprofile=/tmp/c.out .")
			if !parsed.ok || parsed.err != nil || !parsed.inv.countValid || parsed.inv.countVal != 5 {
				t.Fatalf("parseBenchmarkGoTestInvocation(-count=1 -test.count=5) = (ok=%v, err=%v, valid=%v, val=%d), want (true, nil, true, 5)", parsed.ok, parsed.err, parsed.inv.countValid, parsed.inv.countVal)
			}
		})
		t.Run("allow_zero_then_valid_1", func(t *testing.T) {
			zeroThenOne := mustReplace(t, validV100Doc, "go test -race -cover -count=1", "go test -race -cover -count=0 -count=1", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, zeroThenOne, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected -count=0 -count=1 to pass matching go test, got: %v", probs)
			}
			parsed := parseBenchmarkGoTestInvocation("go test -race -count=0 -count=1 -coverprofile=/tmp/c.out .")
			if !parsed.ok || parsed.err != nil || !parsed.inv.hasCount || !parsed.inv.countValid || parsed.inv.countVal != 1 {
				t.Fatalf("parseBenchmarkGoTestInvocation(-count=0 -count=1) = (ok=%v, err=%v, hasCount=%v, valid=%v, val=%d), want (true, nil, true, true, 1)", parsed.ok, parsed.err, parsed.inv.hasCount, parsed.inv.countValid, parsed.inv.countVal)
			}
		})
		for _, bad := range []string{"08", "0x0", "-1"} {
			t.Run("reject_"+bad, func(t *testing.T) {
				doc := mustReplace(t, validV100Doc, "go test -race -cover -count=1", "go test -race -cover -count="+bad, 1)
				if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "coverage producer command #1 must pass a positive -count when -count is set") {
					t.Fatalf("expected -count=%s to fail like Go flag.Int positive count check, got: %v", bad, probs)
				}
			})
		}
		for _, tc := range []struct {
			name  string
			flags string
		}{
			{name: "sticky_reject_invalid_octal_then_valid_hex", flags: "-count=08 -test.count=0x1"},
			{name: "sticky_reject_negative_then_valid_1", flags: "-count=-1 -test.count=1"},
			{name: "reject_valid_1_then_zero", flags: "-count=1 -count=0"},
			{name: "sticky_reject_valid_1_then_invalid_test_count_08", flags: "-count=1 -test.count=08"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				doc := mustReplace(t, validV100Doc, "go test -race -cover -count=1", "go test -race -cover "+tc.flags, 1)
				if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "coverage producer command #1 must pass a positive -count when -count is set") {
					t.Fatalf("expected %s to fail -count check, got: %v", tc.flags, probs)
				}
				parsed := parseBenchmarkGoTestInvocation("go test -race " + tc.flags + " -coverprofile=/tmp/c.out .")
				if !parsed.ok || parsed.err != nil || !parsed.inv.hasCount || parsed.inv.countValid || parsed.inv.countVal != 0 {
					t.Fatalf("parseBenchmarkGoTestInvocation(%s) = (ok=%v, err=%v, hasCount=%v, valid=%v, val=%d), want (true, nil, true, false, 0)", tc.flags, parsed.ok, parsed.err, parsed.inv.hasCount, parsed.inv.countValid, parsed.inv.countVal)
				}
			})
		}
	})
	t.Run("v100/producer_timeout_flag_validation", func(t *testing.T) {
		t.Run("omitted_timeout_passes", func(t *testing.T) {
			noTimeout := mustReplace(t, validV100Doc, " -timeout=25m", "", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, noTimeout, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected producer without -timeout to pass, got: %v", probs)
			}
		})
		for _, val := range []string{"0", "0s", "10m"} {
			t.Run("valid_"+val+"_passes", func(t *testing.T) {
				doc := mustReplace(t, validV100Doc, "-timeout=25m", "-timeout="+val, 1)
				if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
					t.Fatalf("expected -timeout=%s to pass, got: %v", val, probs)
				}
			})
		}
		t.Run("repeated_valid_timeouts_pass", func(t *testing.T) {
			doc := mustReplace(t, validV100Doc, "-timeout=25m", "-timeout=10m -test.timeout=25m", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected repeated valid -timeout flags to pass, got: %v", probs)
			}
			parsed := parseBenchmarkGoTestInvocation("go test -race -timeout=10m -test.timeout=25m -coverprofile=/tmp/c.out .")
			if !parsed.ok || parsed.err != nil || parsed.timeoutInvalid || !parsed.inv.hasTimeout || parsed.inv.timeout != 25*time.Minute {
				t.Fatalf("parseBenchmarkGoTestInvocation(-timeout=10m -test.timeout=25m) = (ok=%v, err=%v, invalid=%v, hasTimeout=%v, timeout=%v), want (true, nil, false, true, 25m)", parsed.ok, parsed.err, parsed.timeoutInvalid, parsed.inv.hasTimeout, parsed.inv.timeout)
			}
		})
		for _, tc := range []struct {
			name  string
			flags string
		}{
			{name: "unparseable_bogus", flags: "-timeout=bogus"},
			{name: "unparseable_test_prefixed", flags: "-test.timeout=bogus"},
			{name: "missing_unit", flags: "-timeout=25"},
			{name: "negative_duration", flags: "-timeout=-1s"},
			{name: "invalid_then_valid_10m", flags: "-timeout=bogus -timeout=10m"},
			{name: "invalid_then_valid_test_prefixed_25m", flags: "-timeout=bogus -test.timeout=25m"},
			{name: "negative_then_valid_10m", flags: "-timeout=-1s -timeout=10m"},
			{name: "valid_10m_then_invalid_test_prefixed", flags: "-timeout=10m -test.timeout=bogus"},
		} {
			t.Run("reject_"+tc.name, func(t *testing.T) {
				doc := mustReplace(t, validV100Doc, "-timeout=25m", tc.flags, 1)
				if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "coverage producer command #1 must pass a valid non-negative -timeout duration when -timeout is set") {
					t.Fatalf("expected %s to fail -timeout validation, got: %v", tc.flags, probs)
				}
				parsed := parseBenchmarkGoTestInvocation("go test -race " + tc.flags + " -coverprofile=/tmp/c.out .")
				if !parsed.ok || parsed.err != nil || !parsed.timeoutInvalid || parsed.inv.hasTimeout || parsed.inv.timeout != 0 {
					t.Fatalf("parseBenchmarkGoTestInvocation(%s) = (ok=%v, err=%v, invalid=%v, hasTimeout=%v, timeout=%v), want (true, nil, true, false, 0)", tc.flags, parsed.ok, parsed.err, parsed.timeoutInvalid, parsed.inv.hasTimeout, parsed.inv.timeout)
				}
			})
		}
		t.Run("unrelated_command_with_invalid_timeout_ignored", func(t *testing.T) {
			doc := validV100Doc + "\n```bash\ngo test -race -timeout=bogus .\n```\n"
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, doc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected unrelated go test command with invalid -timeout not to fail coverage producer check, got: %v", probs)
			}
		})
	})
	t.Run("v100/producer_after_flag_without_value_and_test_prefixed_flags", func(t *testing.T) {
		t.Run("after_unknown_flag_without_value", func(t *testing.T) {
			afterUnknownVal := mustReplace(
				t,
				validV100Doc,
				"./internal/transform\n\ngo run",
				"./internal/transform -customflag customval -run=TestOnly\n\ngo run",
				1,
			)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, afterUnknownVal, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "coverage producer command #1 must run unfiltered tests") {
				t.Fatalf("expected -run after unknown value-taking flag to be caught, got: %v", probs)
			}
		})
		t.Run("after_unknown_flag_with_equals_stops_at_positional", func(t *testing.T) {
			// Contrasting guard: an unknown flag using =value does not consume the
			// following positional token, so scanning stops at extra_arg and -race
			// after extra_arg is not treated as a go test flag.
			afterUnknownEq := mustReplace(t, validV100Doc, "go test -race -cover", "go test -cover", 1)
			afterUnknownEq = mustReplace(
				t,
				afterUnknownEq,
				"./internal/transform\n\ngo run",
				"./internal/transform -customflag=customval extra_arg -race\n\ngo run",
				1,
			)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, afterUnknownEq, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "coverage producer command #1 must pass -race") {
				t.Fatalf("expected -race after -customflag=val extra_arg not to satisfy -race, got: %v", probs)
			}
		})
		t.Run("test_prefixed_run_rejected", func(t *testing.T) {
			testRun := mustReplace(t, validV100Doc, "go test -race -cover", "go test -race -cover -test.run=TestSmoke", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, testRun, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "coverage producer command #1 must run unfiltered tests") {
				t.Fatalf("expected -test.run to be caught as filtered test run, got: %v", probs)
			}
		})
		t.Run("test_prefixed_skip_rejected", func(t *testing.T) {
			testSkip := mustReplace(t, validV100Doc, "go test -race -cover", "go test -race -cover -test.skip=TestSlow", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, testSkip, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "coverage producer command #1 must run unfiltered tests") {
				t.Fatalf("expected -test.skip to be caught as filtered test run, got: %v", probs)
			}
		})
		t.Run("test_prefixed_count_and_coverprofile_pass", func(t *testing.T) {
			testProfileAndCount := mustReplace(
				t,
				validV100Doc,
				"-count=1 -timeout=25m -coverprofile=/tmp/core-coverage.out",
				"-test.count=0x1 -timeout=25m -test.coverprofile=/tmp/core-coverage.out",
				1,
			)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, testProfileAndCount, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected -test.count=0x1 and -test.coverprofile to pass, got: %v", probs)
			}
		})
		t.Run("test_prefixed_invalid_count_rejected", func(t *testing.T) {
			testBadCount := mustReplace(t, validV100Doc, "-count=1", "-test.count=08", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, testBadCount, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "coverage producer command #1 must pass a positive -count when -count is set") {
				t.Fatalf("expected -test.count=08 to fail, got: %v", probs)
			}
		})
		t.Run("test_prefixed_build_flag_not_normalized", func(t *testing.T) {
			// -race is a build flag, not a pass-to-test flag, so -test.race must not
			// normalize to -race.
			testRace := mustReplace(t, validV100Doc, "go test -race -cover", "go test -cover", 1)
			testRace = mustReplace(t, testRace, "./internal/transform\n\ngo run", "./internal/transform -test.race\n\ngo run", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, testRace, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "coverage producer command #1 must pass -race") {
				t.Fatalf("expected -test.race not to satisfy -race, got: %v", probs)
			}
		})
	})
	t.Run("v100/bare_fenced_reproduction_commands", func(t *testing.T) {
		t.Run("bare_backtick_fence_passes_and_catches_broken_producer", func(t *testing.T) {
			bareBacktick := mustReplace(t, validV100Doc, "### 5.1 Reproduction Commands\n```bash\n", "### 5.1 Reproduction Commands\n```\n", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, bareBacktick, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected bare backtick-fenced reproduction commands to pass, got: %v", probs)
			}
			brokenBareBacktick := mustReplace(t, bareBacktick, "go test -race -cover", "go test -cover", 1)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, brokenBareBacktick, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "coverage producer command #1 must pass -race") {
				t.Fatalf("expected broken producer inside bare backtick fence to fail, got: %v", probs)
			}
		})
		t.Run("bare_tilde_fence_passes", func(t *testing.T) {
			bareTilde := mustReplace(t, validV100Doc, "### 5.1 Reproduction Commands\n```bash\n", "### 5.1 Reproduction Commands\n~~~\n", 1)
			bareTilde = mustReplace(
				t,
				bareTilde,
				"./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n```",
				"./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n~~~",
				1,
			)
			if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, bareTilde, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
				t.Fatalf("expected bare tilde-fenced reproduction commands to pass, got: %v", probs)
			}
		})
	})
	t.Run("v100/non_shell_fences_ignored_for_reproduction_commands", func(t *testing.T) {
		yamlOnly := mustReplace(t, validV100Doc, "### 5.1 Reproduction Commands\n```bash\n", "### 5.1 Reproduction Commands\n```yaml\n", 1)
		yamlOnly = mustReplace(t, yamlOnly, "\ngo test -race", "\n  go test -race", 1)
		yamlOnly = mustReplace(t, yamlOnly, "\ngo run ./tools/internal/covercheck", "\n  go run ./tools/internal/covercheck", 1)
		probs := covercheckCommandProblems(v100BenchmarkDocRelPath, yamlOnly, v100MeasuredCoreCoveragePackages)
		if !hasProblemContaining(probs, "missing a fenced `go test ... -coverprofile=...` coverage producer command") {
			t.Fatalf("expected yaml fence not to satisfy coverage producer command, got: %v", probs)
		}
		if !hasProblemContaining(probs, "missing a fenced `go run ./tools/internal/covercheck ...`") {
			t.Fatalf("expected yaml fence not to satisfy covercheck command, got: %v", probs)
		}

		withIllustrativeYAML := validV100Doc + "\n```yaml\nsteps:\n  - run: |\n      go test -cover -coverprofile=/tmp/example.out ./...\n```\n"
		if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, withIllustrativeYAML, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
			t.Fatalf("expected illustrative yaml fence with go test snippet not to trigger producer failure, got: %v", probs)
		}
	})
	t.Run("v100/tilde_fenced_reproduction_commands", func(t *testing.T) {
		tildeDoc := mustReplace(t, validV100Doc, "### 5.1 Reproduction Commands\n```bash\n", "### 5.1 Reproduction Commands\n~~~bash\n", 1)
		tildeDoc = mustReplace(
			t,
			tildeDoc,
			"./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n```",
			"./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n~~~",
			1,
		)
		if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, tildeDoc, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
			t.Fatalf("expected tilde-fenced reproduction commands to pass, got: %v", probs)
		}
		// Longer tilde fence enclosing a bare shorter ~~~ line and equal-length
		// backticks must not close early, and must close at the matching ~~~~
		// fence before the coverage table.
		fourTilde := mustReplace(t, tildeDoc, "### 5.1 Reproduction Commands\n~~~bash\n", "### 5.1 Reproduction Commands\n~~~~bash\n~~~\n````\n", 1)
		fourTilde = mustReplace(
			t,
			fourTilde,
			"./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n~~~",
			"./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n~~~~",
			1,
		)
		if _, probs := v100BenchmarkDocProblems(fourTilde, syntheticV100RefDate, v100MeasuredCoreCoveragePackages); len(probs) != 0 {
			t.Fatalf("expected 4-tilde fenced reproduction commands to pass, got: %v", probs)
		}
		// Negative proof: the same bare ~~~ line inside a 3-tilde fence closes the
		// fence before the commands, failing both producer and covercheck checks.
		closedEarly := mustReplace(t, tildeDoc, "### 5.1 Reproduction Commands\n~~~bash\n", "### 5.1 Reproduction Commands\n~~~bash\n~~~\n", 1)
		closedEarlyProbs := covercheckCommandProblems(v100BenchmarkDocRelPath, closedEarly, v100MeasuredCoreCoveragePackages)
		if !hasProblemContaining(closedEarlyProbs, "missing a fenced `go test ... -coverprofile=...` coverage producer command") ||
			!hasProblemContaining(closedEarlyProbs, "missing a fenced `go run ./tools/internal/covercheck ...`") {
			t.Fatalf("expected bare ~~~ inside 3-tilde fence to close early, got: %v", closedEarlyProbs)
		}
		// Broken tilde-fenced producer (missing -race) must still be caught.
		brokenTilde := mustReplace(t, tildeDoc, "go test -race -cover", "go test -cover", 1)
		if probs := covercheckCommandProblems(v100BenchmarkDocRelPath, brokenTilde, v100MeasuredCoreCoveragePackages); !hasProblemContaining(probs, "coverage producer command #1 must pass -race") {
			t.Fatalf("expected tilde-fenced producer without -race to fail, got: %v", probs)
		}
		// Commented-out tilde fence must stay hidden without hiding following prose.
		commentedTilde := mustReplace(t, tildeDoc, "### 5.1 Reproduction Commands\n~~~bash\n", "### 5.1 Reproduction Commands\n<!--\n~~~bash\n", 1)
		commentedTilde = mustReplace(
			t,
			commentedTilde,
			"./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n~~~",
			"./internal/protoenc ./internal/redact ./internal/schema ./internal/transform\n~~~\n-->",
			1,
		)
		commentedProbs := covercheckCommandProblems(v100BenchmarkDocRelPath, commentedTilde, v100MeasuredCoreCoveragePackages)
		if !hasProblemContaining(commentedProbs, "missing a fenced `go test ... -coverprofile=...` coverage producer command") ||
			!hasProblemContaining(commentedProbs, "missing a fenced `go run ./tools/internal/covercheck ...`") {
			t.Fatalf("expected HTML-commented tilde fence to be ignored, got: %v", commentedProbs)
		}
		if _, covProbs := coreCoverageTableProblems(v100BenchmarkDocRelPath, commentedTilde, v100MeasuredCoreCoveragePackages); len(covProbs) != 0 {
			t.Fatalf("expected coverage table after closed HTML-commented tilde fence to remain visible, got: %v", covProbs)
		}
	})

	readmeMutants := []struct {
		name       string
		wantSubstr string
		mutate     func(string) string
	}{
		{
			name:       "missing v1.0.0 link",
			wantSubstr: "must link docs/benchmarks/v1.0.0-performance-envelope.md",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "docs/benchmarks/v1.0.0-performance-envelope.md", "docs/other.md")
			},
		},
		{
			name:       "bare backticked v1.0.0 path without markdown link",
			wantSubstr: "must link docs/benchmarks/v1.0.0-performance-envelope.md",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)",
					"`docs/benchmarks/v1.0.0-performance-envelope.md`",
				)
			},
		},
		{
			name:       "inline-code wrapped v1.0.0 markdown link",
			wantSubstr: "must link docs/benchmarks/v1.0.0-performance-envelope.md",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)",
					"`[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)`",
				)
			},
		},
		{
			name:       "HTML-commented v1.0.0 markdown link",
			wantSubstr: "must link docs/benchmarks/v1.0.0-performance-envelope.md",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)",
					"<!-- [v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md) -->",
				)
			},
		},
		{
			name:       "fenced-only v1.0.0 markdown link (backtick)",
			wantSubstr: "must link docs/benchmarks/v1.0.0-performance-envelope.md",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)",
					"\n```markdown\n[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)\n```\n",
				)
			},
		},
		{
			name:       "fenced-only v1.0.0 markdown link (tilde)",
			wantSubstr: "must link docs/benchmarks/v1.0.0-performance-envelope.md",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)",
					"\n~~~markdown\n[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)\n~~~\n",
				)
			},
		},
		{
			name:       "indented-code-only v1.0.0 markdown link",
			wantSubstr: "must link docs/benchmarks/v1.0.0-performance-envelope.md",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)",
					"\n\n    [v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)\n\n",
				)
			},
		},
		{
			name:       "missing README aggregate percentage",
			wantSubstr: "must cite the aggregate core coverage percentage (`91.05%` aggregate)",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "`91.05%` aggregate", "high aggregate")
			},
		},
		{
			name:       "mismatched README aggregate percentage (99.99%)",
			wantSubstr: `cites aggregate coverage "99.99"%`,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "`91.05%`", "`99.99%`")
			},
		},
		{
			name:       "mismatched README statement counts (first of two occurrences)",
			wantSubstr: "cites core statement counts `13,000 / 15,087`, which does not match",
			mutate: func(s string) string {
				return strings.Replace(s, "`13,737 / 15,087`", "`13,000 / 15,087`", 1)
			},
		},
		{
			name:       "missing README statement counts",
			wantSubstr: "must cite exact core statement counts (`13,737 / 15,087` statements)",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "`13,737 / 15,087` statements", "all statements")
			},
		},
		{
			name:       "mismatched README min-max range (first of two occurrences)",
			wantSubstr: "cites per-package coverage range `80.00%`–`99.01%`, which does not match",
			mutate: func(s string) string {
				return strings.Replace(s, "`84.42%`–`99.01%`", "`80.00%`–`99.01%`", 1)
			},
		},
		{
			name:       "missing README min-max range",
			wantSubstr: "must cite exact per-package coverage range (`84.42%`–`99.01%`)",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "`84.42%`–`99.01%`", "above 80%")
			},
		},
		{
			name:       "missing canonical core package count",
			wantSubstr: "11 canonical core library packages",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "11 canonical core", "10 canonical core")
			},
		},
		{
			name:       "prefix-digit substring canonical core package count (111)",
			wantSubstr: "11 canonical core library packages",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "11 canonical core", "111 canonical core")
			},
		},
		{
			name:       "missing v0.4.0 link",
			wantSubstr: "historical docs/benchmarks/v0.4.0-performance-envelope.md",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "docs/benchmarks/v0.4.0-performance-envelope.md", "docs/other.md")
			},
		},
		{
			name:       "missing v0.1.0 link",
			wantSubstr: "historical docs/benchmarks/v0.1.0-performance-envelope.md",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "docs/benchmarks/v0.1.0-performance-envelope.md", "docs/other.md")
			},
		},
	}
	for _, tc := range readmeMutants {
		t.Run("readme/"+tc.name, func(t *testing.T) {
			mutated := tc.mutate(validReadme)
			if mutated == validReadme {
				t.Fatalf("benchmarkReadmeProblems mutant %q did not change fixture", tc.name)
			}
			probs := benchmarkReadmeProblems(mutated, summary, len(v100MeasuredCoreCoveragePackages))
			if !hasProblemContaining(probs, tc.wantSubstr) {
				t.Fatalf("benchmarkReadmeProblems mutant %q: got %v, want substring %q", tc.name, probs, tc.wantSubstr)
			}
		})
	}

	outreachMutants := []struct {
		name       string
		wantSubstr string
		mutate     func(string) string
	}{
		{
			name:       "renamed coverage heading",
			wantSubstr: `must keep heading "## Core library test coverage for contrib review"`,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "## Core library test coverage for contrib review", "## Test coverage")
			},
		},
		{
			name:       "missing v1.0.0 benchmark link",
			wantSubstr: "must link ../benchmarks/v1.0.0-performance-envelope.md",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "../benchmarks/v1.0.0-performance-envelope.md", "../other.md")
			},
		},
		{
			name:       "core package below 80% floor",
			wantSubstr: "below 80.00% floor",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "`88.18%` | `2,178 / 2,470`", "`75.00%` | `1,854 / 2,472`")
			},
		},
		{
			name:       "missing core package row",
			wantSubstr: `missing canonical core package "./internal/transform"`,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "| `./internal/transform` | `94.96%` | `3,204 / 3,374` | `ok` |", "")
			},
		},
		{
			name:       "per-row statement drift vs v1.0.0 report",
			wantSubstr: "row for . (90.74%, 3361 / 3704) does not match",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "`3,363 / 3,706`", "`3,361 / 3,704`")
			},
		},
		{
			name:       "aggregate mismatch vs v1.0.0 report",
			wantSubstr: "Aggregate coverage 90.00% does not match",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "**`91.05%`**", "**`90.00%`**")
			},
		},
	}
	for _, tc := range outreachMutants {
		t.Run("outreach/"+tc.name, func(t *testing.T) {
			mutated := tc.mutate(validOutreach)
			if mutated == validOutreach {
				t.Fatalf("benchmarkOutreachCoverageProblems mutant %q did not change fixture", tc.name)
			}
			probs := benchmarkOutreachCoverageProblems(mutated, summary, v100MeasuredCoreCoveragePackages)
			if !hasProblemContaining(probs, tc.wantSubstr) {
				t.Fatalf("benchmarkOutreachCoverageProblems mutant %q: got %v, want substring %q", tc.name, probs, tc.wantSubstr)
			}
		})
	}

	t.Run("outreach/broken_relative_link_rejected", func(t *testing.T) {
		repoRoot := testsupport.RepoRoot(t)
		broken := "See [missing](../benchmarks/does-not-exist.md)."
		probs := benchmarkRelativeLinkProblems(repoRoot, outreachGovernanceDocRelPath, broken)
		if !hasProblemContaining(probs, "broken link") {
			t.Fatalf("benchmarkRelativeLinkProblems accepted broken relative link: %v", probs)
		}
	})
	t.Run("outreach/broken_heading_anchor_rejected", func(t *testing.T) {
		repoRoot := testsupport.RepoRoot(t)
		broken := "See [bad anchor](../benchmarks/v1.0.0-performance-envelope.md#nonexistent-heading)."
		probs := benchmarkRelativeLinkProblems(repoRoot, outreachGovernanceDocRelPath, broken)
		if !hasProblemContaining(probs, "missing heading anchor #nonexistent-heading") {
			t.Fatalf("benchmarkRelativeLinkProblems accepted broken heading anchor: %v", probs)
		}
	})
	t.Run("outreach/valid_intra_doc_heading_anchor_passes", func(t *testing.T) {
		repoRoot := testsupport.RepoRoot(t)
		withSelfAnchor := validOutreach + "\nSee [section top](#core-library-test-coverage-for-contrib-review).\n"
		if probs := benchmarkRelativeLinkProblems(repoRoot, outreachGovernanceDocRelPath, withSelfAnchor); len(probs) != 0 {
			t.Fatalf("benchmarkRelativeLinkProblems rejected valid intra-doc heading anchor: %v", probs)
		}
	})
	t.Run("outreach/broken_links_across_comment_code_spans_and_list_items", func(t *testing.T) {
		repoRoot := testsupport.RepoRoot(t)
		for _, tc := range []struct {
			name string
			body string
		}{
			{
				name: "between_inline_code_comment_delimiters",
				body: "Use `<!--` and see [missing](../benchmarks/does-not-exist.md) before `-->`.\n",
			},
			{
				name: "after_mid_paragraph_comment_closed_past_blank_line",
				body: "Intro with unclosed <!-- marker.\n\nSee [missing](../benchmarks/does-not-exist.md) and --> later.\n",
			},
			{
				name: "across_adjacent_list_items_with_dangling_backticks",
				body: "- First item with dangling `backtick\n- Second item with [missing](../benchmarks/does-not-exist.md) and `backtick\n",
			},
			{
				name: "across_adjacent_list_items_with_literal_comment_open",
				body: "- First bullet with literal <!--\n- Second bullet with [missing](../benchmarks/does-not-exist.md) and `-->`\n",
			},
			{
				name: "after_multiline_inline_code_span_comment_open",
				body: "In Markdown, `<!--\ncode span` does not hide [missing](../benchmarks/does-not-exist.md) before `-->`.\n",
			},
			{
				name: "after_self_closing_4char_comment",
				body: "<!-->\nSee [missing](../benchmarks/does-not-exist.md).\n",
			},
			{
				name: "after_self_closing_5char_comment",
				body: "<!--->\nSee [missing](../benchmarks/does-not-exist.md).\n",
			},
			{
				name: "after_inline_self_closing_comments",
				body: "Note <!--> and <!---> before [missing](../benchmarks/does-not-exist.md).\n",
			},
			{
				name: "inside_blockquote_containing_fenced_comment_delimiters",
				body: "> ```\n> <!--\n> ```\n>\n> See [missing](../benchmarks/does-not-exist.md).\n>\n> ```\n> -->\n> ```\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if probs := benchmarkRelativeLinkProblems(repoRoot, outreachGovernanceDocRelPath, tc.body); !hasProblemContaining(probs, "broken link") {
					t.Fatalf("benchmarkRelativeLinkProblems missed broken link in %s: %v", tc.name, probs)
				}
			})
		}
	})
	t.Run("outreach/blockquote_wrapped_inline_code_spans", func(t *testing.T) {
		repoRoot := testsupport.RepoRoot(t)
		wrappedCode := "> See `[not-a-link](../benchmarks/does-not-exist.md)\n> still code`.\n"
		if probs := benchmarkRelativeLinkProblems(repoRoot, outreachGovernanceDocRelPath, wrappedCode); len(probs) != 0 {
			t.Fatalf("benchmarkRelativeLinkProblems split wrapped inline code span across blockquote continuation: %v", probs)
		}
		t.Run("double_backslash_before_code_span_in_blockquote_continuation", func(t *testing.T) {
			evenBackslashCode := "> Intro line\n> Continuation with \\\\`[not-a-link](../benchmarks/does-not-exist.md)`.\n"
			if probs := benchmarkRelativeLinkProblems(repoRoot, outreachGovernanceDocRelPath, evenBackslashCode); len(probs) != 0 {
				t.Fatalf("benchmarkRelativeLinkProblems failed to strip inline code span after even backslash run: %v", probs)
			}
		})
		t.Run("escaped_first_backtick_before_code_span_in_blockquote_continuation", func(t *testing.T) {
			escapedFirstBacktickCode := "> Intro line\n> Continuation with \\``[not-a-link](../benchmarks/does-not-exist.md)`.\n"
			if probs := benchmarkRelativeLinkProblems(repoRoot, outreachGovernanceDocRelPath, escapedFirstBacktickCode); len(probs) != 0 {
				t.Fatalf("benchmarkRelativeLinkProblems failed to strip inline code span after escaped leading backtick: %v", probs)
			}
		})
		for _, tc := range []struct {
			name string
			body string
		}{
			{
				name: "broken_link_after_wrapped_blockquote_code_span",
				body: "> See `foo\n> bar` and [missing](../benchmarks/does-not-exist.md) and `baz`.\n",
			},
			{
				name: "escaped_backtick_in_blockquote_continuation_does_not_hide_broken_link",
				body: "> Intro line\n> Continuation with \\`escaped backtick and [missing](../benchmarks/does-not-exist.md) and `tail.\n",
			},
			{
				name: "triple_backslash_before_backtick_in_blockquote_continuation_does_not_hide_broken_link",
				body: "> Intro line\n> Continuation with \\\\\\`escaped backtick and [missing](../benchmarks/does-not-exist.md) and `tail.\n",
			},
			{
				name: "backslash_inside_open_code_span_is_literal_in_blockquote_continuation",
				body: "> Intro line\n> Continuation with `code\\` and [missing](../benchmarks/does-not-exist.md) and `tail.\n",
			},
			{
				name: "dangling_backtick_does_not_cross_blank_blockquote_line",
				body: "> Dangling `backtick\n>\n> See [missing](../benchmarks/does-not-exist.md) and `backtick.\n",
			},
			{
				name: "dangling_backtick_does_not_cross_blockquote_heading",
				body: "> Dangling `backtick\n> # Heading [missing](../benchmarks/does-not-exist.md) and `backtick.\n",
			},
			{
				name: "dangling_backtick_does_not_cross_blockquote_list_items",
				body: "> - First `backtick\n> - Second [missing](../benchmarks/does-not-exist.md) and `backtick.\n",
			},
			{
				name: "dangling_backtick_does_not_enter_blockquote",
				body: "Dangling `backtick\n> See [missing](../benchmarks/does-not-exist.md) and `backtick.\n",
			},
			{
				name: "dangling_backtick_does_not_enter_nested_blockquote",
				body: "> Outer `backtick\n> > Inner [missing](../benchmarks/does-not-exist.md) and `backtick.\n",
			},
			{
				name: "dangling_backtick_does_not_cross_blockquote_fence",
				body: "> Dangling `backtick\n> ~~~\n> fence\n> ~~~\n> See [missing](../benchmarks/does-not-exist.md) and `backtick.\n",
			},
			{
				name: "dangling_backtick_does_not_cross_type2_html_comment_tail",
				body: "Dangling `backtick\n<!-- c --> tail\nSee [missing](../benchmarks/does-not-exist.md) and `backtick.\n",
			},
			{
				name: "dangling_backtick_does_not_cross_blockquote_type2_html_comment_tail",
				body: "> Dangling `backtick\n> <!-- c --> tail\n> See [missing](../benchmarks/does-not-exist.md) and `backtick.\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if probs := benchmarkRelativeLinkProblems(repoRoot, outreachGovernanceDocRelPath, tc.body); !hasProblemContaining(probs, "broken link") {
					t.Fatalf("benchmarkRelativeLinkProblems missed broken link in %s: %v", tc.name, probs)
				}
			})
		}
	})
}
