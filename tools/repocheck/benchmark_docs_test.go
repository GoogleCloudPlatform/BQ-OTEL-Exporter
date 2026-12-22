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

	benchmarkFreshnessMaxDays = 30
	coverageMathTolerancePct  = 0.02
)

var (
	// v100BenchmarkReleaseRefDate anchors the <30-day freshness check before
	// CHANGELOG.md contains a dated ## [1.0.0] - YYYY-MM-DD release heading.
	// Once v1.0.0 is released in CHANGELOG.md, v100BenchmarkFreshnessRef uses
	// the release date from CHANGELOG.md automatically.
	v100BenchmarkReleaseRefDate = time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

	benchmarkHTMLCommentRE     = regexp.MustCompile(`(?s)<!--.*?-->`)
	benchmarkChangelogV100RE   = regexp.MustCompile(`(?m)^##\s+\[1\.0\.0\]\s+-\s+([0-9]{4}-[0-9]{2}-[0-9]{2})\s*$`)
	benchmarkMeasurementDateRE = regexp.MustCompile(`(?i)measurement\s+date[^0-9\n]*([0-9]{4}-[0-9]{2}-[0-9]{2})`)
	benchmarkCoverageRowRE     = regexp.MustCompile("(?m)^\\|\\s*`([^`]+)`\\s*\\|\\s*`?([0-9]+(?:\\.[0-9]+)?)%`?\\s*\\|\\s*`?([0-9,]+)\\s*/\\s*([0-9,]+)`?\\s*\\|")
	benchmarkAggregateRowRE    = regexp.MustCompile("(?m)^\\|\\s*\\*\\*Aggregate[^|]*\\|\\s*\\*\\*`?([0-9]+(?:\\.[0-9]+)?)%`?\\*\\*\\s*\\|\\s*\\*\\*`?([0-9,]+)\\s*/\\s*([0-9,]+)`?\\*\\*\\s*\\|")
	benchmarkReadmeAggCovRE    = regexp.MustCompile("`([0-9]+(?:\\.[0-9]+)?)%`\\s+aggregate")
	benchmarkMDLinkStripRE     = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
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

// benchmarkVisibleProse returns the Markdown prose outside both backtick and
// tilde fenced code blocks and outside HTML comments so commented-out or
// fenced snippets cannot spoof freshness dates, coverage tables, or links.
func benchmarkVisibleProse(doc string) string {
	unfenced := markdownUnfencedText(docsNormalizeEOL(doc))
	return benchmarkHTMLCommentRE.ReplaceAllString(unfenced, "")
}

// stripInlineCodeSpans removes Markdown inline code spans (`...`, “...“, etc.)
// per CommonMark backtick-run matching so backtick-wrapped link syntax is not
// counted as an active Markdown link.
func stripInlineCodeSpans(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	i := 0
	for i < len(s) {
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
		// Find matching closing run of exact length len(delim).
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
// contains a dated "## [1.0.0] - YYYY-MM-DD" release heading, that date is
// used; otherwise pre-release CI falls back to v100BenchmarkReleaseRefDate.
func v100BenchmarkFreshnessRef(changelog string) (time.Time, error) {
	visible := benchmarkVisibleProse(changelog)
	m := benchmarkChangelogV100RE.FindStringSubmatch(visible)
	if m == nil {
		return v100BenchmarkReleaseRefDate, nil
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
	covered int
	total   int
}

func coreCoverageTableProblems(relPath, doc string) (float64, int, []string) {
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
		found[pkg] = coverageRowStats{pct: pct, covered: covered, total: total}
	}

	sumCovered, sumTotal := 0, 0
	for _, pkg := range ciCoreCoveragePackages {
		st, ok := found[pkg]
		if !ok {
			probs = append(probs, fmt.Sprintf("%s coverage table is missing canonical core package %q", relPath, pkg))
			continue
		}
		if st.pct < ciCoverageFloorPercent {
			probs = append(probs, fmt.Sprintf("%s reports %s coverage %.2f%%, below %.2f%% floor", relPath, pkg, st.pct, ciCoverageFloorPercent))
		}
		sumCovered += st.covered
		sumTotal += st.total
	}

	aggMatches := benchmarkAggregateRowRE.FindAllStringSubmatch(visible, -1)
	if len(aggMatches) == 0 {
		probs = append(probs, fmt.Sprintf("%s coverage table is missing an Aggregate row", relPath))
		return 0, len(ciCoreCoveragePackages), probs
	}
	if len(aggMatches) > 1 {
		probs = append(probs, fmt.Sprintf("%s coverage table has %d Aggregate rows (expected 1)", relPath, len(aggMatches)))
	}
	aggPct, err := strconv.ParseFloat(aggMatches[0][1], 64)
	if err != nil {
		probs = append(probs, fmt.Sprintf("%s has unparseable Aggregate coverage percentage %q", relPath, aggMatches[0][1]))
		return 0, len(ciCoreCoveragePackages), probs
	}
	aggCovered, err1 := parseCommaInt(aggMatches[0][2])
	aggTotal, err2 := parseCommaInt(aggMatches[0][3])
	if err1 != nil || err2 != nil || aggTotal <= 0 || aggCovered < 0 || aggCovered > aggTotal {
		probs = append(probs, fmt.Sprintf("%s has invalid Aggregate covered/total statements %s / %s", relPath, aggMatches[0][2], aggMatches[0][3]))
		return aggPct, len(ciCoreCoveragePackages), probs
	}
	if aggPct < ciCoverageFloorPercent {
		probs = append(probs, fmt.Sprintf("%s reports Aggregate coverage %.2f%%, below %.2f%% floor", relPath, aggPct, ciCoverageFloorPercent))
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
	return aggPct, len(ciCoreCoveragePackages), probs
}

// extractCovercheckCommands extracts every `go run ./tools/internal/covercheck ...`
// command from fenced shell code blocks (joining trailing `\` continuations).
func extractCovercheckCommands(doc string) [][]string {
	var cmds [][]string
	blocks, _ := tsExtractCodeBlocks(doc)
	for _, block := range blocks {
		lines := strings.Split(docsNormalizeEOL(block.body), "\n")
		for i := 0; i < len(lines); i++ {
			trimmed := strings.TrimSpace(lines[i])
			if !strings.HasPrefix(trimmed, "go run ./tools/internal/covercheck") {
				continue
			}
			var combined strings.Builder
			for ; i < len(lines); i++ {
				part := strings.TrimSpace(lines[i])
				cont := strings.HasSuffix(part, `\`)
				if cont {
					part = strings.TrimSpace(strings.TrimSuffix(part, `\`))
				}
				if combined.Len() > 0 {
					combined.WriteByte(' ')
				}
				combined.WriteString(part)
				if !cont {
					break
				}
			}
			cmds = append(cmds, strings.Fields(combined.String()))
		}
	}
	return cmds
}

func covercheckCommandProblems(relPath, doc string) []string {
	cmds := extractCovercheckCommands(doc)
	if len(cmds) == 0 {
		return []string{fmt.Sprintf("%s is missing a fenced `go run ./tools/internal/covercheck ...` reproduction command", relPath)}
	}
	var probs []string
	for idx, fields := range cmds {
		if len(fields) < 3 || fields[0] != "go" || fields[1] != "run" || fields[2] != "./tools/internal/covercheck" {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d has unexpected prefix %q", relPath, idx+1, strings.Join(fields, " ")))
			continue
		}
		flags, pkgs, err := parseCICoverageCheckArgs(fields[3:])
		if err != nil {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d has invalid arguments: %v", relPath, idx+1, err))
			continue
		}
		if strings.TrimSpace(flags["profile"]) == "" {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d must set -profile", relPath, idx+1))
		}
		minRaw, ok := flags["min"]
		if !ok {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d must set -min", relPath, idx+1))
		} else {
			minVal, err := strconv.ParseFloat(minRaw, 64)
			if err != nil || minVal < ciCoverageFloorPercent {
				probs = append(probs, fmt.Sprintf("%s covercheck command #%d has -min=%q below %.2f", relPath, idx+1, minRaw, ciCoverageFloorPercent))
			}
		}
		seen := map[string]bool{}
		for _, pkg := range pkgs {
			normPkg := normalizeCoreCoveragePkg(pkg)
			if seen[normPkg] {
				probs = append(probs, fmt.Sprintf("%s covercheck command #%d repeats package %q", relPath, idx+1, pkg))
				continue
			}
			seen[normPkg] = true
		}
		for _, reqPkg := range ciCoreCoveragePackages {
			if !seen[reqPkg] {
				probs = append(probs, fmt.Sprintf("%s covercheck command #%d is missing positional core package %q", relPath, idx+1, reqPkg))
			}
		}
		if len(seen) != len(ciCoreCoveragePackages) {
			probs = append(probs, fmt.Sprintf("%s covercheck command #%d lists %d packages (want exact %d canonical core packages)", relPath, idx+1, len(seen), len(ciCoreCoveragePackages)))
		}
	}
	return probs
}

func bqfakeThreeSignalParityProblems(relPath, doc string) []string {
	visible := benchmarkVisibleProse(doc)
	requiredHeadings := []string{
		"### 3.1 Suite A",
		"### 3.2 Suite B",
	}
	var probs []string
	for _, headingPrefix := range requiredHeadings {
		idx := strings.Index(visible, headingPrefix)
		if idx < 0 {
			probs = append(probs, fmt.Sprintf("%s is missing section starting with %q", relPath, headingPrefix))
			continue
		}
		rest := visible[idx+len(headingPrefix):]
		if next := strings.Index(rest, "\n### "); next >= 0 {
			rest = rest[:next]
		}
		if next := strings.Index(rest, "\n## "); next >= 0 {
			rest = rest[:next]
		}
		for _, sig := range []string{"traces", "logs", "metrics"} {
			marker := fmt.Sprintf("| `%s` |", sig)
			if !strings.Contains(rest, marker) {
				probs = append(probs, fmt.Sprintf("%s section %q is missing bqfake table row for signal %q (%s)", relPath, headingPrefix, sig, marker))
			}
		}
	}
	return probs
}

func v100BenchmarkDocProblems(doc string, freshnessRef time.Time) (float64, int, []string) {
	norm := docsNormalizeEOL(doc)
	visible := benchmarkVisibleProse(norm)
	lowerVisible := strings.ToLower(visible)
	var probs []string

	requiredTokens := []struct {
		desc  string
		token string
	}{
		{desc: "baseline commit 1d52da94", token: "1d52da94"},
		{desc: "Go toolchain version go1.27.5", token: "go1.27.5"},
		{desc: "OS/architecture metadata linux/amd64", token: "linux/amd64"},
		{desc: "GOMAXPROCS=24 metadata", token: "GOMAXPROCS=24"},
		{desc: "v0.4.0 historical reference", token: "v0.4.0-performance-envelope.md"},
		{desc: "v0.1.0 historical reference", token: "v0.1.0-performance-envelope.md"},
		{desc: "go test benchmark command", token: "go test"},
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
		{desc: "bq-otel-testbench loopback command", token: "./cmd/bq-otel-testbench"},
		{desc: "covercheck reproduction command", token: "./tools/internal/covercheck"},
		{desc: "80% coverage floor flag", token: "-min=80"},
		{desc: "ns/op benchmark column", token: "ns/op"},
		{desc: "B/op benchmark column", token: "B/op"},
		{desc: "allocs/op benchmark column", token: "allocs/op"},
	}
	for _, req := range requiredTokens {
		if !strings.Contains(norm, req.token) {
			probs = append(probs, fmt.Sprintf("%s is missing %s (%q)", v100BenchmarkDocRelPath, req.desc, req.token))
		}
	}

	probs = append(probs, benchmarkDocFreshnessProblems(v100BenchmarkDocRelPath, norm, freshnessRef)...)
	aggPct, pkgCount, covProbs := coreCoverageTableProblems(v100BenchmarkDocRelPath, norm)
	probs = append(probs, covProbs...)
	probs = append(probs, covercheckCommandProblems(v100BenchmarkDocRelPath, norm)...)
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
	return aggPct, pkgCount, probs
}

func markdownLinksOutsideCodeFences(doc string) map[string]bool {
	visible := stripInlineCodeSpans(benchmarkVisibleProse(doc))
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
	visible := stripInlineCodeSpans(benchmarkVisibleProse(markdown))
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

func benchmarkOutreachCoverageProblems(outreach string, expectedAggPct float64) []string {
	links := markdownLinksOutsideCodeFences(outreach)
	var probs []string
	if !links["../benchmarks/v1.0.0-performance-envelope.md"] {
		probs = append(probs, fmt.Sprintf("%s must link ../benchmarks/v1.0.0-performance-envelope.md via Markdown link outside code fences", outreachGovernanceDocRelPath))
	}
	aggPct, _, covProbs := coreCoverageTableProblems(outreachGovernanceDocRelPath, outreach)
	probs = append(probs, covProbs...)
	if expectedAggPct > 0 && aggPct > 0 && math.Abs(aggPct-expectedAggPct) > coverageMathTolerancePct {
		probs = append(probs, fmt.Sprintf("%s Aggregate coverage %.2f%% does not match %s (%.2f%%)", outreachGovernanceDocRelPath, aggPct, v100BenchmarkDocRelPath, expectedAggPct))
	}
	return probs
}

func benchmarkReadmeProblems(readme string, expectedAggPct float64, expectedPkgCount int) []string {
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
	pkgToken := fmt.Sprintf("%d canonical core", expectedPkgCount)
	if !strings.Contains(strings.ToLower(visible), pkgToken) {
		probs = append(probs, fmt.Sprintf("README.md must document the %d canonical core library packages in visible prose", expectedPkgCount))
	}
	aggMatches := benchmarkReadmeAggCovRE.FindAllStringSubmatch(visible, -1)
	if len(aggMatches) == 0 {
		probs = append(probs, fmt.Sprintf("README.md must cite the aggregate core coverage percentage (`%.2f%%` aggregate) matching %s", expectedAggPct, v100BenchmarkDocRelPath))
	}
	for _, m := range aggMatches {
		pct, err := strconv.ParseFloat(m[1], 64)
		if err != nil || math.Abs(pct-expectedAggPct) > coverageMathTolerancePct {
			probs = append(probs, fmt.Sprintf("README.md cites aggregate coverage %q%%, which does not match %s (%.2f%%)", m[1], v100BenchmarkDocRelPath, expectedAggPct))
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
	aggPct, pkgCount, v100Probs := v100BenchmarkDocProblems(v100Doc, freshnessRef)
	for _, p := range v100Probs {
		t.Error(p)
	}
	for _, p := range troubleshootingLinkProblems(repoRoot, v100BenchmarkDocRelPath, v100Doc) {
		t.Error(p)
	}

	readme := testsupport.ReadRepoText(t, readmeDocRelPath)
	for _, p := range benchmarkReadmeProblems(readme, aggPct, pkgCount) {
		t.Error(p)
	}
	for _, p := range troubleshootingLinkProblems(repoRoot, readmeDocRelPath, readme) {
		t.Error(p)
	}

	outreach := testsupport.ReadRepoText(t, outreachGovernanceDocRelPath)
	for _, p := range benchmarkOutreachCoverageProblems(outreach, aggPct) {
		t.Error(p)
	}
	// Verify links in the coverage section via troubleshootingLinkProblems and
	// verify every link and GitHub heading anchor across the full outreach doc.
	if start, end, ok := markdownSectionBounds(outreach, "## Core library test coverage for contrib review"); !ok {
		t.Errorf("%s is missing section ## Core library test coverage for contrib review", outreachGovernanceDocRelPath)
	} else {
		for _, p := range troubleshootingLinkProblems(repoRoot, outreachGovernanceDocRelPath, outreach[start:end]) {
			t.Error(p)
		}
	}
	for _, p := range benchmarkRelativeLinkProblems(repoRoot, outreachGovernanceDocRelPath, outreach) {
		t.Error(p)
	}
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

	validV100Doc := strings.Join([]string{
		"# Pre-v1.0.0 Performance Envelope",
		"Baseline commit `1d52da94`, Measurement Date: `2026-12-22`, Go toolchain `go1.27.5`, OS/Arch `linux/amd64`, `GOMAXPROCS=24`.",
		"Caveat: These offline microbenchmarks and `bqfake` loopback runs do not measure live BigQuery Storage Write API throughput; compare with [v0.4.0-performance-envelope.md](v0.4.0-performance-envelope.md) and [v0.1.0-performance-envelope.md](v0.1.0-performance-envelope.md).",
		"Reproduce: `go test -run='^$' -bench=. -benchmem -count=6 . ./internal/bigquery ./internal/transform ./internal/protoenc ./internal/redact ./internal/otlpjson`",
		"Harness: `go run ./cmd/bq-otel-testbench --mode=bqfake`",
		"| Benchmark | ns/op | B/op | allocs/op |",
		"| `BenchmarkConsumeTraces` | 1 | 1 | 1 |",
		"| `BenchmarkConsumeLogs` | 1 | 1 | 1 |",
		"| `BenchmarkConsumeMetrics` | 1 | 1 | 1 |",
		"| `BenchmarkSingleDestinationRoutingDisabled` | 1 | 1 | 1 |",
		"| `BenchmarkDynamicRoutingAppend` | 1 | 1 | 1 |",
		"| `BenchmarkMetricRows` | 1 | 1 | 1 |",
		"### 3.1 Suite A",
		"| `traces` | 1 |",
		"| `logs` | 1 |",
		"| `metrics` | 1 |",
		"### 3.2 Suite B",
		"| `traces` | 1 |",
		"| `logs` | 1 |",
		"| `metrics` | 1 |",
		"### 5.1 Reproduction Commands",
		"```bash",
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
	aggPct, pkgCount, probs := v100BenchmarkDocProblems(validV100Doc, v100BenchmarkReleaseRefDate)
	if len(probs) != 0 {
		t.Fatalf("synthetic validV100Doc produced unexpected problems: %v", probs)
	}
	// Boundary check: 29 days old is strictly < 30 days and must pass.
	if _, _, probs := v100BenchmarkDocProblems(validV100Doc, v100BenchmarkReleaseRefDate.AddDate(0, 0, 29)); len(probs) != 0 {
		t.Fatalf("synthetic validV100Doc at 29-day boundary rejected unexpectedly: %v", probs)
	}

	// Synthetic CHANGELOG.md release-date freshness anchor tests (read-only).
	t.Run("changelog/unreleased_fallback", func(t *testing.T) {
		ref, err := v100BenchmarkFreshnessRef("# Changelog\n\n## [Unreleased]\n")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !ref.Equal(v100BenchmarkReleaseRefDate) {
			t.Fatalf("got ref %s, want %s", ref.Format(time.DateOnly), v100BenchmarkReleaseRefDate.Format(time.DateOnly))
		}
	})
	t.Run("changelog/v1.0.0_within_30d_passes", func(t *testing.T) {
		ref, err := v100BenchmarkFreshnessRef("# Changelog\n\n## [1.0.0] - 2027-01-20\n")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, _, probs := v100BenchmarkDocProblems(validV100Doc, ref); len(probs) != 0 {
			t.Fatalf("expected 29-day CHANGELOG release anchor to pass, got: %v", probs)
		}
	})
	t.Run("changelog/v1.0.0_stale_2027_02_01_fails", func(t *testing.T) {
		ref, err := v100BenchmarkFreshnessRef("# Changelog\n\n## [1.0.0] - 2027-02-01\n")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, _, probs := v100BenchmarkDocProblems(validV100Doc, ref); len(probs) == 0 {
			t.Fatalf("expected stale benchmark doc against CHANGELOG 1.0.0 date 2027-02-01 to fail")
		}
	})
	t.Run("changelog/v1.0.0_exact_30d_fails", func(t *testing.T) {
		ref, err := v100BenchmarkFreshnessRef("# Changelog\n\n## [1.0.0] - 2027-01-21\n")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, _, probs := v100BenchmarkDocProblems(validV100Doc, ref); len(probs) == 0 {
			t.Fatalf("expected 30-day-old benchmark doc against CHANGELOG 1.0.0 date 2027-01-21 to fail")
		}
	})

	validReadme := "11 canonical core library packages (`91.05%` aggregate). See [v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md), [v0.4.0](docs/benchmarks/v0.4.0-performance-envelope.md), and [v0.1.0](docs/benchmarks/v0.1.0-performance-envelope.md)."
	if probs := benchmarkReadmeProblems(validReadme, aggPct, pkgCount); len(probs) != 0 {
		t.Fatalf("synthetic validReadme produced unexpected problems: %v", probs)
	}

	validOutreach := strings.Join([]string{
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
	if probs := benchmarkOutreachCoverageProblems(validOutreach, aggPct); len(probs) != 0 {
		t.Fatalf("synthetic validOutreach produced unexpected problems: %v", probs)
	}

	docMutants := []struct {
		name   string
		mutate func(string) string
	}{
		{
			name:   "missing baseline commit",
			mutate: func(s string) string { return strings.ReplaceAll(s, "02b5055", "deadbeef") },
		},
		{
			name:   "missing go version",
			mutate: func(s string) string { return strings.ReplaceAll(s, "go1.27.5", "go1.x") },
		},
		{
			name:   "missing benchmem flag",
			mutate: func(s string) string { return strings.ReplaceAll(s, "-benchmem", "-bench=. ") },
		},
		{
			name:   "missing offline vs live caveat",
			mutate: func(s string) string { return strings.ReplaceAll(s, "do not measure live BigQuery", "compare") },
		},
		{
			name:   "leaks email address",
			mutate: func(s string) string { return s + "\nowner: engineer@example.com\n" },
		},
		{
			name:   "leaks local linux home path",
			mutate: func(s string) string { return s + "\npath: /home/engineer/tmp\n" },
		},
		{
			name:   "leaks local macOS home path",
			mutate: func(s string) string { return s + "\npath: /Users/engineer/tmp\n" },
		},
		{
			name:   "leaks local Windows home path",
			mutate: func(s string) string { return s + "\npath: C:\\Users\\engineer\\work\n" },
		},
		{
			name:   "leaks private hostname",
			mutate: func(s string) string { return s + "\nhost: devbox.internal\n" },
		},
		{
			name:   "leaks FQDN hostname metadata",
			mutate: func(s string) string { return s + "\nhost: build-7.eu-west.example.net\n" },
		},
		{
			name:   "leaks local scratch directory",
			mutate: func(s string) string { return s + "\nwork: /tmp/scratch/run1\n" },
		},
		{
			name:   "leaks local hidden directory",
			mutate: func(s string) string { return s + "\ncache: /var/tmp/.toolcache/out\n" },
		},
	}
	for _, tc := range docMutants {
		t.Run("doc/"+tc.name, func(t *testing.T) {
			if probs := benchmarkDocProblems(tc.mutate(validDoc)); len(probs) == 0 {
				t.Fatalf("benchmarkDocProblems accepted mutant %q", tc.name)
			}
		})
	}

	v100Mutants := []struct {
		name   string
		ref    time.Time
		mutate func(string) string
	}{
		{
			name:   "missing baseline commit",
			ref:    v100BenchmarkReleaseRefDate,
			mutate: func(s string) string { return strings.ReplaceAll(s, "1d52da94", "deadbeef") },
		},
		{
			name: "missing measurement date",
			ref:  v100BenchmarkReleaseRefDate,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "Measurement Date: `2026-12-22`", "Measured recently")
			},
		},
		{
			name: "measurement date hidden in HTML comment",
			ref:  v100BenchmarkReleaseRefDate,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "Measurement Date: `2026-12-22`", "<!-- Measurement Date: `2026-12-22` -->")
			},
		},
		{
			name:   "invalid measurement date",
			ref:    v100BenchmarkReleaseRefDate,
			mutate: func(s string) string { return strings.ReplaceAll(s, "2026-12-22", "2026-13-40") },
		},
		{
			name:   "stale measurement date (30 days old)",
			ref:    v100BenchmarkReleaseRefDate.AddDate(0, 0, 30),
			mutate: func(s string) string { return s },
		},
		{
			name:   "future measurement date",
			ref:    v100BenchmarkReleaseRefDate.AddDate(0, 0, -1),
			mutate: func(s string) string { return s },
		},
		{
			name:   "missing metrics benchmark",
			ref:    v100BenchmarkReleaseRefDate,
			mutate: func(s string) string { return strings.ReplaceAll(s, "BenchmarkConsumeMetrics", "BenchmarkOther") },
		},
		{
			name: "missing routing-disabled benchmark",
			ref:  v100BenchmarkReleaseRefDate,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "BenchmarkSingleDestinationRoutingDisabled", "BenchmarkOther")
			},
		},
		{
			name:   "missing dynamic routing benchmark",
			ref:    v100BenchmarkReleaseRefDate,
			mutate: func(s string) string { return strings.ReplaceAll(s, "BenchmarkDynamicRoutingAppend", "BenchmarkOther") },
		},
		{
			name: "covercheck uses unsupported -packages flag",
			ref:  v100BenchmarkReleaseRefDate,
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"  . ./internal/bigquery",
					"  -packages=.,./internal/bigquery",
				)
			},
		},
		{
			name: "covercheck uses unknown -bogus flag",
			ref:  v100BenchmarkReleaseRefDate,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "-min=80 \\", "-min=80 -bogus=1 \\")
			},
		},
		{
			name: "covercheck drops core package from positional args",
			ref:  v100BenchmarkReleaseRefDate,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "./internal/protoenc ./internal/redact", "./internal/redact")
			},
		},
		{
			name: "missing core package from coverage table",
			ref:  v100BenchmarkReleaseRefDate,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "| `./internal/protoenc` | `84.42%` | `645 / 764` | `ok` |", "")
			},
		},
		{
			name: "coverage row hidden in HTML comment",
			ref:  v100BenchmarkReleaseRefDate,
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"| `./internal/protoenc` | `84.42%` | `645 / 764` | `ok` |",
					"<!-- | `./internal/protoenc` | `84.42%` | `645 / 764` | `ok` | -->",
				)
			},
		},
		{
			name: "core package below 80% floor",
			ref:  v100BenchmarkReleaseRefDate,
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "`84.42%` | `645 / 764`", "`79.99%` | `611 / 764`")
			},
		},
		{
			name:   "coverage percentage math mismatch (1 / 3,706)",
			ref:    v100BenchmarkReleaseRefDate,
			mutate: func(s string) string { return strings.ReplaceAll(s, "`3,363 / 3,706`", "`1 / 3,706`") },
		},
		{
			name:   "bad aggregate percentage (71.00%)",
			ref:    v100BenchmarkReleaseRefDate,
			mutate: func(s string) string { return strings.ReplaceAll(s, "**`91.05%`**", "**`71.00%`**") },
		},
		{
			name: "duplicate shadowed core package row",
			ref:  v100BenchmarkReleaseRefDate,
			mutate: func(s string) string {
				return s + "\n| `./internal/protoenc` | `84.42%` | `645 / 764` | `ok` |\n"
			},
		},
		{
			name: "missing metrics row in bqfake Suite A",
			ref:  v100BenchmarkReleaseRefDate,
			mutate: func(s string) string {
				return strings.Replace(s, "| `metrics` | 1 |", "| `other` | 1 |", 1)
			},
		},
		{
			name:   "missing offline vs live caveat",
			ref:    v100BenchmarkReleaseRefDate,
			mutate: func(s string) string { return strings.ReplaceAll(s, "do not measure live BigQuery", "compare") },
		},
		{
			name:   "leaks private hostname",
			ref:    v100BenchmarkReleaseRefDate,
			mutate: func(s string) string { return s + "\nhost: bench-1.internal\n" },
		},
		{
			name:   "leaks local home path",
			ref:    v100BenchmarkReleaseRefDate,
			mutate: func(s string) string { return s + "\npath: /home/engineer/tmp\n" },
		},
	}
	for _, tc := range v100Mutants {
		t.Run("v100/"+tc.name, func(t *testing.T) {
			if _, _, probs := v100BenchmarkDocProblems(tc.mutate(validV100Doc), tc.ref); len(probs) == 0 {
				t.Fatalf("v100BenchmarkDocProblems accepted mutant %q", tc.name)
			}
		})
	}

	readmeMutants := []struct {
		name   string
		mutate func(string) string
	}{
		{
			name: "missing v1.0.0 link",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "docs/benchmarks/v1.0.0-performance-envelope.md", "docs/other.md")
			},
		},
		{
			name: "bare backticked v1.0.0 path without markdown link",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)",
					"`docs/benchmarks/v1.0.0-performance-envelope.md`",
				)
			},
		},
		{
			name: "inline-code wrapped v1.0.0 markdown link",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)",
					"`[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)`",
				)
			},
		},
		{
			name: "HTML-commented v1.0.0 markdown link",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)",
					"<!-- [v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md) -->",
				)
			},
		},
		{
			name: "fenced-only v1.0.0 markdown link (backtick)",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)",
					"\n```markdown\n[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)\n```\n",
				)
			},
		},
		{
			name: "fenced-only v1.0.0 markdown link (tilde)",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)",
					"\n~~~markdown\n[v1.0.0](docs/benchmarks/v1.0.0-performance-envelope.md)\n~~~\n",
				)
			},
		},
		{
			name: "mismatched README aggregate percentage (99.99%)",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "`91.05%`", "`99.99%`")
			},
		},
		{
			name: "missing v0.4.0 link",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "docs/benchmarks/v0.4.0-performance-envelope.md", "docs/other.md")
			},
		},
		{
			name: "missing v0.1.0 link",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "docs/benchmarks/v0.1.0-performance-envelope.md", "docs/other.md")
			},
		},
	}
	for _, tc := range readmeMutants {
		t.Run("readme/"+tc.name, func(t *testing.T) {
			if probs := benchmarkReadmeProblems(tc.mutate(validReadme), aggPct, pkgCount); len(probs) == 0 {
				t.Fatalf("benchmarkReadmeProblems accepted mutant %q", tc.name)
			}
		})
	}

	outreachMutants := []struct {
		name   string
		mutate func(string) string
	}{
		{
			name: "missing v1.0.0 benchmark link",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "../benchmarks/v1.0.0-performance-envelope.md", "../other.md")
			},
		},
		{
			name: "core package below 80% floor",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "`88.18%` | `2,178 / 2,470`", "`75.00%` | `1,853 / 2,470`")
			},
		},
		{
			name: "missing core package row",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "| `./internal/transform` | `94.96%` | `3,204 / 3,374` | `ok` |", "")
			},
		},
		{
			name: "aggregate mismatch vs v1.0.0 report",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "**`91.05%`**", "**`90.00%`**")
			},
		},
	}
	for _, tc := range outreachMutants {
		t.Run("outreach/"+tc.name, func(t *testing.T) {
			if probs := benchmarkOutreachCoverageProblems(tc.mutate(validOutreach), aggPct); len(probs) == 0 {
				t.Fatalf("benchmarkOutreachCoverageProblems accepted mutant %q", tc.name)
			}
		})
	}

	t.Run("outreach/broken_relative_link_rejected", func(t *testing.T) {
		repoRoot := testsupport.RepoRoot(t)
		broken := "See [missing](../benchmarks/does-not-exist.md)."
		if probs := benchmarkRelativeLinkProblems(repoRoot, outreachGovernanceDocRelPath, broken); len(probs) == 0 {
			t.Fatalf("benchmarkRelativeLinkProblems accepted broken relative link")
		}
	})
}
