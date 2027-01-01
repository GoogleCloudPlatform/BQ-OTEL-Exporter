// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package main extracts staged contrib pull request files from docs/upstream
// into an opentelemetry-collector-contrib checkout.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/internal/contribcheck"
)

type stageOptions struct {
	repoDir        string
	pr             int
	outDir         string
	libraryVersion string
	localRepoDir   string
	chlogOut       string
	issueNumber    string
}

type stagedDoc struct {
	relPath string
	prs     []int
}

var stagedDocs = []stagedDoc{
	{relPath: filepath.Join("docs", "upstream", "contrib-pr-staging.md"), prs: []int{1, 2}},
	{relPath: filepath.Join("docs", "upstream", "contrib-alpha-and-releases.md"), prs: []int{3}},
}

var (
	libraryVersionRE = regexp.MustCompile(`\Av[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?\z`)
	donationIssueRE  = regexp.MustCompile(`\A[0-9]+\z`)
)

func main() {
	var opts stageOptions
	flag.StringVar(&opts.repoDir, "repo", ".", "root of the BQ-OTEL-Exporter repository")
	flag.IntVar(&opts.pr, "pr", 0, "staged pull request number to extract (1, 2, or 3)")
	flag.StringVar(&opts.outDir, "out", "", "target opentelemetry-collector-contrib root directory")
	flag.StringVar(&opts.libraryVersion, "library-version", contribcheck.LibraryVersion, "library version to place in the component go.mod")
	flag.StringVar(&opts.localRepoDir, "local-repo", "", "optional local library checkout path to wire via go.mod replace inside out")
	flag.StringVar(&opts.chlogOut, "chlog-out", "", "optional path to write the PR's changelog YAML entry")
	flag.StringVar(&opts.issueNumber, "issue", "99999", "issue number used to fill <donation-issue> when --chlog-out is set")
	flag.Parse()

	if opts.libraryVersion == "" {
		fmt.Fprintln(os.Stderr, "contrib stage: library-version must not be empty")
		os.Exit(1)
	}
	if err := runStage(opts); err != nil {
		fmt.Fprintf(os.Stderr, "contrib stage: %v\n", err)
		os.Exit(1)
	}
}

func runStage(opts stageOptions) error {
	if opts.pr < 1 || opts.pr > 3 {
		return fmt.Errorf("pr must be 1, 2, or 3 (got %d)", opts.pr)
	}
	if strings.TrimSpace(opts.outDir) == "" {
		return errors.New("out directory is required")
	}
	if opts.libraryVersion != "" && !libraryVersionRE.MatchString(opts.libraryVersion) {
		return fmt.Errorf("invalid library-version %q: must match semantic version vMAJOR.MINOR.PATCH", opts.libraryVersion)
	}
	if opts.issueNumber != "" && !donationIssueRE.MatchString(opts.issueNumber) {
		return fmt.Errorf("invalid issue number %q: must be digits only", opts.issueNumber)
	}

	repoAbs, err := filepath.Abs(opts.repoDir)
	if err != nil {
		return fmt.Errorf("resolve repo path: %w", err)
	}
	outAbs, err := filepath.Abs(opts.outDir)
	if err != nil {
		return fmt.Errorf("resolve out path: %w", err)
	}

	var allFiles []contribcheck.File
	docBodies := make(map[int][]byte, len(stagedDocs))
	for _, doc := range stagedDocs {
		p := filepath.Join(repoAbs, doc.relPath)
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			return fmt.Errorf("read %s: %w", doc.relPath, readErr)
		}
		extracted, extErr := contribcheck.Extract(raw)
		if extErr != nil {
			return fmt.Errorf("extract %s: %w", doc.relPath, extErr)
		}
		allFiles = append(allFiles, extracted...)
		for _, pr := range doc.prs {
			docBodies[pr] = raw
		}
	}

	tree, err := contribcheck.Tree(allFiles, opts.pr)
	if err != nil {
		return err
	}

	if goMod, ok := tree["go.mod"]; ok {
		updated, modErr := rewriteGoMod(string(goMod), opts.libraryVersion, opts.localRepoDir)
		if modErr != nil {
			return modErr
		}
		tree["go.mod"] = []byte(updated)
	}

	var chlogEntry string
	if strings.TrimSpace(opts.chlogOut) != "" {
		rawDoc, ok := docBodies[opts.pr]
		if !ok {
			return fmt.Errorf("no staging document mapped for PR %d", opts.pr)
		}
		var chErr error
		chlogEntry, chErr = extractChangelogEntry(string(rawDoc), opts.pr, opts.issueNumber)
		if chErr != nil {
			return chErr
		}
	}

	compDir := filepath.Join(outAbs, filepath.FromSlash(contribcheck.ComponentDir))
	if err := cleanComponentDir(outAbs, compDir, repoAbs, opts.localRepoDir); err != nil {
		return err
	}
	if err := contribcheck.WriteTree(compDir, tree); err != nil {
		return fmt.Errorf("write tree to %s: %w", compDir, err)
	}

	if strings.TrimSpace(opts.chlogOut) != "" {
		if mkErr := os.MkdirAll(filepath.Dir(opts.chlogOut), 0o755); mkErr != nil {
			return fmt.Errorf("mkdir %s: %w", filepath.Dir(opts.chlogOut), mkErr)
		}
		if wErr := os.WriteFile(opts.chlogOut, []byte(chlogEntry), 0o644); wErr != nil {
			return fmt.Errorf("write %s: %w", opts.chlogOut, wErr)
		}
	}
	return nil
}

func rewriteGoMod(raw, libraryVersion, localRepoDir string) (string, error) {
	out := raw
	if libraryVersion != "" {
		if !libraryVersionRE.MatchString(libraryVersion) {
			return "", fmt.Errorf("invalid library-version %q: must match semantic version vMAJOR.MINOR.PATCH", libraryVersion)
		}
		if libraryVersion != contribcheck.LibraryVersion {
			oldReq := contribcheck.LibraryPath + " " + contribcheck.LibraryVersion
			newReq := contribcheck.LibraryPath + " " + libraryVersion
			if !strings.Contains(out, oldReq) {
				return "", fmt.Errorf("go.mod does not contain expected requirement %q", oldReq)
			}
			out = strings.Replace(out, oldReq, newReq, 1)
		}
	}
	if strings.TrimSpace(localRepoDir) != "" {
		absLocal, err := filepath.Abs(localRepoDir)
		if err != nil {
			return "", fmt.Errorf("resolve local-repo path: %w", err)
		}
		if _, statErr := os.Stat(filepath.Join(absLocal, "go.mod")); statErr != nil {
			return "", fmt.Errorf("local-repo %s missing go.mod: %w", absLocal, statErr)
		}
		if !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += fmt.Sprintf("\nreplace %s => %s\n", contribcheck.LibraryPath, formatGoModPath(absLocal))
	}
	return out, nil
}

func formatGoModPath(p string) string {
	if needsGoModQuote(p) {
		return strconv.Quote(p)
	}
	return p
}

func needsGoModQuote(s string) bool {
	if s == "" || strings.Contains(s, "//") || strings.Contains(s, "/*") {
		return true
	}
	for _, r := range s {
		if unicode.IsSpace(r) || !unicode.IsPrint(r) {
			return true
		}
		switch r {
		case '"', '\'', '`', '(', ')', '[', ']', '{', '}', ',', ';':
			return true
		}
	}
	return false
}

var (
	evalSymlinksFn = filepath.EvalSymlinks
	statFn         = os.Stat
	sameFileFn     = os.SameFile
)

func cleanComponentDir(outAbs, compDir, repoAbs, localRepoDir string) error {
	rel, err := filepath.Rel(outAbs, compDir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("component directory %s is not strictly inside out directory %s", compDir, outAbs)
	}
	if err := checkNoOverlap(compDir, repoAbs, "repo"); err != nil {
		return err
	}
	var absLocal string
	if strings.TrimSpace(localRepoDir) != "" {
		absLocal, err = filepath.Abs(localRepoDir)
		if err != nil {
			return fmt.Errorf("resolve local-repo path: %w", err)
		}
		if err := checkNoOverlap(compDir, absLocal, "local-repo"); err != nil {
			return err
		}
	}

	evalRepo, err := evalPathOrAncestor(repoAbs)
	if err != nil {
		return fmt.Errorf("resolve repo path %s: %w", repoAbs, err)
	}
	var evalLocal string
	if absLocal != "" {
		evalLocal, err = evalPathOrAncestor(absLocal)
		if err != nil {
			return fmt.Errorf("resolve local-repo path %s: %w", absLocal, err)
		}
	}

	// Resolve symlinks on outAbs (or its nearest existing ancestor) before the
	// os.ErrNotExist early return below so a symlinked or dangling --out
	// pointing into --repo or --local-repo fails closed before WriteTree runs.
	evalOut, err := evalPathOrAncestor(outAbs)
	if err != nil {
		return fmt.Errorf("resolve out path %s: %w", outAbs, err)
	}
	evalCompFromOut := filepath.Join(evalOut, rel)
	if err := checkNoResolvedOverlap(compDir, evalCompFromOut, repoAbs, evalRepo, "repo"); err != nil {
		return err
	}
	if absLocal != "" {
		if err := checkNoResolvedOverlap(compDir, evalCompFromOut, absLocal, evalLocal, "local-repo"); err != nil {
			return err
		}
	}

	compExists := true
	cur := outAbs
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, seg)
		info, lstatErr := os.Lstat(cur)
		if errors.Is(lstatErr, os.ErrNotExist) {
			compExists = false
			break
		}
		if lstatErr != nil {
			return fmt.Errorf("stat %s: %w", cur, lstatErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to clean symlinked component path %s", cur)
		}
		if !info.IsDir() {
			return fmt.Errorf("refusing to clean non-directory component path %s", cur)
		}
	}

	if err := checkNoSameFileOverlap(compDir, evalCompFromOut, repoAbs, evalRepo, "repo"); err != nil {
		return err
	}
	if absLocal != "" {
		if err := checkNoSameFileOverlap(compDir, evalCompFromOut, absLocal, evalLocal, "local-repo"); err != nil {
			return err
		}
	}
	if !compExists {
		return nil
	}

	evalComp, evalErr := evalSymlinksFn(compDir)
	if evalErr != nil {
		return fmt.Errorf("resolve component directory %s: %w", compDir, evalErr)
	}
	if err := checkNoResolvedOverlap(compDir, evalComp, repoAbs, evalRepo, "repo"); err != nil {
		return err
	}
	if absLocal != "" {
		if err := checkNoResolvedOverlap(compDir, evalComp, absLocal, evalLocal, "local-repo"); err != nil {
			return err
		}
	}
	if evalComp != evalCompFromOut {
		if err := checkNoSameFileOverlap(compDir, evalComp, repoAbs, evalRepo, "repo"); err != nil {
			return err
		}
		if absLocal != "" {
			if err := checkNoSameFileOverlap(compDir, evalComp, absLocal, evalLocal, "local-repo"); err != nil {
				return err
			}
		}
	}

	if err := os.RemoveAll(compDir); err != nil {
		return fmt.Errorf("clean %s: %w", compDir, err)
	}
	return nil
}

func checkNoOverlap(compDir, target, label string) error {
	if isSameOrWithin(target, compDir) {
		return fmt.Errorf("refusing to clean %s because %s directory %s is inside it", compDir, label, target)
	}
	if isSameOrWithin(compDir, target) {
		return fmt.Errorf("refusing to stage into %s because it is inside %s directory %s", compDir, label, target)
	}
	return nil
}

func checkNoResolvedOverlap(compDir, evalComp, target, evalTarget, label string) error {
	if isSameOrWithin(evalTarget, evalComp) {
		return fmt.Errorf("refusing to clean %s because %s directory %s resolves inside it", compDir, label, target)
	}
	if isSameOrWithin(evalComp, evalTarget) {
		return fmt.Errorf("refusing to stage into %s because it resolves inside %s directory %s", compDir, label, target)
	}
	return nil
}

func checkNoSameFileOverlap(compDir, evalComp, target, evalTarget, label string) error {
	compInfo, compExists, err := statIfExists(evalComp)
	if err != nil {
		return fmt.Errorf("stat %s: %w", evalComp, err)
	}
	if compExists {
		// Detect target == compDir or target nested inside compDir on
		// case-insensitive filesystems or aliased mounts where path strings differ.
		same, err := matchesPathOrAncestor(evalTarget, compInfo)
		if err != nil {
			return err
		}
		if same {
			return fmt.Errorf("refusing to clean %s because %s directory %s is inside it", compDir, label, target)
		}
	}

	targetInfo, targetExists, err := statIfExists(evalTarget)
	if err != nil {
		return fmt.Errorf("stat %s: %w", evalTarget, err)
	}
	if targetExists {
		// Detect compDir == target or an existing ancestor of compDir (such as
		// outDir or exporter) inside target even before compDir is created.
		same, err := matchesPathOrAncestor(evalComp, targetInfo)
		if err != nil {
			return err
		}
		if same {
			return fmt.Errorf("refusing to stage into %s because it is inside %s directory %s", compDir, label, target)
		}
	}
	return nil
}

func statIfExists(path string) (os.FileInfo, bool, error) {
	info, err := statFn(path)
	if err == nil {
		return info, true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return nil, false, err
}

func matchesPathOrAncestor(path string, ref os.FileInfo) (bool, error) {
	cur := filepath.Clean(path)
	for {
		info, exists, err := statIfExists(cur)
		if err != nil {
			return false, fmt.Errorf("stat %s: %w", cur, err)
		}
		if exists && sameFileFn(info, ref) {
			return true, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false, nil
		}
		cur = parent
	}
}

func evalPathOrAncestor(path string) (string, error) {
	cur := filepath.Clean(path)
	var tail []string
	for {
		resolved, err := evalSymlinksFn(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if info, lerr := os.Lstat(cur); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("dangling symlink %s: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func isSameOrWithin(target, parent string) bool {
	rel, err := filepath.Rel(parent, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func extractChangelogEntry(markdown string, pr int, issue string) (string, error) {
	if !donationIssueRE.MatchString(issue) {
		return "", fmt.Errorf("invalid issue number %q: must be digits only", issue)
	}
	normalized := strings.ReplaceAll(markdown, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	heading := fmt.Sprintf("## Pull request %d", pr)
	startIdx := -1
	for i := 0; i < len(lines); {
		if fChar, fLen, _, _, ok := parseFenceOpen(lines[i]); ok {
			i = findFenceClose(lines, i+1, fChar, fLen) + 1
			continue
		}
		if matchesPRHeading(lines[i], pr) {
			startIdx = i
			break
		}
		i++
	}
	if startIdx < 0 {
		return "", fmt.Errorf("could not find %q section", heading)
	}

	chlogHeader := -1
	for i := startIdx + 1; i < len(lines); {
		if fChar, fLen, _, _, ok := parseFenceOpen(lines[i]); ok {
			i = findFenceClose(lines, i+1, fChar, fLen) + 1
			continue
		}
		if rest, ok := stripCommonMarkIndent(lines[i]); ok {
			if lvl := atxHeadingLevel(rest); lvl >= 1 && lvl <= 2 {
				break
			}
			if strings.TrimSpace(rest) == "### Changelog entry" {
				chlogHeader = i
				break
			}
		}
		i++
	}
	if chlogHeader < 0 {
		return "", fmt.Errorf("could not find ### Changelog entry under PR %d", pr)
	}

	fenceStart := -1
	fenceEnd := -1
	fenceIndent := 0
	for i := chlogHeader + 1; i < len(lines); i++ {
		if rest, ok := stripCommonMarkIndent(lines[i]); ok {
			if lvl := atxHeadingLevel(rest); lvl >= 1 && lvl <= 3 {
				break
			}
		}
		if fChar, fLen, indent, info, ok := parseFenceOpen(lines[i]); ok {
			closeIdx := findFenceClose(lines, i+1, fChar, fLen)
			if isYAMLFenceInfo(info) {
				fenceStart = i + 1
				fenceEnd = closeIdx
				fenceIndent = indent
				break
			}
			i = closeIdx
		}
	}
	if fenceStart < 0 {
		return "", fmt.Errorf("could not find yaml code fence in PR %d changelog section", pr)
	}
	if fenceEnd >= len(lines) {
		return "", fmt.Errorf("unclosed yaml code fence in PR %d changelog section", pr)
	}

	bodyLines := make([]string, 0, fenceEnd-fenceStart)
	for _, line := range lines[fenceStart:fenceEnd] {
		bodyLines = append(bodyLines, trimLeadingSpaces(line, fenceIndent))
	}
	body := strings.Join(bodyLines, "\n") + "\n"
	body = strings.ReplaceAll(body, "<donation-issue>", issue)
	return body, nil
}

func stripCommonMarkIndent(line string) (string, bool) {
	spaces := 0
	for spaces < len(line) && line[spaces] == ' ' {
		spaces++
		if spaces > 3 {
			return "", false
		}
	}
	return line[spaces:], true
}

func trimLeadingSpaces(line string, maxSpaces int) string {
	n := 0
	for n < maxSpaces && n < len(line) && line[n] == ' ' {
		n++
	}
	return line[n:]
}

// atxHeadingLevel returns the CommonMark ATX heading level (1-6) of a line
// whose leading 0-3 indentation spaces have already been stripped, or 0 if the
// line is not an ATX heading.
func atxHeadingLevel(rest string) int {
	n := 0
	for n < len(rest) && rest[n] == '#' {
		n++
		if n > 6 {
			return 0
		}
	}
	if n == 0 {
		return 0
	}
	if len(rest) == n || rest[n] == ' ' || rest[n] == '\t' {
		return n
	}
	return 0
}

func matchesPRHeading(line string, pr int) bool {
	rest, ok := stripCommonMarkIndent(line)
	if !ok {
		return false
	}
	heading := fmt.Sprintf("## Pull request %d", pr)
	suffix, ok := strings.CutPrefix(rest, heading)
	if !ok {
		return false
	}
	if suffix == "" {
		return true
	}
	return !isPRHeadingContinuationByte(suffix[0])
}

func isPRHeadingContinuationByte(b byte) bool {
	return (b >= '0' && b <= '9') ||
		(b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		b == '_' || b == '.' || b == '-' || b == '/'
}

func isYAMLFenceInfo(info string) bool {
	fields := strings.Fields(info)
	if len(fields) == 0 {
		return false
	}
	return strings.EqualFold(fields[0], "yaml") || strings.EqualFold(fields[0], "yml")
}

func parseFenceOpen(line string) (byte, int, int, string, bool) {
	rest, ok := stripCommonMarkIndent(line)
	if !ok || len(rest) < 3 {
		return 0, 0, 0, "", false
	}
	indent := len(line) - len(rest)
	ch := rest[0]
	if ch != '`' && ch != '~' {
		return 0, 0, 0, "", false
	}
	n := 0
	for n < len(rest) && rest[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, 0, "", false
	}
	info := rest[n:]
	if ch == '`' && strings.ContainsRune(info, '`') {
		return 0, 0, 0, "", false
	}
	return ch, n, indent, strings.TrimSpace(info), true
}

func findFenceClose(lines []string, start int, ch byte, minLen int) int {
	for i := start; i < len(lines); i++ {
		rest, ok := stripCommonMarkIndent(lines[i])
		if !ok {
			continue
		}
		trimmed := strings.TrimRight(rest, " \t")
		if len(trimmed) < minLen {
			continue
		}
		allMatch := true
		for j := 0; j < len(trimmed); j++ {
			if trimmed[j] != ch {
				allMatch = false
				break
			}
		}
		if allMatch {
			return i
		}
	}
	return len(lines)
}
