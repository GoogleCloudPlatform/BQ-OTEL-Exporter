// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// collectorV1ToV0MinorOffset is the upstream OpenTelemetry Collector release
// train offset between stable v1.X.Z modules (such as collector/component and
// collector/pdata) and unstable v0.(X+94).Z modules (such as
// collector/exporter/exporterhelper and collector/service). For example,
// Collector v0.167.0 pairs with v1.73.0 (73 + 94 == 167).
//
// Only the minor numbers and the prerelease suffix pair up across the two
// trains. Patch numbers move independently because upstream cuts patch
// releases for one train without the other, such as the beta-only v0.152.1
// next to v1.58.0 and v0.146.1 next to v1.52.0.
//
// Dependabot updates the stable go.opentelemetry.io/otel v1.x SDK/API family
// as an atomic group independently of the Collector release train: Go Minimal
// Version Selection upgrades those modules cleanly even when a pinned Collector
// release still declares an earlier v1.x family as its minimum requirement
// (currently Collector v0.167.0 and go.opentelemetry.io/otel v1.48.0 align).
// Checking go.mod directly ensures direct and indirect modules within each
// family never drift apart on partial edits or reverts.
const collectorV1ToV0MinorOffset = 94

// otelGoV0ModuleSets maps each pre-v1 go.opentelemetry.io/otel module to its
// release module set in the upstream opentelemetry-go versions.yaml (as of
// v1.48.0). Upstream tags every module of a set together at one version, so
// each set that go.mod requires must resolve to a single version, just like
// the stable-v1 set. A v0 go.opentelemetry.io/otel module that is missing from
// this map fails the alignment check until it is classified here.
var otelGoV0ModuleSets = map[string]string{
	"go.opentelemetry.io/otel/exporters/prometheus":               "experimental-metrics",
	"go.opentelemetry.io/otel/metric/x":                           "experimental-metrics",
	"go.opentelemetry.io/otel/sdk/metric/x":                       "experimental-metrics",
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc": "experimental-logs",
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp": "experimental-logs",
	"go.opentelemetry.io/otel/log/logtest":                        "experimental-logs",
	"go.opentelemetry.io/otel/sdk/log/logtest":                    "experimental-logs",
	"go.opentelemetry.io/otel/sdk/trace/x":                        "experimental-traces",
	"go.opentelemetry.io/otel/schema":                             "experimental-schema",
}

const semverPrereleaseIdentPattern = `(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)`

var semverPartsRE = regexp.MustCompile(
	`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(` +
		semverPrereleaseIdentPattern + `(?:\.` + semverPrereleaseIdentPattern + `)*))?$`,
)

type parsedModVersion struct {
	module          string
	version         string
	rawVersionStart int
	rawVersionEnd   int
	major           int
	minor           int
	patch           int
	prerelease      string
	line            int
}

type goModToken struct {
	raw   string
	start int
	end   int
}

func isGoModTokenDelimiter(line string, idx int) bool {
	if idx >= len(line) {
		return true
	}
	switch line[idx] {
	case ' ', '\t', '\r', '(', ')':
		return true
	case '/':
		return idx+1 < len(line) && line[idx+1] == '/'
	default:
		return false
	}
}

func lexGoModLineTokens(rawLine string, lineStart, lineNo int) ([]goModToken, error) {
	var tokens []goModToken
	for i := 0; i < len(rawLine); {
		switch rawLine[i] {
		case ' ', '\t', '\r':
			i++
		case '/':
			if i+1 < len(rawLine) && rawLine[i+1] == '/' {
				return tokens, nil
			}
			j := i + 1
			for !isGoModTokenDelimiter(rawLine, j) {
				j++
			}
			tokens = append(tokens, goModToken{raw: rawLine[i:j], start: lineStart + i, end: lineStart + j})
			i = j
		case '(', ')':
			tokens = append(tokens, goModToken{raw: rawLine[i : i+1], start: lineStart + i, end: lineStart + i + 1})
			i++
		case '"':
			j := i + 1
			closed := false
			for j < len(rawLine) {
				if rawLine[j] == '\\' {
					if j+1 >= len(rawLine) {
						break
					}
					j += 2
					continue
				}
				if rawLine[j] == '"' {
					j++
					closed = true
					break
				}
				j++
			}
			if !closed || !isGoModTokenDelimiter(rawLine, j) {
				return nil, fmt.Errorf("go.mod:%d: malformed quoted token %s in require entry",
					lineNo, strings.TrimRight(rawLine[i:], "\r"))
			}
			tokens = append(tokens, goModToken{raw: rawLine[i:j], start: lineStart + i, end: lineStart + j})
			i = j
		case '`':
			j := i + 1
			for j < len(rawLine) && rawLine[j] != '`' {
				j++
			}
			if j >= len(rawLine) || !isGoModTokenDelimiter(rawLine, j+1) {
				return nil, fmt.Errorf("go.mod:%d: malformed quoted token %s in require entry",
					lineNo, strings.TrimRight(rawLine[i:], "\r"))
			}
			j++
			tokens = append(tokens, goModToken{raw: rawLine[i:j], start: lineStart + i, end: lineStart + j})
			i = j
		default:
			j := i + 1
			for !isGoModTokenDelimiter(rawLine, j) {
				j++
			}
			tokens = append(tokens, goModToken{raw: rawLine[i:j], start: lineStart + i, end: lineStart + j})
			i = j
		}
	}
	return tokens, nil
}

func unquoteGoModToken(lineNo int, raw string) (string, error) {
	if strings.HasPrefix(raw, `"`) || strings.HasPrefix(raw, "`") {
		unquoted, err := strconv.Unquote(raw)
		if err != nil {
			return "", fmt.Errorf("go.mod:%d: malformed quoted token %s in require entry", lineNo, raw)
		}
		return unquoted, nil
	}
	if strings.ContainsAny(raw, "\"`") {
		return "", fmt.Errorf("go.mod:%d: malformed quoted token %s in require entry", lineNo, raw)
	}
	return raw, nil
}

func isOTelGoModule(module string) bool {
	return module == "go.opentelemetry.io/otel" || strings.HasPrefix(module, "go.opentelemetry.io/otel/")
}

func isCollectorModule(module string) bool {
	return module == "go.opentelemetry.io/collector" || strings.HasPrefix(module, "go.opentelemetry.io/collector/")
}

// parseSemverParts splits a vMAJOR.MINOR.PATCH[-PRERELEASE] module version.
func parseSemverParts(ver string) (parts [3]int, prerelease string, ok bool) {
	m := semverPartsRE.FindStringSubmatch(ver)
	if m == nil {
		return parts, "", false
	}
	for i := range parts {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return parts, "", false
		}
		parts[i] = n
	}
	return parts, m[4], true
}

func peekGoModDirective(rawLine string) (directive, rest string) {
	i := 0
	for i < len(rawLine) && (rawLine[i] == ' ' || rawLine[i] == '\t' || rawLine[i] == '\r') {
		i++
	}
	if i >= len(rawLine) || (rawLine[i] == '/' && i+1 < len(rawLine) && rawLine[i+1] == '/') {
		return "", ""
	}
	j := i
	for !isGoModTokenDelimiter(rawLine, j) {
		j++
	}
	return rawLine[i:j], rawLine[j:]
}

func opensGoModMultilineBlock(rest string) bool {
	trimmed := strings.TrimLeft(rest, " \t\r")
	if !strings.HasPrefix(trimmed, "(") {
		return false
	}
	afterParen := strings.TrimLeft(trimmed[1:], " \t\r")
	return afterParen == "" || strings.HasPrefix(afterParen, "//")
}

// goModDirectiveArticle returns the indefinite article ("a" or "an") for a
// go.mod directive.
func goModDirectiveArticle(directive string) string {
	if directive == "" {
		return "a"
	}
	switch strings.ToLower(directive[:1]) {
	case "a", "e", "i", "o", "u":
		return "an"
	default:
		return "a"
	}
}

// parseGoModRequires returns the require entries of goModText whose versions
// have the vMAJOR.MINOR.PATCH[-PRERELEASE] form. It accepts every require
// spelling the go command accepts ("require (", "require(", space- or
// tab-separated single lines, quoted module paths) and fails closed on
// malformed require entries and on go.opentelemetry.io/ modules whose version
// does not parse, so an OpenTelemetry requirement can never silently escape
// the alignment checks. Outside require blocks, only the leading directive
// token is peeked so non-require directives and blocks (retract, exclude,
// replace, ...) with bracketed or quoted arguments are skipped without strict
// require lexing. Other modules with versions outside vMAJOR.MINOR.PATCH form
// (such as +incompatible releases) are skipped.
func parseGoModRequires(goModText string) ([]parsedModVersion, error) {
	inBlock := false
	inOtherBlock := false
	blockStart := 0
	otherBlockStart := 0
	otherBlockDirective := ""
	var out []parsedModVersion

	addEntry := func(lineNo int, fields []goModToken) error {
		if len(fields) != 2 || fields[0].raw == "(" || fields[0].raw == ")" || fields[1].raw == "(" || fields[1].raw == ")" {
			rawJoined := make([]string, len(fields))
			for i, f := range fields {
				rawJoined[i] = f.raw
			}
			return fmt.Errorf("go.mod:%d: malformed require entry %q", lineNo, strings.Join(rawJoined, " "))
		}
		mod, err := unquoteGoModToken(lineNo, fields[0].raw)
		if err != nil {
			return err
		}
		ver, err := unquoteGoModToken(lineNo, fields[1].raw)
		if err != nil {
			return err
		}
		parts, prerelease, ok := parseSemverParts(ver)
		if !ok {
			if strings.HasPrefix(mod, "go.opentelemetry.io/") {
				return fmt.Errorf("go.mod:%d: cannot parse version %q of %s; OpenTelemetry requirements must use vMAJOR.MINOR.PATCH[-PRERELEASE]",
					lineNo, ver, mod)
			}
			return nil
		}
		out = append(out, parsedModVersion{
			module:          mod,
			version:         ver,
			rawVersionStart: fields[1].start,
			rawVersionEnd:   fields[1].end,
			major:           parts[0],
			minor:           parts[1],
			patch:           parts[2],
			prerelease:      prerelease,
			line:            lineNo,
		})
		return nil
	}

	lineNo := 0
	for lineStart := 0; lineStart <= len(goModText); {
		lineNo++
		nlOffset := strings.IndexByte(goModText[lineStart:], '\n')
		var rawLine string
		var nextStart int
		if nlOffset < 0 {
			rawLine = goModText[lineStart:]
			nextStart = len(goModText) + 1
		} else {
			rawLine = goModText[lineStart : lineStart+nlOffset]
			nextStart = lineStart + nlOffset + 1
		}

		if inOtherBlock {
			lineStart = nextStart
			trimmed := strings.TrimLeft(rawLine, " \t\r")
			if strings.HasPrefix(trimmed, ")") {
				afterParen := strings.TrimLeft(trimmed[1:], " \t\r")
				if afterParen != "" && !strings.HasPrefix(afterParen, "//") {
					return nil, fmt.Errorf("go.mod:%d: unexpected tokens after the closing paren of %s %s block", lineNo, goModDirectiveArticle(otherBlockDirective), otherBlockDirective)
				}
				inOtherBlock = false
			}
			continue
		}
		if !inBlock {
			directive, rest := peekGoModDirective(rawLine)
			if directive != "require" {
				lineStart = nextStart
				if directive != "" && opensGoModMultilineBlock(rest) {
					inOtherBlock = true
					otherBlockStart = lineNo
					otherBlockDirective = directive
				}
				continue
			}
		}

		fields, err := lexGoModLineTokens(rawLine, lineStart, lineNo)
		if err != nil {
			return nil, err
		}
		lineStart = nextStart
		if len(fields) == 0 {
			continue
		}
		if inBlock {
			if fields[0].raw == ")" {
				if len(fields) != 1 {
					return nil, fmt.Errorf("go.mod:%d: unexpected tokens after the closing paren of a require block", lineNo)
				}
				inBlock = false
				continue
			}
			if err := addEntry(lineNo, fields); err != nil {
				return nil, err
			}
			continue
		}
		if fields[0].raw != "require" {
			continue
		}
		if len(fields) > 1 && fields[1].raw == "(" {
			if len(fields) == 3 && fields[2].raw == ")" {
				continue
			}
			if len(fields) != 2 {
				return nil, fmt.Errorf("go.mod:%d: a require block must open with %q on its own line", lineNo, "require (")
			}
			inBlock, blockStart = true, lineNo
			continue
		}
		if err := addEntry(lineNo, fields[1:]); err != nil {
			return nil, err
		}
	}
	if inBlock {
		return nil, fmt.Errorf("go.mod:%d: unterminated require block", blockStart)
	}
	if inOtherBlock {
		return nil, fmt.Errorf("go.mod:%d: unterminated %s block", otherBlockStart, otherBlockDirective)
	}
	return out, nil
}

func replaceModVersionToken(goModText string, target parsedModVersion, newVer string) (string, error) {
	if target.rawVersionStart < 0 || target.rawVersionEnd <= target.rawVersionStart || target.rawVersionEnd > len(goModText) {
		return "", fmt.Errorf("invalid version token span [%d:%d] for %s (len=%d)",
			target.rawVersionStart, target.rawVersionEnd, target.module, len(goModText))
	}
	rawTok := goModText[target.rawVersionStart:target.rawVersionEnd]
	replacement := newVer
	if strings.HasPrefix(rawTok, `"`) {
		replacement = strconv.Quote(newVer)
	} else if strings.HasPrefix(rawTok, "`") {
		replacement = "`" + newVer + "`"
	}
	if replacement == rawTok {
		return "", fmt.Errorf("replacement version %s did not change raw token %s", replacement, rawTok)
	}
	return goModText[:target.rawVersionStart] + replacement + goModText[target.rawVersionEnd:], nil
}

func mutateFirstOTelV1PatchSkew(goModText string) (mutated, oldVer, newVer string, err error) {
	entries, err := parseGoModRequires(goModText)
	if err != nil {
		return "", "", "", fmt.Errorf("parseGoModRequires: %w", err)
	}
	var target *parsedModVersion
	for i := range entries {
		e := &entries[i]
		if isOTelGoModule(e.module) && e.major == 1 {
			target = e
			break
		}
	}
	if target == nil {
		return "", "", "", fmt.Errorf("expected at least one v1.x go.opentelemetry.io/otel module")
	}
	newVer = fmt.Sprintf("v%d.%d.%d", target.major, target.minor, target.patch+1)
	if target.prerelease != "" {
		newVer += "-" + target.prerelease
	}
	mutated, err = replaceModVersionToken(goModText, *target, newVer)
	if err != nil {
		return "", "", "", err
	}
	return mutated, target.version, newVer, nil
}

// checkOTelGoModAlignment reports version-alignment problems among the
// OpenTelemetry modules that goModText requires:
//
//   - every stable v1 go.opentelemetry.io/otel module shares one version;
//   - every v0 go.opentelemetry.io/otel module shares one version with the
//     other members of its upstream module set (see otelGoV0ModuleSets);
//   - the v0 and the v1 go.opentelemetry.io/collector modules each share one
//     version, and the two trains pair up (see collectorV1ToV0MinorOffset);
//   - otel or collector modules that fit none of these families (an unmapped
//     v0 otel module, or any v2+ major) are reported instead of skipped.
//
// go.opentelemetry.io/contrib, go.opentelemetry.io/auto and
// go.opentelemetry.io/proto modules follow their own release trains and are
// intentionally not checked here.
func checkOTelGoModAlignment(goModText string) []string {
	entries, err := parseGoModRequires(goModText)
	if err != nil {
		return []string{err.Error()}
	}

	var (
		otelV1ByVersion      = map[string][]string{}
		otelV0BySet          = map[string]map[string][]string{}
		collectorV0ByVersion = map[string][]string{}
		collectorV1ByVersion = map[string][]string{}
		collectorV0Sample    *parsedModVersion
		collectorV1Sample    *parsedModVersion
		unclassified         []string
	)

	for _, e := range entries {
		switch {
		case isOTelGoModule(e.module) && e.major == 1:
			otelV1ByVersion[e.version] = append(otelV1ByVersion[e.version], e.module)
		case isOTelGoModule(e.module) && e.major == 0 && otelGoV0ModuleSets[e.module] != "":
			set := otelGoV0ModuleSets[e.module]
			if otelV0BySet[set] == nil {
				otelV0BySet[set] = map[string][]string{}
			}
			otelV0BySet[set][e.version] = append(otelV0BySet[set][e.version], e.module)
		case isCollectorModule(e.module) && e.major == 0:
			collectorV0ByVersion[e.version] = append(collectorV0ByVersion[e.version], e.module)
			if collectorV0Sample == nil {
				cp := e
				collectorV0Sample = &cp
			}
		case isCollectorModule(e.module) && e.major == 1:
			collectorV1ByVersion[e.version] = append(collectorV1ByVersion[e.version], e.module)
			if collectorV1Sample == nil {
				cp := e
				collectorV1Sample = &cp
			}
		case isOTelGoModule(e.module) || isCollectorModule(e.module):
			unclassified = append(unclassified, fmt.Sprintf(
				"go.mod:%d: %s %s fits no OpenTelemetry alignment family (stable v1 otel, a v0 otel module set listed in otelGoV0ModuleSets, or the v0/v1 Collector trains); classify it before requiring it",
				e.line, e.module, e.version))
		}
	}

	var problems []string
	if len(otelV1ByVersion) == 0 {
		problems = append(problems, "go.mod contains no stable v1.x go.opentelemetry.io/otel modules")
	} else if len(otelV1ByVersion) > 1 {
		problems = append(problems, fmt.Sprintf(
			"stable v1.x go.opentelemetry.io/otel modules in go.mod must share a single version, found %d versions: %s",
			len(otelV1ByVersion), formatVersionBuckets(otelV1ByVersion)))
	}

	for _, set := range slices.Sorted(maps.Keys(otelV0BySet)) {
		if byVersion := otelV0BySet[set]; len(byVersion) > 1 {
			problems = append(problems, fmt.Sprintf(
				"v0.x go.opentelemetry.io/otel modules in upstream module set %q must share a single version, found %d versions: %s",
				set, len(byVersion), formatVersionBuckets(byVersion)))
		}
	}

	if len(collectorV0ByVersion) == 0 {
		problems = append(problems, "go.mod contains no v0.x go.opentelemetry.io/collector modules")
	} else if len(collectorV0ByVersion) > 1 {
		problems = append(problems, fmt.Sprintf(
			"v0.x go.opentelemetry.io/collector modules in go.mod must share a single version, found %d versions: %s",
			len(collectorV0ByVersion), formatVersionBuckets(collectorV0ByVersion)))
	}

	if len(collectorV1ByVersion) == 0 {
		problems = append(problems, "go.mod contains no v1.x go.opentelemetry.io/collector modules")
	} else if len(collectorV1ByVersion) > 1 {
		problems = append(problems, fmt.Sprintf(
			"v1.x go.opentelemetry.io/collector modules in go.mod must share a single version, found %d versions: %s",
			len(collectorV1ByVersion), formatVersionBuckets(collectorV1ByVersion)))
	}

	if len(collectorV0ByVersion) == 1 && len(collectorV1ByVersion) == 1 && collectorV0Sample != nil && collectorV1Sample != nil {
		wantV0Minor := collectorV1Sample.minor + collectorV1ToV0MinorOffset
		if collectorV0Sample.minor != wantV0Minor || collectorV0Sample.prerelease != collectorV1Sample.prerelease {
			want := fmt.Sprintf("v0.%d.x", wantV0Minor)
			if collectorV1Sample.prerelease != "" {
				want += "-" + collectorV1Sample.prerelease
			}
			problems = append(problems, fmt.Sprintf(
				"go.opentelemetry.io/collector v0/v1 release train mismatch: %s (%s) does not pair with %s (%s); expected %s",
				collectorV0Sample.module, collectorV0Sample.version,
				collectorV1Sample.module, collectorV1Sample.version,
				want))
		}
	}

	return append(problems, unclassified...)
}

func formatVersionBuckets(buckets map[string][]string) string {
	vers := make([]string, 0, len(buckets))
	for v := range buckets {
		vers = append(vers, v)
	}
	slices.Sort(vers)
	parts := make([]string, 0, len(vers))
	for _, v := range vers {
		mods := slices.Clone(buckets[v])
		slices.Sort(mods)
		parts = append(parts, fmt.Sprintf("%s (%s)", v, strings.Join(mods, ", ")))
	}
	return strings.Join(parts, "; ")
}

func TestOTelAndCollectorGoModVersionAlignment(t *testing.T) {
	liveGoMod := testsupport.ReadRepoText(t, "go.mod")
	if problems := checkOTelGoModAlignment(liveGoMod); len(problems) > 0 {
		t.Fatalf("go.mod OpenTelemetry / Collector version alignment check failed:\n%s",
			strings.Join(problems, "\n"))
	}

	// Dynamic, version-agnostic live go.mod mutation: bump the patch number of
	// the first parsed v1.x go.opentelemetry.io/otel requirement so this guard
	// stays verified against live go.mod across all future Dependabot bumps
	// without hardcoding any current version literal.
	t.Run("live_go_mod_dynamic_otel_v1_patch_skew_rejected", func(t *testing.T) {
		mutated, oldVer, newVer, err := mutateFirstOTelV1PatchSkew(liveGoMod)
		if err != nil {
			t.Fatalf("mutateFirstOTelV1PatchSkew(live go.mod): %v", err)
		}
		probs := checkOTelGoModAlignment(mutated)
		if len(probs) == 0 || !strings.Contains(probs[0], "stable v1.x go.opentelemetry.io/otel modules") {
			t.Fatalf("expected dynamic live go.mod skew (%s -> %s) to fail, got %v",
				oldVer, newVer, probs)
		}
	})

	// Self-contained aligned fixture so deterministic negative-mutation subtests
	// never break when Dependabot bumps versions in live go.mod.
	const fixtureGoMod = `module github.com/GoogleCloudPlatform/BQ-OTEL-Exporter

go 1.26.0

require (
	go.opentelemetry.io/collector/component v1.72.0
	go.opentelemetry.io/collector/exporter v1.72.0
	go.opentelemetry.io/collector/exporter/exporterhelper v0.166.0
	go.opentelemetry.io/collector/pdata v1.72.0
	go.opentelemetry.io/collector/service v0.166.0
	go.opentelemetry.io/otel v1.48.0
	go.opentelemetry.io/otel/metric v1.48.0
	go.opentelemetry.io/otel/sdk/metric v1.48.0
)

require (
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/collector/consumer v1.72.0 // indirect
	go.opentelemetry.io/collector/internal/telemetry v0.166.0 // indirect
	go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc v0.24.0 // indirect
	go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp v0.24.0 // indirect
	go.opentelemetry.io/otel/exporters/prometheus v0.70.0 // indirect
	go.opentelemetry.io/otel/sdk v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
)
`
	if probs := checkOTelGoModAlignment(fixtureGoMod); len(probs) > 0 {
		t.Fatalf("baseline fixtureGoMod unexpectedly failed alignment check: %v", probs)
	}

	// mutateFixture applies a ReplaceAll-style edit and fails loudly when the
	// edit matches nothing, so no subtest silently checks the unmodified
	// fixture.
	mutateFixture := func(t *testing.T, base, old, replacement string) string {
		t.Helper()
		mutated := strings.ReplaceAll(base, old, replacement)
		if mutated == base {
			t.Fatalf("fixture mutation %q -> %q matched nothing", old, replacement)
		}
		return mutated
	}

	t.Run("rejects_indirect_otel_v1_version_skew", func(t *testing.T) {
		mutated := strings.Replace(fixtureGoMod,
			"go.opentelemetry.io/otel/trace v1.48.0",
			"go.opentelemetry.io/otel/trace v1.47.0", 1)
		probs := checkOTelGoModAlignment(mutated)
		if len(probs) == 0 || !strings.Contains(probs[0], "stable v1.x go.opentelemetry.io/otel modules") {
			t.Fatalf("expected otel v1 skew to fail checkOTelGoModAlignment, got %v", probs)
		}
	})

	t.Run("rejects_direct_otel_v1_revert_against_indirects", func(t *testing.T) {
		mutated := strings.Replace(fixtureGoMod,
			"\tgo.opentelemetry.io/otel v1.48.0\n",
			"\tgo.opentelemetry.io/otel v1.47.0\n", 1)
		probs := checkOTelGoModAlignment(mutated)
		if len(probs) == 0 || !strings.Contains(probs[0], "v1.47.0") || !strings.Contains(probs[0], "v1.48.0") {
			t.Fatalf("expected direct otel revert to fail checkOTelGoModAlignment, got %v", probs)
		}
	})

	t.Run("rejects_collector_v0_version_skew", func(t *testing.T) {
		mutated := strings.Replace(fixtureGoMod,
			"go.opentelemetry.io/collector/service v0.166.0",
			"go.opentelemetry.io/collector/service v0.165.0", 1)
		probs := checkOTelGoModAlignment(mutated)
		if len(probs) == 0 || !strings.Contains(probs[0], "v0.x go.opentelemetry.io/collector modules") {
			t.Fatalf("expected collector v0 skew to fail checkOTelGoModAlignment, got %v", probs)
		}
	})

	t.Run("rejects_collector_v1_version_skew_and_train_mismatch", func(t *testing.T) {
		mutated := strings.Replace(fixtureGoMod,
			"go.opentelemetry.io/collector/pdata v1.72.0",
			"go.opentelemetry.io/collector/pdata v1.71.0", 1)
		probs := checkOTelGoModAlignment(mutated)
		if len(probs) == 0 || !strings.Contains(probs[0], "v1.x go.opentelemetry.io/collector modules") {
			t.Fatalf("expected collector v1 skew to fail checkOTelGoModAlignment, got %v", probs)
		}

		// Uniformly shifting all v1.72.0 collector modules in the fixture to
		// v1.71.0 while leaving v0.166.0 intact must trip the release-train
		// pairing check.
		trainMismatch := strings.ReplaceAll(fixtureGoMod, " v1.72.0", " v1.71.0")
		trainProbs := checkOTelGoModAlignment(trainMismatch)
		if len(trainProbs) == 0 || !strings.Contains(trainProbs[0], "release train mismatch") {
			t.Fatalf("expected collector v0/v1 train mismatch to fail, got %v", trainProbs)
		}
	})

	t.Run("accepts_collector_patch_releases_on_either_train", func(t *testing.T) {
		for name, mutated := range map[string]string{
			"beta_only_patch":   mutateFixture(t, fixtureGoMod, " v0.166.0", " v0.166.1"),
			"stable_only_patch": mutateFixture(t, fixtureGoMod, " v1.72.0", " v1.72.1"),
			// Released upstream pairing with a beta-only patch.
			"upstream_v1.58.0_with_v0.152.1": mutateFixture(t,
				mutateFixture(t, fixtureGoMod, " v1.72.0", " v1.58.0"), " v0.166.0", " v0.152.1"),
		} {
			if probs := checkOTelGoModAlignment(mutated); len(probs) > 0 {
				t.Errorf("%s: expected an upstream-style Collector patch release to align, got %v", name, probs)
			}
		}
	})

	t.Run("rejects_collector_prerelease_train_mismatch", func(t *testing.T) {
		v0RC := mutateFixture(t, fixtureGoMod, " v0.166.0", " v0.166.0-rc.1")
		v1RC := mutateFixture(t, fixtureGoMod, " v1.72.0", " v1.72.0-rc.1")
		for name, mutated := range map[string]string{"v0_only_rc": v0RC, "v1_only_rc": v1RC} {
			probs := checkOTelGoModAlignment(mutated)
			if len(probs) == 0 || !strings.Contains(probs[0], "release train mismatch") {
				t.Errorf("%s: expected a Collector prerelease on one train only to fail, got %v", name, probs)
			}
		}
		bothRC := mutateFixture(t, v0RC, " v1.72.0", " v1.72.0-rc.1")
		if probs := checkOTelGoModAlignment(bothRC); len(probs) > 0 {
			t.Errorf("expected matching Collector prereleases on both trains to align, got %v", probs)
		}
	})

	t.Run("parses_prerelease_versions", func(t *testing.T) {
		const line = "require go.opentelemetry.io/collector/service v0.166.0-rc.1\n"
		entries, err := parseGoModRequires(line)
		if err != nil {
			t.Fatalf("parseGoModRequires: %v", err)
		}
		wantStart := strings.Index(line, "v0.166.0-rc.1")
		want := parsedModVersion{
			module:          "go.opentelemetry.io/collector/service",
			version:         "v0.166.0-rc.1",
			rawVersionStart: wantStart,
			rawVersionEnd:   wantStart + len("v0.166.0-rc.1"),
			minor:           166,
			prerelease:      "rc.1",
			line:            1,
		}
		if len(entries) != 1 || entries[0] != want {
			t.Fatalf("parseGoModRequires = %+v, want [%+v]", entries, want)
		}

		for _, valid := range []struct {
			ver  string
			want string
		}{
			{"v0.166.0-rc.1", "rc.1"},
			{"v0.70.0-rc.0", "rc.0"},
			{"v0.70.0-01a", "01a"},
			{"v0.0.0-20260102150405-012345abcdef", "20260102150405-012345abcdef"},
			{"v1.48.1-0.20260102150405-012345abcdef", "0.20260102150405-012345abcdef"},
		} {
			_, gotPre, ok := parseSemverParts(valid.ver)
			if !ok || gotPre != valid.want {
				t.Errorf("parseSemverParts(%q) = (%q, %v), want (%q, true)", valid.ver, gotPre, ok, valid.want)
			}
		}

		for _, invalid := range []string{
			"v0.70.0-rc..1",
			"v0.70.0-.rc1",
			"v0.70.0-rc1.",
			"v0.70.0-",
			"v0.70.0-01",
			"v0.70.0-rc.01",
		} {
			if _, _, ok := parseSemverParts(invalid); ok {
				t.Errorf("parseSemverParts(%q) unexpectedly succeeded", invalid)
			}
			probs := checkOTelGoModAlignment(mutateFixture(t, fixtureGoMod,
				"go.opentelemetry.io/otel/exporters/prometheus v0.70.0",
				"go.opentelemetry.io/otel/exporters/prometheus "+invalid))
			if len(probs) != 1 || !strings.Contains(probs[0], "cannot parse version") {
				t.Errorf("checkOTelGoModAlignment(%s) = %v, want single cannot parse version error", invalid, probs)
			}
		}
	})

	t.Run("dynamic_patch_skew_mutates_quoted_tabbed_crlf_and_comment_decoy_requires", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			goMod       string
			wantMutated string
			wantOldVer  string
			wantNewVer  string
		}{
			{
				name: "quoted_module_path",
				goMod: mutateFixture(t, fixtureGoMod,
					"\tgo.opentelemetry.io/otel v1.48.0\n",
					"\t\"go.opentelemetry.io/otel\" v1.48.0\n"),
				wantMutated: mutateFixture(t, fixtureGoMod,
					"\tgo.opentelemetry.io/otel v1.48.0\n",
					"\t\"go.opentelemetry.io/otel\" v1.48.1\n"),
				wantOldVer: "v1.48.0",
				wantNewVer: "v1.48.1",
			},
			{
				name: "quoted_module_and_quoted_version_with_tabs",
				goMod: mutateFixture(t, fixtureGoMod,
					"\tgo.opentelemetry.io/otel v1.48.0\n",
					"\t\"go.opentelemetry.io/otel\"\t\t\"v1.48.0\"\n"),
				wantMutated: mutateFixture(t, fixtureGoMod,
					"\tgo.opentelemetry.io/otel v1.48.0\n",
					"\t\"go.opentelemetry.io/otel\"\t\t\"v1.48.1\"\n"),
				wantOldVer: "v1.48.0",
				wantNewVer: "v1.48.1",
			},
			{
				name: "crlf_with_leading_comment_decoy",
				goMod: strings.ReplaceAll(
					"// Decoy comment: go.opentelemetry.io/otel v1.48.0 must not be edited.\n"+
						mutateFixture(t, fixtureGoMod,
							"\tgo.opentelemetry.io/otel v1.48.0\n",
							"\t\"go.opentelemetry.io/otel\"   v1.48.0\n"),
					"\n", "\r\n"),
				wantMutated: strings.ReplaceAll(
					"// Decoy comment: go.opentelemetry.io/otel v1.48.0 must not be edited.\n"+
						mutateFixture(t, fixtureGoMod,
							"\tgo.opentelemetry.io/otel v1.48.0\n",
							"\t\"go.opentelemetry.io/otel\"   v1.48.1\n"),
					"\n", "\r\n"),
				wantOldVer: "v1.48.0",
				wantNewVer: "v1.48.1",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if probs := checkOTelGoModAlignment(tc.goMod); len(probs) > 0 {
					t.Fatalf("baseline unexpectedly failed: %v", probs)
				}
				mutated, oldVer, newVer, err := mutateFirstOTelV1PatchSkew(tc.goMod)
				if err != nil {
					t.Fatalf("mutateFirstOTelV1PatchSkew: %v", err)
				}
				if oldVer != tc.wantOldVer || newVer != tc.wantNewVer {
					t.Fatalf("versions = (%q -> %q), want (%q -> %q)", oldVer, newVer, tc.wantOldVer, tc.wantNewVer)
				}
				if mutated != tc.wantMutated {
					t.Fatalf("mutated go.mod mismatch:\ngot:\n%q\nwant:\n%q", mutated, tc.wantMutated)
				}
				probs := checkOTelGoModAlignment(mutated)
				if len(probs) == 0 || !strings.Contains(probs[0], "stable v1.x go.opentelemetry.io/otel modules") {
					t.Fatalf("expected mutated skew (%s -> %s) to fail alignment, got %v\nmutated:\n%s",
						oldVer, newVer, probs, mutated)
				}
			})
		}
	})

	t.Run("accepts_retract_exclude_and_replace_directives", func(t *testing.T) {
		type wantRetract struct {
			Low  string
			High string
		}
		cases := []struct {
			name        string
			directive   string
			wantRetract []wantRetract
		}{
			{
				name:        "single_line_retract_range",
				directive:   `retract ["v1.2.0", "v1.2.1"] // bad builds`,
				wantRetract: []wantRetract{{Low: "v1.2.0", High: "v1.2.1"}},
			},
			{
				name:        "single_line_retract_range_spaced_brackets",
				directive:   `retract [ "v1.2.0", "v1.2.1" ]`,
				wantRetract: []wantRetract{{Low: "v1.2.0", High: "v1.2.1"}},
			},
			{
				name: "multiline_retract_block",
				directive: "retract (\n" +
					"\t// ) comment inside retract block\n" +
					"\t[\"v1.3.0\", \"v1.3.1\"] // bad\n" +
					"\tv1.4.0\n" +
					")",
				wantRetract: []wantRetract{
					{Low: "v1.3.0", High: "v1.3.1"},
					{Low: "v1.4.0", High: "v1.4.0"},
				},
			},
			{
				name: "glued_paren_retract_block_and_empty_retract",
				directive: "retract()\nretract ()\nretract(\n" +
					"\t[\"v1.5.0\", \"v1.5.1\"]\n" +
					")",
				wantRetract: []wantRetract{{Low: "v1.5.0", High: "v1.5.1"}},
			},
			{
				name: "exclude_and_replace_blocks_and_single_lines",
				directive: "exclude go.opentelemetry.io/otel v1.46.0\n" +
					"exclude (\n" +
					"\tgo.opentelemetry.io/otel v1.47.0\n" +
					")\n" +
					"replace example.com/a v1.0.0 => \"./a(b)\"\n" +
					"replace (\n" +
					"\tgo.opentelemetry.io/otel/trace v1.47.0 => ./local/trace\n" +
					")",
			},
			{
				name:      "ignore_block_with_require_entry",
				directive: "ignore (\n\trequire\n)",
			},
			{
				name:      "exclude_block_with_comment_decoy_and_require_entry",
				directive: "exclude (\n\t// ) decoy\n\trequire v1.0.0\n)",
			},
			{
				name: "empty_retract_after_closed_retract_block",
				directive: "retract (\n" +
					"\tv1.5.0\n" +
					")\nretract()\nretract ()",
				wantRetract: []wantRetract{{Low: "v1.5.0", High: "v1.5.0"}},
			},
			{
				name:      "exclude_block_with_opening_comment_and_require_entry",
				directive: "exclude ( // note\n\trequire v1.0.0\n)",
			},
			{
				name:        "retract_block_with_indented_closing_paren",
				directive:   "retract (\n\tv1.0.0\n\t)",
				wantRetract: []wantRetract{{Low: "v1.0.0", High: "v1.0.0"}},
			},
			{
				name:        "retract_block_with_trailing_comment_after_closing_paren",
				directive:   "retract (\n\tv1.0.0\n) // done",
				wantRetract: []wantRetract{{Low: "v1.0.0", High: "v1.0.0"}},
			},
		}

		goBin, goLookErr := exec.LookPath("go")
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				checkAlignedAndSkew := func(t *testing.T, alignedSuffix, skewSuffix string) {
					t.Helper()
					withDirectives := fixtureGoMod + "\n" + tc.directive + "\n" + alignedSuffix
					if probs := checkOTelGoModAlignment(withDirectives); len(probs) > 0 {
						t.Fatalf("expected valid non-require directives to align, got %v", probs)
					}

					skewAfterDirectives := fixtureGoMod + "\n" + tc.directive + "\n" + skewSuffix
					skewProbs := checkOTelGoModAlignment(skewAfterDirectives)
					if len(skewProbs) == 0 || !strings.Contains(skewProbs[0], "stable v1.x go.opentelemetry.io/otel modules") ||
						!strings.Contains(skewProbs[0], "go.opentelemetry.io/otel/log") {
						t.Fatalf("expected skew after non-require directives to fail alignment, got %v", skewProbs)
					}

					if goLookErr != nil {
						t.Log("go binary not in PATH; skipping go mod edit -json cross-check")
						return
					}
					modPath := filepath.Join(t.TempDir(), "go.mod")
					if err := os.WriteFile(modPath, []byte(withDirectives), 0o600); err != nil {
						t.Fatal(err)
					}
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					cmd := newBoundedCommand(ctx, goBin, "mod", "edit", "-json", modPath)
					out, err := cmd.CombinedOutput()
					if err != nil {
						failIfBoundedCommandTimedOut(ctx, t, "go mod edit -json", err, out)
						t.Fatalf("go mod edit -json failed on valid fixture: %v\n%s", err, out)
					}
					var parsed struct {
						Require []struct {
							Path    string `json:"Path"`
							Version string `json:"Version"`
						} `json:"Require"`
						Retract []struct {
							Low  string `json:"Low"`
							High string `json:"High"`
						} `json:"Retract"`
					}
					if err := json.Unmarshal(out, &parsed); err != nil {
						t.Fatalf("decoding go mod edit -json output: %v\n%s", err, out)
					}
					gotEntries, err := parseGoModRequires(withDirectives)
					if err != nil {
						t.Fatalf("parseGoModRequires: %v", err)
					}
					var gotPairs []string
					for _, e := range gotEntries {
						gotPairs = append(gotPairs, e.module+"@"+e.version)
					}
					var wantPairs []string
					for _, r := range parsed.Require {
						if _, _, ok := parseSemverParts(r.Version); ok {
							wantPairs = append(wantPairs, r.Path+"@"+r.Version)
						}
					}
					if !slices.Equal(gotPairs, wantPairs) {
						t.Fatalf("parseGoModRequires pairs = %v, go mod edit -json = %v", gotPairs, wantPairs)
					}
					var gotRetracts []wantRetract
					for _, r := range parsed.Retract {
						gotRetracts = append(gotRetracts, wantRetract{Low: r.Low, High: r.High})
					}
					if !slices.Equal(gotRetracts, tc.wantRetract) {
						t.Fatalf("go mod edit -json Retract = %+v, want %+v", gotRetracts, tc.wantRetract)
					}
				}

				checkAlignedAndSkew(t,
					"require(\n\tgo.opentelemetry.io/otel/log v1.48.0\n)\n",
					"require(\n\tgo.opentelemetry.io/otel/log v1.47.0\n)\n")
				checkAlignedAndSkew(t,
					"\trequire go.opentelemetry.io/otel/log v1.48.0\n",
					"\trequire go.opentelemetry.io/otel/log v1.47.0\n")
			})
		}
	})

	t.Run("accepts_empty_require_blocks_and_rejects_inline_nonempty_block", func(t *testing.T) {
		withEmptyBlocks := "require()\nrequire ()\nrequire (   ) // empty\nrequire (\n)\nrequire(\n)\n" + fixtureGoMod
		if probs := checkOTelGoModAlignment(withEmptyBlocks); len(probs) > 0 {
			t.Fatalf("expected empty require() blocks to pass alignment check, got %v", probs)
		}
		inlineNonEmpty := fixtureGoMod + "\nrequire ( go.opentelemetry.io/otel/log v1.47.0 )\n"
		probs := checkOTelGoModAlignment(inlineNonEmpty)
		if len(probs) != 1 || !strings.Contains(probs[0], `a require block must open with "require (" on its own line`) {
			t.Fatalf("expected inline non-empty require block to fail closed, got %v", probs)
		}
	})

	t.Run("parses_every_require_spelling", func(t *testing.T) {
		const goMod = "module example.com/m\n\n" +
			"require(\n\tgo.opentelemetry.io/otel v1.48.0\n)\n" +
			"require\tgo.opentelemetry.io/otel/trace\tv1.48.0\n" +
			"require \"go.opentelemetry.io/otel/metric\" v1.48.0 // indirect\n" +
			"require (\n\tgo.opentelemetry.io/otel/sdk v1.48.0 // indirect\n)\n"
		entries, err := parseGoModRequires(goMod)
		if err != nil {
			t.Fatalf("parseGoModRequires: %v", err)
		}
		var got []string
		for _, e := range entries {
			got = append(got, fmt.Sprintf("%s@%s:%d", e.module, e.version, e.line))
		}
		want := []string{
			"go.opentelemetry.io/otel@v1.48.0:4",
			"go.opentelemetry.io/otel/trace@v1.48.0:6",
			"go.opentelemetry.io/otel/metric@v1.48.0:7",
			"go.opentelemetry.io/otel/sdk@v1.48.0:9",
		}
		if !slices.Equal(got, want) {
			t.Fatalf("parseGoModRequires = %q, want %q", got, want)
		}
	})

	t.Run("rejects_skew_hidden_in_alternate_require_spellings", func(t *testing.T) {
		for name, extra := range map[string]string{
			"paren_glued_block":         "require(\n\tgo.opentelemetry.io/otel/log v1.47.0\n)\n",
			"tab_separated_single_line": "require\tgo.opentelemetry.io/otel/log\tv1.47.0\n",
			"quoted_module_path":        "require \"go.opentelemetry.io/otel/log\" v1.47.0\n",
		} {
			probs := checkOTelGoModAlignment(fixtureGoMod + "\n" + extra)
			if len(probs) == 0 || !strings.Contains(probs[0], "stable v1.x go.opentelemetry.io/otel modules") ||
				!strings.Contains(probs[0], "go.opentelemetry.io/otel/log") {
				t.Errorf("%s: expected otel v1 skew to fail checkOTelGoModAlignment, got %v", name, probs)
			}
		}
	})

	t.Run("fails_closed_on_malformed_or_unparseable_otel_requires", func(t *testing.T) {
		for _, tc := range []struct {
			name, from, to, wantProblem string
		}{
			{"otel_version_missing_patch", "go.opentelemetry.io/otel/trace v1.48.0", "go.opentelemetry.io/otel/trace v1.48", "cannot parse version"},
			{"collector_non_semver_version", "go.opentelemetry.io/collector/service v0.166.0", "go.opentelemetry.io/collector/service latest", "cannot parse version"},
			{"extra_token_in_block_entry", "go.opentelemetry.io/otel/trace v1.48.0", "go.opentelemetry.io/otel/trace v1.48.0 v1.47.0", "malformed require entry"},
			{"unterminated_require_block", "\tgo.opentelemetry.io/otel/trace v1.48.0 // indirect\n)\n", "\tgo.opentelemetry.io/otel/trace v1.48.0 // indirect\n", "unterminated require block"},
		} {
			probs := checkOTelGoModAlignment(mutateFixture(t, fixtureGoMod, tc.from, tc.to))
			if len(probs) != 1 || !strings.Contains(probs[0], tc.wantProblem) {
				t.Errorf("%s: expected exactly one %q problem, got %v", tc.name, tc.wantProblem, probs)
			}
		}

		// Requirements of other modules whose versions fall outside the
		// vMAJOR.MINOR.PATCH form (such as +incompatible releases) stay ignored.
		withIncompatible := fixtureGoMod + "\nrequire github.com/example/legacy v2.0.0+incompatible\n"
		if probs := checkOTelGoModAlignment(withIncompatible); len(probs) > 0 {
			t.Errorf("expected a non-OpenTelemetry +incompatible requirement to be ignored, got %v", probs)
		}
	})

	t.Run("fails_closed_on_malformed_non_require_blocks", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			suffix      string
			wantProblem string
		}{
			{
				name:        "unterminated_retract_block",
				suffix:      "\nretract (\n\tv1.0.0\n",
				wantProblem: "unterminated retract block",
			},
			{
				name:        "unterminated_exclude_block",
				suffix:      "\nexclude (\n\tgo.opentelemetry.io/otel v1.47.0\n",
				wantProblem: "unterminated exclude block",
			},
			{
				name:        "trailing_token_after_retract_close",
				suffix:      "\nretract (\n\tv1.0.0\n) extra\n",
				wantProblem: "unexpected tokens after the closing paren of a retract block",
			},
			{
				name:        "trailing_require_after_exclude_close",
				suffix:      "\nexclude (\n\tgo.opentelemetry.io/otel v1.47.0\n) require go.opentelemetry.io/otel/log v1.47.0\n",
				wantProblem: "unexpected tokens after the closing paren of an exclude block",
			},
			{
				name:        "trailing_token_after_ignore_close",
				suffix:      "\nignore (\n\t./scratch\n) extra\n",
				wantProblem: "unexpected tokens after the closing paren of an ignore block",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				probs := checkOTelGoModAlignment(fixtureGoMod + tc.suffix)
				if len(probs) != 1 || !strings.Contains(probs[0], tc.wantProblem) {
					t.Errorf("expected exactly one %q problem, got %v", tc.wantProblem, probs)
				}
			})
		}
	})

	t.Run("rejects_otel_v0_module_set_skew", func(t *testing.T) {
		mutated := mutateFixture(t, fixtureGoMod,
			"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc v0.24.0",
			"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc v0.23.0")
		probs := checkOTelGoModAlignment(mutated)
		if len(probs) != 1 || !strings.Contains(probs[0], `upstream module set "experimental-logs"`) {
			t.Fatalf("expected otel v0 experimental-logs skew to fail checkOTelGoModAlignment, got %v", probs)
		}
	})

	t.Run("rejects_otel_and_collector_modules_outside_every_family", func(t *testing.T) {
		for _, extra := range []string{
			"go.opentelemetry.io/otel/unmapped/example v0.1.0",
			"go.opentelemetry.io/otel/v2 v2.0.0",
			"go.opentelemetry.io/collector/pdata/v2 v2.0.0",
		} {
			probs := checkOTelGoModAlignment(fixtureGoMod + "\nrequire " + extra + "\n")
			if len(probs) != 1 || !strings.Contains(probs[0], "fits no OpenTelemetry alignment family") ||
				!strings.Contains(probs[0], extra) {
				t.Errorf("%s: expected an unclassified-module problem, got %v", extra, probs)
			}
		}
	})
}
