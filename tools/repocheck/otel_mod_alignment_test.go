// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// collectorV1ToV0MinorOffset is the upstream OpenTelemetry Collector release
// train offset between stable v1.X.Z modules (such as collector/component and
// collector/pdata) and unstable v0.(X+94).Z modules (such as
// collector/exporter/exporterhelper and collector/service). For example,
// Collector v0.166.0 pairs with v1.72.0 (72 + 94 == 166).
//
// Only the minor numbers and the prerelease suffix pair up across the two
// trains. Patch numbers move independently because upstream cuts patch
// releases for one train without the other, such as the beta-only v0.152.1
// next to v1.58.0 and v0.146.1 next to v1.52.0.
//
// Dependabot updates the stable go.opentelemetry.io/otel v1.x SDK/API family
// as an atomic group independently of the Collector release train: Go Minimal
// Version Selection upgrades those modules cleanly even while the pinned
// Collector release (v0.166.0) still declares the previous v1.47.0 family as
// its minimum requirement. Checking go.mod directly ensures direct and indirect
// modules within each family never drift apart on partial edits or reverts.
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

var semverPartsRE = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?$`)

type parsedModVersion struct {
	module     string
	version    string
	major      int
	minor      int
	patch      int
	prerelease string
	line       int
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

// parseGoModRequires returns the require entries of goModText whose versions
// have the vMAJOR.MINOR.PATCH[-PRERELEASE] form. It accepts every require
// spelling the go command accepts ("require (", "require(", space- or
// tab-separated single lines, quoted module paths) and fails closed on
// malformed require entries and on go.opentelemetry.io/ modules whose version
// does not parse, so an OpenTelemetry requirement can never silently escape
// the alignment checks. Other modules with versions outside that form (such as
// +incompatible releases) are skipped.
func parseGoModRequires(goModText string) ([]parsedModVersion, error) {
	lines := strings.Split(strings.ReplaceAll(goModText, "\r\n", "\n"), "\n")
	parenSpacer := strings.NewReplacer("(", " ( ", ")", " ) ")
	inBlock := false
	blockStart := 0
	var out []parsedModVersion

	addEntry := func(lineNo int, fields []string) error {
		if len(fields) != 2 || slices.Contains(fields, "(") || slices.Contains(fields, ")") {
			return fmt.Errorf("go.mod:%d: malformed require entry %q", lineNo, strings.Join(fields, " "))
		}
		var tokens [2]string
		for i, field := range fields {
			tokens[i] = field
			if strings.HasPrefix(field, `"`) || strings.HasPrefix(field, "`") {
				unquoted, err := strconv.Unquote(field)
				if err != nil {
					return fmt.Errorf("go.mod:%d: malformed quoted token %s in require entry", lineNo, field)
				}
				tokens[i] = unquoted
			}
		}
		mod, ver := tokens[0], tokens[1]
		parts, prerelease, ok := parseSemverParts(ver)
		if !ok {
			if strings.HasPrefix(mod, "go.opentelemetry.io/") {
				return fmt.Errorf("go.mod:%d: cannot parse version %q of %s; OpenTelemetry requirements must use vMAJOR.MINOR.PATCH[-PRERELEASE]",
					lineNo, ver, mod)
			}
			return nil
		}
		out = append(out, parsedModVersion{
			module:     mod,
			version:    ver,
			major:      parts[0],
			minor:      parts[1],
			patch:      parts[2],
			prerelease: prerelease,
			line:       lineNo,
		})
		return nil
	}

	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := rawLine
		if c := strings.Index(line, "//"); c >= 0 {
			line = line[:c]
		}
		fields := strings.Fields(parenSpacer.Replace(line))
		if len(fields) == 0 {
			continue
		}
		if inBlock {
			if fields[0] == ")" {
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
		if fields[0] != "require" {
			continue
		}
		if len(fields) > 1 && fields[1] == "(" {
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
	return out, nil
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
		entries, err := parseGoModRequires(liveGoMod)
		if err != nil {
			t.Fatalf("parseGoModRequires(live go.mod): %v", err)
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
			t.Fatal("expected at least one v1.x go.opentelemetry.io/otel module in live go.mod")
		}
		oldToken := target.module + " " + target.version
		newVer := fmt.Sprintf("v%d.%d.%d", target.major, target.minor, target.patch+1)
		mutated := strings.Replace(liveGoMod, oldToken, target.module+" "+newVer, 1)
		if mutated == liveGoMod {
			t.Fatalf("failed to replace %q in live go.mod", oldToken)
		}
		probs := checkOTelGoModAlignment(mutated)
		if len(probs) == 0 || !strings.Contains(probs[0], "stable v1.x go.opentelemetry.io/otel modules") {
			t.Fatalf("expected dynamic live go.mod skew (%s -> %s) to fail, got %v",
				target.version, newVer, probs)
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
		entries, err := parseGoModRequires("require go.opentelemetry.io/collector/service v0.166.0-rc.1\n")
		if err != nil {
			t.Fatalf("parseGoModRequires: %v", err)
		}
		want := parsedModVersion{
			module:     "go.opentelemetry.io/collector/service",
			version:    "v0.166.0-rc.1",
			minor:      166,
			prerelease: "rc.1",
			line:       1,
		}
		if len(entries) != 1 || entries[0] != want {
			t.Fatalf("parseGoModRequires = %+v, want [%+v]", entries, want)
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
