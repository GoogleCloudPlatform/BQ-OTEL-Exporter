// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"fmt"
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
// Dependabot updates the stable go.opentelemetry.io/otel v1.x SDK/API family
// as an atomic group independently of the Collector release train: Go Minimal
// Version Selection upgrades those modules cleanly even while the pinned
// Collector release (v0.166.0) still declares the previous v1.47.0 family as
// its minimum requirement. Checking go.mod directly ensures direct and indirect
// modules within each family never drift apart on partial edits or reverts.
const collectorV1ToV0MinorOffset = 94

var semverPartsRE = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?$`)

type parsedModVersion struct {
	module  string
	version string
	major   int
	minor   int
	patch   int
	line    int
}

func parseGoModRequires(goModText string) ([]parsedModVersion, error) {
	lines := strings.Split(strings.ReplaceAll(goModText, "\r\n", "\n"), "\n")
	inBlock := false
	var out []parsedModVersion

	addEntry := func(lineNo int, fields []string) error {
		if len(fields) < 2 {
			return fmt.Errorf("go.mod:%d: malformed require entry %q", lineNo, strings.Join(fields, " "))
		}
		mod, ver := fields[0], fields[1]
		m := semverPartsRE.FindStringSubmatch(ver)
		if m == nil {
			return nil
		}
		maj, _ := strconv.Atoi(m[1])
		minorVer, _ := strconv.Atoi(m[2])
		pat, _ := strconv.Atoi(m[3])
		out = append(out, parsedModVersion{
			module:  mod,
			version: ver,
			major:   maj,
			minor:   minorVer,
			patch:   pat,
			line:    lineNo,
		})
		return nil
	}

	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := rawLine
		if c := strings.Index(line, "//"); c >= 0 {
			line = line[:c]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if inBlock {
			if line == ")" {
				inBlock = false
				continue
			}
			if err := addEntry(lineNo, strings.Fields(line)); err != nil {
				return nil, err
			}
			continue
		}
		if line == "require (" {
			inBlock = true
			continue
		}
		if rest, ok := strings.CutPrefix(line, "require "); ok {
			rest = strings.TrimSpace(rest)
			if rest == "(" {
				inBlock = true
				continue
			}
			if err := addEntry(lineNo, strings.Fields(rest)); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func checkOTelGoModAlignment(goModText string) []string {
	entries, err := parseGoModRequires(goModText)
	if err != nil {
		return []string{err.Error()}
	}

	var (
		otelV1ByVersion      = map[string][]string{}
		collectorV0ByVersion = map[string][]string{}
		collectorV1ByVersion = map[string][]string{}
		collectorV0Sample    *parsedModVersion
		collectorV1Sample    *parsedModVersion
	)

	for _, e := range entries {
		switch {
		case (e.module == "go.opentelemetry.io/otel" || strings.HasPrefix(e.module, "go.opentelemetry.io/otel/")) && e.major == 1:
			otelV1ByVersion[e.version] = append(otelV1ByVersion[e.version], e.module)
		case strings.HasPrefix(e.module, "go.opentelemetry.io/collector/"):
			switch e.major {
			case 0:
				collectorV0ByVersion[e.version] = append(collectorV0ByVersion[e.version], e.module)
				if collectorV0Sample == nil {
					cp := e
					collectorV0Sample = &cp
				}
			case 1:
				collectorV1ByVersion[e.version] = append(collectorV1ByVersion[e.version], e.module)
				if collectorV1Sample == nil {
					cp := e
					collectorV1Sample = &cp
				}
			}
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
		if collectorV0Sample.minor != wantV0Minor || collectorV0Sample.patch != collectorV1Sample.patch {
			problems = append(problems, fmt.Sprintf(
				"go.opentelemetry.io/collector v0/v1 release train mismatch: %s (%s) does not pair with %s (%s); expected v0.%d.%d",
				collectorV0Sample.module, collectorV0Sample.version,
				collectorV1Sample.module, collectorV1Sample.version,
				wantV0Minor, collectorV1Sample.patch))
		}
	}

	return problems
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
			if (e.module == "go.opentelemetry.io/otel" || strings.HasPrefix(e.module, "go.opentelemetry.io/otel/")) && e.major == 1 {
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
	go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp v0.24.0 // indirect
	go.opentelemetry.io/otel/exporters/prometheus v0.70.0 // indirect
	go.opentelemetry.io/otel/sdk v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
)
`
	if probs := checkOTelGoModAlignment(fixtureGoMod); len(probs) > 0 {
		t.Fatalf("baseline fixtureGoMod unexpectedly failed alignment check: %v", probs)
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
}
