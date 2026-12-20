// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	v010BenchmarkDocRelPath = "docs/benchmarks/v0.1.0-performance-envelope.md"
	v040BenchmarkDocRelPath = "docs/benchmarks/v0.4.0-performance-envelope.md"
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

func benchmarkReadmeProblems(readme string) []string {
	norm := docsNormalizeEOL(readme)
	links := map[string]bool{}
	fenceLen := 0
	for _, line := range strings.Split(norm, "\n") {
		trimmed := strings.TrimSpace(line)
		runLen := leadingBackticks(trimmed)
		if fenceLen == 0 {
			if runLen >= 3 {
				fenceLen = runLen
				continue
			}
		} else {
			if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
				fenceLen = 0
			}
			continue
		}
		for _, m := range tsMDLinkRE.FindAllStringSubmatch(line, -1) {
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
	}

	var probs []string
	if !links[v040BenchmarkDocRelPath] {
		probs = append(probs, fmt.Sprintf("README.md must link %s via Markdown link outside code fences", v040BenchmarkDocRelPath))
	}
	if !links[v010BenchmarkDocRelPath] {
		probs = append(probs, fmt.Sprintf("README.md must retain Markdown link to historical %s outside code fences", v010BenchmarkDocRelPath))
	}
	return probs
}

func TestBenchmarkDocs(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)

	for _, rel := range []string{v010BenchmarkDocRelPath, v040BenchmarkDocRelPath} {
		if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("required benchmark doc %s missing: %v", rel, err)
		}
	}

	doc := testsupport.ReadRepoText(t, v040BenchmarkDocRelPath)
	for _, p := range benchmarkDocProblems(doc) {
		t.Error(p)
	}
	for _, p := range troubleshootingLinkProblems(repoRoot, v040BenchmarkDocRelPath, doc) {
		t.Error(p)
	}

	readme := testsupport.ReadRepoText(t, readmeDocRelPath)
	for _, p := range benchmarkReadmeProblems(readme) {
		t.Error(p)
	}
	for _, p := range troubleshootingLinkProblems(repoRoot, readmeDocRelPath, readme) {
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

	validReadme := "See [v0.4.0](docs/benchmarks/v0.4.0-performance-envelope.md) and [v0.1.0](docs/benchmarks/v0.1.0-performance-envelope.md)."
	if probs := benchmarkReadmeProblems(validReadme); len(probs) != 0 {
		t.Fatalf("synthetic validReadme produced unexpected problems: %v", probs)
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

	readmeMutants := []struct {
		name   string
		mutate func(string) string
	}{
		{
			name: "missing v0.4.0 link",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "docs/benchmarks/v0.4.0-performance-envelope.md", "docs/other.md")
			},
		},
		{
			name: "bare backticked v0.4.0 path without markdown link",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v0.4.0](docs/benchmarks/v0.4.0-performance-envelope.md)",
					"`docs/benchmarks/v0.4.0-performance-envelope.md`",
				)
			},
		},
		{
			name: "fenced-only v0.4.0 markdown link",
			mutate: func(s string) string {
				return strings.ReplaceAll(
					s,
					"[v0.4.0](docs/benchmarks/v0.4.0-performance-envelope.md)",
					"\n```markdown\n[v0.4.0](docs/benchmarks/v0.4.0-performance-envelope.md)\n```\n",
				)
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
			if probs := benchmarkReadmeProblems(tc.mutate(validReadme)); len(probs) == 0 {
				t.Fatalf("benchmarkReadmeProblems accepted mutant %q", tc.name)
			}
		})
	}
}
