// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	benchFuzzHardeningWorkflowPath = ".github/workflows/bench-fuzz.yml"
	benchFuzzHardeningBenchMinMin  = 20
	benchFuzzHardeningBenchMaxMin  = 60
	benchFuzzHardeningFuzzMinMin   = 10
	benchFuzzHardeningFuzzMaxMin   = 30
)

type benchFuzzHardeningRunDefaults struct {
	Run struct {
		Shell string `yaml:"shell"`
	} `yaml:"run"`
}

type benchFuzzHardeningStep struct {
	ID    string            `yaml:"id"`
	Name  string            `yaml:"name"`
	Uses  string            `yaml:"uses"`
	Shell string            `yaml:"shell"`
	Env   map[string]string `yaml:"env"`
	Run   string            `yaml:"run"`
}

type benchFuzzHardeningJob struct {
	Name           string                        `yaml:"name"`
	TimeoutMinutes *int                          `yaml:"timeout-minutes"`
	Defaults       benchFuzzHardeningRunDefaults `yaml:"defaults"`
	Steps          []benchFuzzHardeningStep      `yaml:"steps"`
}

type benchFuzzHardeningWorkflow struct {
	Defaults benchFuzzHardeningRunDefaults    `yaml:"defaults"`
	Jobs     map[string]benchFuzzHardeningJob `yaml:"jobs"`
}

func checkBenchFuzzWorkflowHardening(raw string) error {
	var wf benchFuzzHardeningWorkflow
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		return fmt.Errorf("unmarshaling %s: %w", benchFuzzHardeningWorkflowPath, err)
	}
	if shell := strings.TrimSpace(wf.Defaults.Run.Shell); shell != "" && shell != "bash" {
		return fmt.Errorf("%s workflow defaults.run.shell = %q, want empty or \"bash\"", benchFuzzHardeningWorkflowPath, wf.Defaults.Run.Shell)
	}
	for _, required := range []string{"bench", "fuzz"} {
		if _, ok := wf.Jobs[required]; !ok {
			return fmt.Errorf("%s is missing required job %q", benchFuzzHardeningWorkflowPath, required)
		}
	}

	var sawBenchRun, sawFuzzRun bool
	for _, jobName := range slices.Sorted(maps.Keys(wf.Jobs)) {
		job := wf.Jobs[jobName]
		if err := checkBenchFuzzHardeningTimeout(jobName, job.TimeoutMinutes); err != nil {
			return err
		}
		if shell := strings.TrimSpace(job.Defaults.Run.Shell); shell != "" && shell != "bash" {
			return fmt.Errorf("%s jobs.%s defaults.run.shell = %q, want empty or \"bash\"", benchFuzzHardeningWorkflowPath, jobName, job.Defaults.Run.Shell)
		}

		for i, step := range job.Steps {
			if strings.TrimSpace(step.Run) == "" {
				continue
			}
			stepLabel := fmt.Sprintf("jobs.%s step[%d] (%q)", jobName, i, step.Name)
			if strings.TrimSpace(step.Shell) != "bash" {
				return fmt.Errorf("%s %s shell = %q, want explicit \"bash\"", benchFuzzHardeningWorkflowPath, stepLabel, step.Shell)
			}
			if strings.Contains(step.Run, "${{") {
				return fmt.Errorf("%s %s interpolates ${{ inside run:; pass expressions via step env", benchFuzzHardeningWorkflowPath, stepLabel)
			}
			if err := checkBenchFuzzHardeningStrictShell(step.Run); err != nil {
				return fmt.Errorf("%s %s: %w", benchFuzzHardeningWorkflowPath, stepLabel, err)
			}

			switch {
			case jobName == "bench" && strings.TrimSpace(step.ID) == "run-benchmarks":
				sawBenchRun = true
				if err := checkBenchFuzzHardeningEnvBinding(stepLabel, step.Env, "EVENT_NAME", "${{ github.event_name }}"); err != nil {
					return err
				}
			case jobName == "fuzz" && strings.Contains(step.Run, "go test ") && strings.Contains(step.Run, "-fuzz="):
				sawFuzzRun = true
				for _, want := range []struct {
					key  string
					expr string
				}{
					{"EVENT_NAME", "${{ github.event_name }}"},
					{"FUZZ_PKG", "${{ matrix.pkg }}"},
					{"FUZZ_TARGET", "${{ matrix.target }}"},
				} {
					if err := checkBenchFuzzHardeningEnvBinding(stepLabel, step.Env, want.key, want.expr); err != nil {
						return err
					}
				}
			}
		}
	}

	if !sawBenchRun {
		return fmt.Errorf("%s jobs.bench is missing run-benchmarks step", benchFuzzHardeningWorkflowPath)
	}
	if !sawFuzzRun {
		return fmt.Errorf("%s jobs.fuzz is missing go test -fuzz run step", benchFuzzHardeningWorkflowPath)
	}
	return nil
}

func checkBenchFuzzHardeningTimeout(jobName string, timeout *int) error {
	if timeout == nil {
		return fmt.Errorf("%s jobs.%s must declare timeout-minutes", benchFuzzHardeningWorkflowPath, jobName)
	}
	val := *timeout
	switch jobName {
	case "bench":
		if val < benchFuzzHardeningBenchMinMin || val > benchFuzzHardeningBenchMaxMin {
			return fmt.Errorf("%s jobs.bench timeout-minutes = %d, want within [%d, %d]",
				benchFuzzHardeningWorkflowPath, val, benchFuzzHardeningBenchMinMin, benchFuzzHardeningBenchMaxMin)
		}
	case "fuzz":
		if val < benchFuzzHardeningFuzzMinMin || val > benchFuzzHardeningFuzzMaxMin {
			return fmt.Errorf("%s jobs.fuzz timeout-minutes = %d, want within [%d, %d]",
				benchFuzzHardeningWorkflowPath, val, benchFuzzHardeningFuzzMinMin, benchFuzzHardeningFuzzMaxMin)
		}
	default:
		if val <= 0 {
			return fmt.Errorf("%s jobs.%s timeout-minutes = %d, want > 0", benchFuzzHardeningWorkflowPath, jobName, val)
		}
	}
	return nil
}

func checkBenchFuzzHardeningEnvBinding(stepLabel string, env map[string]string, key, wantExpr string) error {
	got := strings.TrimSpace(env[key])
	if got != wantExpr {
		return fmt.Errorf("%s %s env.%s = %q, want %q", benchFuzzHardeningWorkflowPath, stepLabel, key, env[key], wantExpr)
	}
	return nil
}

// checkBenchFuzzHardeningStrictShell requires the first non-blank, non-comment
// line of a bash step script to be `set -euo pipefail` (allowing only a
// trailing `#` comment) and rejects subsequent lines that weaken errexit,
// nounset, or pipefail via `set +...`.
func checkBenchFuzzHardeningStrictShell(script string) error {
	normalized := strings.ReplaceAll(script, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	firstExecIdx := -1
	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		firstExecIdx = i
		code := benchFuzzHardeningStripComment(trimmed)
		if !benchFuzzHardeningIsStrictSetLine(code) {
			return fmt.Errorf("first executable line is %q, want \"set -euo pipefail\"", trimmed)
		}
		break
	}
	if firstExecIdx < 0 {
		return fmt.Errorf("run script has no executable lines")
	}

	for i := firstExecIdx + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		code := benchFuzzHardeningStripComment(trimmed)
		if benchFuzzHardeningWeakensStrictShell(code) {
			return fmt.Errorf("line %d (%q) weakens strict shell mode (set +e/+u/+o pipefail)", i+1, trimmed)
		}
	}
	return nil
}

func benchFuzzHardeningStripComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		switch ch {
		case '\\':
			if !inSingle {
				escaped = true
			}
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				return strings.TrimSpace(line[:i])
			}
		}
	}
	return strings.TrimSpace(line)
}

func benchFuzzHardeningIsStrictSetLine(code string) bool {
	if strings.ContainsAny(code, ";|&`<>") {
		return false
	}
	fields := strings.Fields(code)
	if len(fields) < 2 || fields[0] != "set" {
		return false
	}
	var hasE, hasU, hasPipefail bool
	for i := 1; i < len(fields); i++ {
		tok := fields[i]
		if !strings.HasPrefix(tok, "-") || tok == "-" || tok == "--" {
			return false
		}
		flags := tok[1:]
		for j := 0; j < len(flags); j++ {
			switch flags[j] {
			case 'e':
				hasE = true
			case 'u':
				hasU = true
			case 'o':
				var opt string
				if j+1 < len(flags) {
					opt = flags[j+1:]
					j = len(flags)
				} else {
					if i+1 >= len(fields) {
						return false
					}
					i++
					opt = fields[i]
				}
				switch opt {
				case "pipefail":
					hasPipefail = true
				case "errexit":
					hasE = true
				case "nounset":
					hasU = true
				default:
					return false
				}
			default:
				return false
			}
		}
	}
	return hasE && hasU && hasPipefail
}

func benchFuzzHardeningWeakensStrictShell(code string) bool {
	// Split on common command separators outside quotes to catch standalone
	// `set +e`, chained `foo; set +o pipefail`, subshells `(set +e)`, and
	// compound blocks `if ...; then set +e; fi`.
	segments := benchFuzzHardeningSplitCommands(code)
	for _, seg := range segments {
		fields := strings.Fields(seg)
		for len(fields) > 0 {
			switch fields[0] {
			case "then", "do", "else", "elif", "!", "builtin":
				fields = fields[1:]
				continue
			}
			break
		}
		if len(fields) < 2 || fields[0] != "set" {
			continue
		}
		for i := 1; i < len(fields); i++ {
			tok := fields[i]
			if !strings.HasPrefix(tok, "+") || len(tok) == 1 {
				continue
			}
			flags := tok[1:]
			for j := 0; j < len(flags); j++ {
				switch flags[j] {
				case 'e', 'u':
					return true
				case 'o':
					var opt string
					if j+1 < len(flags) {
						opt = flags[j+1:]
						j = len(flags)
					} else if i+1 < len(fields) {
						i++
						opt = fields[i]
					}
					if opt == "errexit" || opt == "nounset" || opt == "pipefail" {
						return true
					}
				}
			}
		}
	}
	return false
}

func benchFuzzHardeningSplitCommands(code string) []string {
	var out []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(code); i++ {
		ch := code[i]
		if escaped {
			escaped = false
			cur.WriteByte(ch)
			continue
		}
		switch ch {
		case '\\':
			if !inSingle {
				escaped = true
			}
			cur.WriteByte(ch)
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
			cur.WriteByte(ch)
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
			cur.WriteByte(ch)
		case ';', '|', '&', '(', ')', '{', '}':
			if !inSingle && !inDouble {
				if s := strings.TrimSpace(cur.String()); s != "" {
					out = append(out, s)
				}
				cur.Reset()
				continue
			}
			cur.WriteByte(ch)
		default:
			cur.WriteByte(ch)
		}
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}

func TestBenchFuzzWorkflowTimeoutAndStrictShell(t *testing.T) {
	raw := testsupport.ReadRepoText(t, benchFuzzHardeningWorkflowPath)
	if err := checkBenchFuzzWorkflowHardening(raw); err != nil {
		t.Fatal(err)
	}
}

func TestBenchFuzzWorkflowHardeningRejectsMutations(t *testing.T) {
	base := testsupport.ReadRepoText(t, benchFuzzHardeningWorkflowPath)
	if err := checkBenchFuzzWorkflowHardening(base); err != nil {
		t.Fatalf("baseline %s failed hardening check: %v", benchFuzzHardeningWorkflowPath, err)
	}

	mustReplaceOnce := func(t *testing.T, src, old, replacement string) string {
		t.Helper()
		if !strings.Contains(src, old) {
			t.Fatalf("mutation anchor %q not found in %s", old, benchFuzzHardeningWorkflowPath)
		}
		if strings.Count(src, old) != 1 {
			t.Fatalf("mutation anchor %q matched %d times in %s, want 1", old, strings.Count(src, old), benchFuzzHardeningWorkflowPath)
		}
		return strings.Replace(src, old, replacement, 1)
	}

	cases := []struct {
		name     string
		mutate   func(t *testing.T, raw string) string
		wantSubs string
	}{
		{
			name: "missing bench timeout-minutes",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw, "    timeout-minutes: 30\n", "")
			},
			wantSubs: "jobs.bench must declare timeout-minutes",
		},
		{
			name: "bench timeout-minutes below floor",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw, "    timeout-minutes: 30\n", "    timeout-minutes: 10\n")
			},
			wantSubs: "jobs.bench timeout-minutes = 10",
		},
		{
			name: "bench timeout-minutes above ceiling",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw, "    timeout-minutes: 30\n", "    timeout-minutes: 90\n")
			},
			wantSubs: "jobs.bench timeout-minutes = 90",
		},
		{
			name: "missing fuzz timeout-minutes",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw, "    timeout-minutes: 15\n", "")
			},
			wantSubs: "jobs.fuzz must declare timeout-minutes",
		},
		{
			name: "fuzz timeout-minutes below floor",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw, "    timeout-minutes: 15\n", "    timeout-minutes: 5\n")
			},
			wantSubs: "jobs.fuzz timeout-minutes = 5",
		},
		{
			name: "fuzz timeout-minutes above ceiling",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw, "    timeout-minutes: 15\n", "    timeout-minutes: 45\n")
			},
			wantSubs: "jobs.fuzz timeout-minutes = 45",
		},
		{
			name: "extra job without timeout-minutes",
			mutate: func(_ *testing.T, raw string) string {
				return raw + "\n  extra:\n    runs-on: ubuntu-latest\n    steps:\n      - name: noop\n        shell: bash\n        run: |\n          set -euo pipefail\n          true\n"
			},
			wantSubs: "jobs.extra must declare timeout-minutes",
		},
		{
			name: "bench run-benchmarks omits shell bash",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					"      - name: Run microbenchmarks\n        id: run-benchmarks\n        shell: bash\n",
					"      - name: Run microbenchmarks\n        id: run-benchmarks\n")
			},
			wantSubs: `want explicit "bash"`,
		},
		{
			name: "bench compare step uses sh shell",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					"      - name: Compare with the base branch (warn-only)\n        if: github.event_name == 'pull_request'\n        continue-on-error: true\n        shell: bash\n",
					"      - name: Compare with the base branch (warn-only)\n        if: github.event_name == 'pull_request'\n        continue-on-error: true\n        shell: sh\n")
			},
			wantSubs: `shell = "sh", want explicit "bash"`,
		},
		{
			name: "bench run-benchmarks weakens set to pipefail only",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					"        run: |\n          set -euo pipefail\n          # Pull requests repeat each benchmark",
					"        run: |\n          set -o pipefail\n          # Pull requests repeat each benchmark")
			},
			wantSubs: `want "set -euo pipefail"`,
		},
		{
			name: "bench compare step drops set -euo pipefail",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					"        run: |\n          set -euo pipefail\n          git fetch --no-tags",
					"        run: |\n          git fetch --no-tags")
			},
			wantSubs: `want "set -euo pipefail"`,
		},
		{
			name: "bench run-benchmarks disables errexit later",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					"          COUNT=1\n",
					"          set +e\n          COUNT=1\n")
			},
			wantSubs: "weakens strict shell mode",
		},
		{
			name: "bench run-benchmarks interpolates github.event_name inline",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					`if [ "${EVENT_NAME}" = "pull_request" ]; then`,
					`if [ "${{ github.event_name }}" = "pull_request" ]; then`)
			},
			wantSubs: "interpolates ${{ inside run:",
		},
		{
			name: "fuzz run step interpolates matrix.target inline",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					`go test "${FUZZ_PKG}" -run="^${FUZZ_TARGET}$" -fuzz="^${FUZZ_TARGET}$" -fuzztime="${F_TIME}"`,
					`go test "${FUZZ_PKG}" -run="^${{ matrix.target }}$" -fuzz="^${FUZZ_TARGET}$" -fuzztime="${F_TIME}"`)
			},
			wantSubs: "interpolates ${{ inside run:",
		},
		{
			name: "bench run-benchmarks drops EVENT_NAME env binding",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					"      - name: Run microbenchmarks\n        id: run-benchmarks\n        shell: bash\n        env:\n          EVENT_NAME: ${{ github.event_name }}\n",
					"      - name: Run microbenchmarks\n        id: run-benchmarks\n        shell: bash\n")
			},
			wantSubs: `env.EVENT_NAME = "", want "${{ github.event_name }}"`,
		},
		{
			name: "fuzz run step omits shell bash",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					"      - name: Run ${{ matrix.target }}\n        shell: bash\n",
					"      - name: Run ${{ matrix.target }}\n")
			},
			wantSubs: `want explicit "bash"`,
		},
		{
			name: "fuzz run step drops FUZZ_PKG env binding",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					"          FUZZ_PKG: ${{ matrix.pkg }}\n",
					"")
			},
			wantSubs: `env.FUZZ_PKG = "", want "${{ matrix.pkg }}"`,
		},
		{
			name: "invalid yaml",
			mutate: func(_ *testing.T, _ string) string {
				return "jobs: [::invalid"
			},
			wantSubs: "unmarshaling",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkBenchFuzzWorkflowHardening(tc.mutate(t, base))
			if err == nil {
				t.Fatalf("checkBenchFuzzWorkflowHardening accepted mutant %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSubs) {
				t.Fatalf("mutant %q error = %q, want substring %q", tc.name, err.Error(), tc.wantSubs)
			}
		})
	}
}

func TestBenchFuzzWorkflowHardeningShellHelpers(t *testing.T) {
	valid := []string{
		"set -euo pipefail",
		"set -ueo pipefail",
		"set -e -u -o pipefail",
		"set -o errexit -o nounset -o pipefail",
		"set -euo pipefail # strict mode",
	}
	for _, script := range valid {
		if err := checkBenchFuzzHardeningStrictShell(script + "\necho ok\n"); err != nil {
			t.Errorf("checkBenchFuzzHardeningStrictShell(%q) = %v, want nil", script, err)
		}
	}

	invalid := []string{
		"set -o pipefail\necho ok\n",
		"set -eo pipefail\necho ok\n",
		"set -eu\necho ok\n",
		"set -euo pipefail; set +e\necho ok\n",
		"set -euo pipefail\necho ok; set +o pipefail\n",
		"set -euo pipefail\nif true; then set +e; fi\n",
		"set -euo pipefail\nbuiltin set +u\n",
		"set -euo pipefail\n(set +o errexit)\n",
		"set -euo pipefail\nset +u\n",
		"set -euo pipefail\nset +o nounset\n",
		"# comment only\n",
	}
	for _, script := range invalid {
		if err := checkBenchFuzzHardeningStrictShell(script); err == nil {
			t.Errorf("checkBenchFuzzHardeningStrictShell(%q) = nil, want error", script)
		}
	}

	// Comments containing "set +e" must not trigger a false positive.
	if err := checkBenchFuzzHardeningStrictShell("set -euo pipefail\n# do not use set +e here\necho \"set +e\"\n"); err != nil {
		t.Errorf("comment/quoted set +e rejected unexpectedly: %v", err)
	}
}
