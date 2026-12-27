// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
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
	Name     string                        `yaml:"name"`
	Defaults benchFuzzHardeningRunDefaults `yaml:"defaults"`
	Steps    []benchFuzzHardeningStep      `yaml:"steps"`
}

type benchFuzzHardeningWorkflow struct {
	Defaults benchFuzzHardeningRunDefaults    `yaml:"defaults"`
	Jobs     map[string]benchFuzzHardeningJob `yaml:"jobs"`
}

func checkBenchFuzzWorkflowHardening(raw string) error {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return fmt.Errorf("unmarshaling %s: %w", benchFuzzHardeningWorkflowPath, err)
	}
	timeoutNodes := extractBenchFuzzJobTimeoutNodes(&doc)
	var wf benchFuzzHardeningWorkflow
	if err := doc.Decode(&wf); err != nil {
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
		if err := checkBenchFuzzHardeningTimeoutNode(jobName, timeoutNodes[jobName]); err != nil {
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
			case jobName == "fuzz" && benchFuzzHardeningStepRunsGoFuzz(step.Run):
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

func yamlMappingValueNode(mapping *yaml.Node, key string) (*yaml.Node, int) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil, -1
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Kind == yaml.ScalarNode && mapping.Content[i].Value == key {
			return mapping.Content[i+1], i
		}
	}
	return nil, -1
}

func yamlDocRootMapping(doc *yaml.Node) *yaml.Node {
	if doc == nil {
		return nil
	}
	root := doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return nil
	}
	return root
}

func extractBenchFuzzJobTimeoutNodes(doc *yaml.Node) map[string]*yaml.Node {
	root := yamlDocRootMapping(doc)
	if root == nil {
		return nil
	}
	jobsNode, _ := yamlMappingValueNode(root, "jobs")
	if jobsNode == nil || jobsNode.Kind != yaml.MappingNode {
		return nil
	}
	out := make(map[string]*yaml.Node, len(jobsNode.Content)/2)
	for i := 0; i+1 < len(jobsNode.Content); i += 2 {
		jobKey := jobsNode.Content[i]
		jobVal := jobsNode.Content[i+1]
		if jobKey.Kind != yaml.ScalarNode {
			continue
		}
		if timeoutNode, _ := yamlMappingValueNode(jobVal, "timeout-minutes"); timeoutNode != nil {
			out[jobKey.Value] = timeoutNode
		}
	}
	return out
}

func checkBenchFuzzHardeningTimeoutNode(jobName string, timeoutNode *yaml.Node) error {
	if timeoutNode == nil {
		return fmt.Errorf("%s jobs.%s must declare timeout-minutes", benchFuzzHardeningWorkflowPath, jobName)
	}
	if timeoutNode.Kind != yaml.ScalarNode || timeoutNode.Tag != "!!int" {
		return fmt.Errorf(
			"%s jobs.%s timeout-minutes = %q (%s), want integer",
			benchFuzzHardeningWorkflowPath, jobName, timeoutNode.Value, timeoutNode.Tag,
		)
	}
	var val int
	if err := timeoutNode.Decode(&val); err != nil {
		return fmt.Errorf(
			"%s jobs.%s timeout-minutes = %q: %w",
			benchFuzzHardeningWorkflowPath, jobName, timeoutNode.Value, err,
		)
	}
	return checkBenchFuzzHardeningTimeout(jobName, val)
}

func benchFuzzHardeningStepRunsGoFuzz(script string) bool {
	for _, cmd := range benchFuzzLogicalShellCommands(script) {
		code := benchFuzzHardeningStripComment(cmd)
		for _, seg := range benchFuzzHardeningSplitCommands(code) {
			fields, ok := stripBenchFuzzCommandPrefix(strings.Fields(seg), true)
			if !ok || len(fields) < 3 || fields[0] != "go" || fields[1] != "test" {
				continue
			}
			for _, tok := range fields[2:] {
				if tok == "-fuzz" || strings.HasPrefix(tok, "-fuzz=") {
					return true
				}
			}
		}
	}
	return false
}

func checkBenchFuzzHardeningTimeout(jobName string, val int) error {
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

func isBenchFuzzShellEnvAssign(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		ch := tok[i]
		isLetter := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
		isDigit := ch >= '0' && ch <= '9'
		if (i == 0 && !isLetter) || (!isLetter && !isDigit) {
			return false
		}
	}
	return true
}

func stripBenchFuzzCommandPrefix(fields []string, skipEnvAssign bool) ([]string, bool) {
	for len(fields) > 0 {
		switch fields[0] {
		case "if", "while", "until", "then", "do", "else", "elif", "!":
			fields = fields[1:]
			continue
		case "time":
			fields = fields[1:]
			for len(fields) > 0 && (fields[0] == "-p" || fields[0] == "--") {
				stop := fields[0] == "--"
				fields = fields[1:]
				if stop {
					break
				}
			}
			continue
		case "builtin":
			fields = fields[1:]
			if len(fields) > 0 && fields[0] == "--" {
				fields = fields[1:]
			}
			continue
		case "command":
			fields = fields[1:]
			for len(fields) > 0 && strings.HasPrefix(fields[0], "-") && fields[0] != "-" {
				tok := fields[0]
				fields = fields[1:]
				if tok == "--" {
					break
				}
				if strings.ContainsAny(tok[1:], "vV") {
					return nil, false
				}
			}
			continue
		}
		if skipEnvAssign && isBenchFuzzShellEnvAssign(fields[0]) {
			fields = fields[1:]
			continue
		}
		break
	}
	return fields, true
}

func benchFuzzHardeningWeakensStrictShell(code string) bool {
	// Split on common command separators outside quotes to catch standalone
	// `set +e`, chained `foo; set +o pipefail`, subshells `(set +e)`,
	// command/builtin wrappers, and compound headers `if set +e; then`.
	segments := benchFuzzHardeningSplitCommands(code)
	for _, seg := range segments {
		fields, ok := stripBenchFuzzCommandPrefix(strings.Fields(seg), false)
		if !ok || len(fields) < 2 || fields[0] != "set" {
			continue
		}
		for i := 1; i < len(fields); i++ {
			tok := fields[i]
			if tok == "--" {
				break
			}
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

func mutateBenchFuzzJobTimeoutNode(t *testing.T, raw, jobName string, newNode *yaml.Node) string {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unmarshaling %s for timeout mutation: %v", benchFuzzHardeningWorkflowPath, err)
	}
	root := yamlDocRootMapping(&doc)
	if root == nil {
		t.Fatalf("%s root is not a YAML mapping", benchFuzzHardeningWorkflowPath)
	}
	jobsNode, _ := yamlMappingValueNode(root, "jobs")
	if jobsNode == nil || jobsNode.Kind != yaml.MappingNode {
		t.Fatalf("%s is missing jobs mapping", benchFuzzHardeningWorkflowPath)
	}
	jobNode, _ := yamlMappingValueNode(jobsNode, jobName)
	if jobNode == nil || jobNode.Kind != yaml.MappingNode {
		t.Fatalf("%s is missing jobs.%s mapping", benchFuzzHardeningWorkflowPath, jobName)
	}
	_, idx := yamlMappingValueNode(jobNode, "timeout-minutes")
	if idx < 0 {
		t.Fatalf("%s jobs.%s is missing timeout-minutes key", benchFuzzHardeningWorkflowPath, jobName)
	}
	if newNode == nil {
		jobNode.Content = append(jobNode.Content[:idx], jobNode.Content[idx+2:]...)
	} else {
		jobNode.Content[idx+1] = newNode
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		t.Fatalf("marshaling mutated %s: %v", benchFuzzHardeningWorkflowPath, err)
	}
	return string(out)
}

func yamlIntNode(v int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(v)}
}

func TestBenchFuzzWorkflowHardeningRejectsMutations(t *testing.T) {
	base := testsupport.ReadRepoText(t, benchFuzzHardeningWorkflowPath)
	if err := checkBenchFuzzWorkflowHardening(base); err != nil {
		t.Fatalf("baseline %s failed hardening check: %v", benchFuzzHardeningWorkflowPath, err)
	}

	// Tuning timeouts within the allowed ranges must keep both the check and
	// the YAML-AST timeout mutators working without literal timeout anchors.
	tuned := mutateBenchFuzzJobTimeoutNode(t, base, "bench", yamlIntNode(45))
	tuned = mutateBenchFuzzJobTimeoutNode(t, tuned, "fuzz", yamlIntNode(20))
	if err := checkBenchFuzzWorkflowHardening(tuned); err != nil {
		t.Fatalf("in-range tuned timeouts failed hardening check: %v", err)
	}
	tunedBad := mutateBenchFuzzJobTimeoutNode(t, tuned, "bench", yamlIntNode(10))
	if err := checkBenchFuzzWorkflowHardening(tunedBad); err == nil {
		t.Fatal("mutated tuned bench timeout below floor accepted unexpectedly")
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
				return mutateBenchFuzzJobTimeoutNode(t, raw, "bench", nil)
			},
			wantSubs: "jobs.bench must declare timeout-minutes",
		},
		{
			name: "bench timeout-minutes below floor",
			mutate: func(t *testing.T, raw string) string {
				return mutateBenchFuzzJobTimeoutNode(t, raw, "bench", yamlIntNode(10))
			},
			wantSubs: "jobs.bench timeout-minutes = 10",
		},
		{
			name: "bench timeout-minutes above ceiling",
			mutate: func(t *testing.T, raw string) string {
				return mutateBenchFuzzJobTimeoutNode(t, raw, "bench", yamlIntNode(90))
			},
			wantSubs: "jobs.bench timeout-minutes = 90",
		},
		{
			name: "missing fuzz timeout-minutes",
			mutate: func(t *testing.T, raw string) string {
				return mutateBenchFuzzJobTimeoutNode(t, raw, "fuzz", nil)
			},
			wantSubs: "jobs.fuzz must declare timeout-minutes",
		},
		{
			name: "fuzz timeout-minutes below floor",
			mutate: func(t *testing.T, raw string) string {
				return mutateBenchFuzzJobTimeoutNode(t, raw, "fuzz", yamlIntNode(5))
			},
			wantSubs: "jobs.fuzz timeout-minutes = 5",
		},
		{
			name: "fuzz timeout-minutes above ceiling",
			mutate: func(t *testing.T, raw string) string {
				return mutateBenchFuzzJobTimeoutNode(t, raw, "fuzz", yamlIntNode(45))
			},
			wantSubs: "jobs.fuzz timeout-minutes = 45",
		},
		{
			name: "fuzz timeout-minutes is float",
			mutate: func(t *testing.T, raw string) string {
				return mutateBenchFuzzJobTimeoutNode(t, raw, "fuzz", &yaml.Node{
					Kind:  yaml.ScalarNode,
					Tag:   "!!float",
					Value: "15.5",
				})
			},
			wantSubs: "jobs.fuzz timeout-minutes = \"15.5\" (!!float), want integer",
		},
		{
			name: "fuzz timeout-minutes is integral float",
			mutate: func(t *testing.T, raw string) string {
				return mutateBenchFuzzJobTimeoutNode(t, raw, "fuzz", &yaml.Node{
					Kind:  yaml.ScalarNode,
					Tag:   "!!float",
					Value: "15.0",
				})
			},
			wantSubs: "jobs.fuzz timeout-minutes = \"15.0\" (!!float), want integer",
		},
		{
			name: "bench timeout-minutes is quoted string",
			mutate: func(t *testing.T, raw string) string {
				return mutateBenchFuzzJobTimeoutNode(t, raw, "bench", &yaml.Node{
					Kind:  yaml.ScalarNode,
					Tag:   "!!str",
					Value: "30",
					Style: yaml.DoubleQuotedStyle,
				})
			},
			wantSubs: "jobs.bench timeout-minutes = \"30\" (!!str), want integer",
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
			name: "bench run-benchmarks disables errexit via if set +e",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					"          COUNT=1\n",
					"          if set +e; then :; fi\n          COUNT=1\n")
			},
			wantSubs: "weakens strict shell mode",
		},
		{
			name: "bench run-benchmarks disables errexit via command set +e",
			mutate: func(t *testing.T, raw string) string {
				return mustReplaceOnce(t, raw,
					"          COUNT=1\n",
					"          command set +e\n          COUNT=1\n")
			},
			wantSubs: "weakens strict shell mode",
		},
		{
			name: "fuzz run command commented out",
			mutate: func(t *testing.T, raw string) string {
				const fuzzLine = `          go test "${FUZZ_PKG}" ` +
					`-run="^${FUZZ_TARGET}$" -fuzz="^${FUZZ_TARGET}$" ` +
					`-fuzztime="${F_TIME}"`
				const commented = `          # go test "${FUZZ_PKG}" ` +
					`-run="^${FUZZ_TARGET}$" -fuzz="^${FUZZ_TARGET}$" ` +
					`-fuzztime="${F_TIME}"`
				return mustReplaceOnce(t, raw, fuzzLine, commented)
			},
			wantSubs: "jobs.fuzz is missing go test -fuzz run step",
		},
		{
			name: "fuzz run command hidden in inline comment",
			mutate: func(t *testing.T, raw string) string {
				const fuzzLine = `          go test "${FUZZ_PKG}" ` +
					`-run="^${FUZZ_TARGET}$" -fuzz="^${FUZZ_TARGET}$" ` +
					`-fuzztime="${F_TIME}"`
				const inlineComment = `          true # go test "${FUZZ_PKG}" ` +
					`-run="^${FUZZ_TARGET}$" -fuzz="^${FUZZ_TARGET}$"`
				return mustReplaceOnce(t, raw, fuzzLine, inlineComment)
			},
			wantSubs: "jobs.fuzz is missing go test -fuzz run step",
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
		"set -euo pipefail\nif set +e; then :; fi\n",
		"set -euo pipefail\nwhile set +u; do break; done\n",
		"set -euo pipefail\nuntil set +o pipefail; do break; done\n",
		"set -euo pipefail\ncommand set +e\n",
		"set -euo pipefail\ncommand -- set +e\n",
		"set -euo pipefail\ncommand -p set +u\n",
		"set -euo pipefail\nif command -- set +o pipefail; then :; fi\n",
		"set -euo pipefail\nbuiltin set +u\n",
		"set -euo pipefail\nbuiltin -- set +e\n",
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

	// Comments, quoted strings, read-only command queries, and positional
	// `set -- +e` arguments must not trigger a false positive.
	safe := []string{
		"set -euo pipefail\n# do not use set +e here\necho \"set +e\"\n",
		"set -euo pipefail\ncommand -v set\n",
		"set -euo pipefail\ncommand -V set\n",
		"set -euo pipefail\ncommand -pv set\n",
		"set -euo pipefail\nset -- +e\n",
	}
	for _, script := range safe {
		if err := checkBenchFuzzHardeningStrictShell(script); err != nil {
			t.Errorf("safe script %q rejected unexpectedly: %v", script, err)
		}
	}
}
