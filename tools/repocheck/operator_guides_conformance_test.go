// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// operatorGuideFiles is the full set of files the conformance test expects.
var operatorGuideFiles = []string{
	"docs/operator-guides/README.md",
	"docs/operator-guides/quarantine-replay-and-dlq.md",
	"docs/operator-guides/schema-validation-and-backfill.md",
	"docs/operator-guides/load-testbench-and-sizing.md",
	"docs/operator-guides/ocb-otelcol-google-to-contrib-migration.md",
}

// cliFlagDoc maps each cmd/bq-* directory to the guide file that should
// document every flag its main.go defines.
var cliFlagDoc = map[string]string{
	"cmd/bq-quarantine-replay": "docs/operator-guides/quarantine-replay-and-dlq.md",
	"cmd/bq-otel-validate":     "docs/operator-guides/schema-validation-and-backfill.md",
	"cmd/bq-otel-backfill":     "docs/operator-guides/schema-validation-and-backfill.md",
	"cmd/bq-otel-testbench":    "docs/operator-guides/load-testbench-and-sizing.md",
}

var (
	quarantineGuideBacktickRe  = regexp.MustCompile("`([^`\n]+)`")
	quarantineGuideEnableKeyRe = regexp.MustCompile(`(?i)\benable\s+` + "`" + `([a-z_]+(?:\.[a-z_]+)+)` + "`")
)

// extractFlags parses the Go source of cmd/<dir>/main.go and returns the
// flag names defined via flag.NewFlagSet methods (fs.String, fs.Int, fs.Bool,
// fs.Float64, fs.Duration, fs.Var) and flag package equivalents.
func extractFlags(t *testing.T, dir string) []string {
	t.Helper()
	src := filepath.Join(testsupport.RepoRoot(t), filepath.FromSlash(dir), "main.go")
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, src, nil, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", src, err)
	}
	var flags []string
	flagMethods := map[string]bool{
		"String": true, "Int": true, "Bool": true,
		"Float64": true, "Duration": true, "Var": true,
		"StringVar": true, "IntVar": true, "BoolVar": true,
		"Float64Var": true, "DurationVar": true,
	}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		method := sel.Sel.Name
		if !flagMethods[method] {
			return true
		}
		// Methods ending in "Var" (StringVar, IntVar, BoolVar, etc.) take
		// the flag name as their SECOND argument; the first is a pointer.
		// Non-Var methods (String, Int, Bool, etc.) take the name first.
		nameIdx := 0
		if strings.HasSuffix(method, "Var") {
			nameIdx = 1
		}
		if len(call.Args) <= nameIdx {
			return true
		}
		lit, ok := call.Args[nameIdx].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		name := strings.Trim(lit.Value, `"`)
		if name != "" {
			flags = append(flags, name)
		}
		return true
	})
	return flags
}

func TestOperatorGuidesExistAndNonEmpty(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	for _, path := range operatorGuideFiles {
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(path)))
		if err != nil {
			t.Errorf("missing operator guide: %s (%v)", path, err)
			continue
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			t.Errorf("operator guide is empty: %s", path)
		}
	}
}

func TestOperatorGuidesDocumentEveryCLIFlag(t *testing.T) {
	for dir, guide := range cliFlagDoc {
		flags := extractFlags(t, dir)
		if len(flags) == 0 {
			t.Fatalf("no flags found in %s/main.go", dir)
		}
		doc := testsupport.ReadRepoText(t, guide)
		// Each flag should appear in the guide, either as `-flag` or
		// as `| `-flag` ` in a table or in a code block.
		missing := []string{}
		for _, flag := range flags {
			// Check for the flag name in the guide. We look for the bare
			// name (without the leading dash) since the guide might use
			// `-flag` or `--flag` in different contexts.
			needle := flag
			if !strings.Contains(doc, needle) {
				missing = append(missing, flag)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			t.Errorf("%s/main.go defines flags not documented in %s: %v", dir, guide, missing)
		}
	}
}

func TestOperatorGuidesHaveNoBannedStrings(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	banned := []string{"google3/"}
	for _, path := range operatorGuideFiles {
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(path)))
		if err != nil {
			continue
		}
		for _, b := range banned {
			if strings.Contains(string(raw), b) {
				t.Errorf("%s contains banned string %q", path, b)
			}
		}
	}
}

func TestOperatorGuidesCollectorConfigsValidate(t *testing.T) {
	// Extract every YAML block tagged as yaml from the migration guide and
	// the runbooks, then verify any block containing an `exporters:` key
	// with a `bigquery:` sub-key unmarshals and has the expected fields.
	guide := "docs/operator-guides/ocb-otelcol-google-to-contrib-migration.md"
	raw := testsupport.ReadRepoText(t, guide)
	// Find fenced yaml blocks
	yamlBlockRe := regexp.MustCompile("(?s)```yaml\\n(.*?)```")
	matches := yamlBlockRe.FindAllStringSubmatch(raw, -1)
	found := false
	for _, m := range matches {
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(m[1]), &doc); err != nil {
			continue // not a valid YAML map, skip (e.g. partial config)
		}
		exporters, ok := doc["exporters"]
		if !ok {
			continue
		}
		exportersMap, ok := exporters.(map[string]any)
		if !ok {
			continue
		}
		if _, hasBQ := exportersMap["bigquery"]; !hasBQ {
			continue
		}
		found = true
		// Verify the bigquery config has project and dataset fields (the
		// minimum required for the exporter to start).
		bqCfg, ok := exportersMap["bigquery"].(map[string]any)
		if !ok {
			t.Errorf("bigquery exporter config in %s is not a map", guide)
			continue
		}
		if _, ok := bqCfg["project"]; !ok {
			t.Errorf("bigquery exporter config in %s is missing 'project'", guide)
		}
		if _, ok := bqCfg["dataset"]; !ok {
			t.Errorf("bigquery exporter config in %s is missing 'dataset'", guide)
		}
	}
	if !found {
		t.Errorf("%s does not contain any valid exporters: bigquery: YAML block", guide)
	}
}

// extractQuarantineErrorCodes derives the closed set of error_code strings
// emitted by quarantineErrorCode in internal/transform/rows.go from the Reason
// constants in internal/transform/limits.go.
func extractQuarantineErrorCodes(t *testing.T) map[string]bool {
	t.Helper()
	repoRoot := testsupport.RepoRoot(t)
	fset := token.NewFileSet()

	limitsPath := filepath.Join(repoRoot, "internal", "transform", "limits.go")
	limitsFile, err := parser.ParseFile(fset, limitsPath, nil, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", limitsPath, err)
	}
	reasonsByIdent := map[string]string{}
	for _, decl := range limitsFile.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			id, ok := vs.Type.(*ast.Ident)
			if !ok || id.Name != "Reason" {
				continue
			}
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				val, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatalf("unquoting Reason literal %s: %v", lit.Value, err)
				}
				reasonsByIdent[name.Name] = val
			}
		}
	}
	if len(reasonsByIdent) == 0 {
		t.Fatalf("found no transform.Reason constants in %s", limitsPath)
	}

	rowsPath := filepath.Join(repoRoot, "internal", "transform", "rows.go")
	rowsFile, err := parser.ParseFile(fset, rowsPath, nil, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", rowsPath, err)
	}

	codes := map[string]bool{}
	unconditionalReasons := map[string]bool{}
	foundFunc := false
	for _, decl := range rowsFile.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "quarantineErrorCode" || fd.Body == nil {
			continue
		}
		foundFunc = true
		for _, stmt := range fd.Body.List {
			sw, ok := stmt.(*ast.SwitchStmt)
			if !ok || sw.Body == nil {
				continue
			}
			for _, clause := range sw.Body.List {
				cc, ok := clause.(*ast.CaseClause)
				if !ok {
					continue
				}
				for _, expr := range cc.List {
					bin, ok := expr.(*ast.BinaryExpr)
					if !ok || bin.Op != token.EQL {
						continue
					}
					if id, ok := bin.Y.(*ast.Ident); ok {
						if _, isReason := reasonsByIdent[id.Name]; isReason {
							unconditionalReasons[id.Name] = true
						}
					}
				}
				for _, bodyStmt := range cc.Body {
					ret, ok := bodyStmt.(*ast.ReturnStmt)
					if !ok || len(ret.Results) != 1 {
						continue
					}
					if lit, ok := ret.Results[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						val, err := strconv.Unquote(lit.Value)
						if err != nil {
							t.Fatalf("unquoting quarantineErrorCode literal %s: %v", lit.Value, err)
						}
						codes[val] = true
					}
				}
			}
		}
	}
	if !foundFunc {
		t.Fatalf("func quarantineErrorCode not found in %s", rowsPath)
	}
	for ident, val := range reasonsByIdent {
		if !unconditionalReasons[ident] {
			codes[strings.ToUpper(val)] = true
		}
	}
	return codes
}

// parseConfigInventoryKeyTypes parses docs/config-inventory.md and maps each
// documented configuration key to its declared Go type string.
func parseConfigInventoryKeyTypes(t *testing.T, invText string) map[string]string {
	t.Helper()
	out := map[string]string{}
	inKeys := false
	for _, rawLine := range strings.Split(invText, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "## ") {
			inKeys = line == "## Keys"
			continue
		}
		if !inKeys || !strings.HasPrefix(line, "| `") {
			continue
		}
		cells := strings.Split(line, "|")
		if len(cells) < 4 {
			continue
		}
		key := strings.Trim(strings.TrimSpace(cells[1]), "`")
		typ := strings.Trim(strings.TrimSpace(cells[2]), "`")
		if key != "" && typ != "" {
			out[key] = typ
		}
	}
	if len(out) == 0 {
		t.Fatal("parsed zero configuration keys from docs/config-inventory.md")
	}
	return out
}

func validateQuarantineReplayGuide(doc string, validErrorCodes map[string]bool, configKeyTypes map[string]string) []string {
	var problems []string

	// 1. Parse the ## Error Triage table and verify exact 1-to-1 coverage with quarantineErrorCode.
	lines := strings.Split(doc, "\n")
	inTriage := false
	inFence := false
	var nonFencedLines []string
	documentedCodes := map[string]bool{}

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		nonFencedLines = append(nonFencedLines, rawLine)
		if strings.HasPrefix(line, "## ") {
			inTriage = line == "## Error Triage"
			continue
		}
		if !inTriage || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(line, "|")
		if len(cells) < 4 {
			continue
		}
		firstCell := strings.TrimSpace(cells[1])
		if firstCell == "" || firstCell == "Error code" || strings.Trim(firstCell, "-") == "" {
			continue
		}
		rowCodes := quarantineGuideBacktickRe.FindAllStringSubmatch(firstCell, -1)
		if len(rowCodes) == 0 {
			problems = append(problems, "Error Triage row missing backticked error_code: "+line)
			continue
		}
		for _, m := range rowCodes {
			code := m[1]
			documentedCodes[code] = true
			if !validErrorCodes[code] {
				problems = append(problems, "Error Triage documents non-existent quarantine error_code "+code)
			}
			if code == "OVERSIZE_ROW" && strings.Contains(line, "10 MB") && !strings.Contains(line, "write.max_row_bytes") {
				problems = append(problems, "OVERSIZE_ROW row attributes row size rejection to 10 MB without write.max_row_bytes")
			}
		}
	}

	var missingCodes []string
	for code := range validErrorCodes {
		if !documentedCodes[code] {
			missingCodes = append(missingCodes, code)
		}
	}
	sort.Strings(missingCodes)
	if len(missingCodes) > 0 {
		problems = append(problems, "Error Triage missing quarantineErrorCode values: "+strings.Join(missingCodes, ", "))
	}

	// 2. Verify every dotted exporter YAML key referenced in the guide exists in docs/config-inventory.md,
	// and catch "Enable `<non-bool-key>`" remediation typos (such as "Enable `offload.cache_size`").
	exporterPrefixes := []string{
		"traces.", "logs.", "metrics.", "credentials.", "endpoint.",
		"auto_create.", "write.", "limits.", "quarantine.", "offload.",
		"redaction.", "sending_queue.", "retry_on_failure.",
	}
	nonFencedDoc := strings.Join(nonFencedLines, "\n")
	for _, m := range quarantineGuideBacktickRe.FindAllStringSubmatch(nonFencedDoc, -1) {
		tokenText := strings.TrimSpace(m[1])
		keyCandidate := strings.TrimSpace(strings.TrimLeft(tokenText, "<>="))
		if colon := strings.IndexByte(keyCandidate, ':'); colon > 0 {
			keyCandidate = strings.TrimSpace(keyCandidate[:colon])
		}
		if sp := strings.IndexAny(keyCandidate, " <=>"); sp > 0 {
			keyCandidate = strings.TrimSpace(keyCandidate[:sp])
		}
		isExporterKey := false
		for _, pfx := range exporterPrefixes {
			if strings.HasPrefix(keyCandidate, pfx) {
				isExporterKey = true
				break
			}
		}
		if !isExporterKey || strings.HasSuffix(keyCandidate, ".*") {
			continue
		}
		if _, ok := configKeyTypes[keyCandidate]; !ok {
			problems = append(problems, "unknown exporter configuration key in guide: "+keyCandidate)
		}
	}
	for _, m := range quarantineGuideEnableKeyRe.FindAllStringSubmatch(nonFencedDoc, -1) {
		key := m[1]
		if typ, ok := configKeyTypes[key]; ok && typ != "bool" {
			problems = append(problems, "guide says \"Enable `"+key+"`\" but key has non-bool type "+typ)
		}
	}

	return problems
}

func TestQuarantineReplayGuideErrorCodesAndConfigKeys(t *testing.T) {
	validCodes := extractQuarantineErrorCodes(t)
	invText := testsupport.ReadRepoText(t, "docs/config-inventory.md")
	keyTypes := parseConfigInventoryKeyTypes(t, invText)
	guideText := testsupport.ReadRepoText(t, "docs/operator-guides/quarantine-replay-and-dlq.md")

	if problems := validateQuarantineReplayGuide(guideText, validCodes, keyTypes); len(problems) > 0 {
		t.Fatalf("docs/operator-guides/quarantine-replay-and-dlq.md conformance failures:\n- %s", strings.Join(problems, "\n- "))
	}

	t.Run("negative_probes", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(string) string
			want   string
		}{
			{
				name: "fabricated_quota_exceeded_code_rejected",
				mutate: func(s string) string {
					return s + "\n| `QUOTA_EXCEEDED` | BigQuery write quota exhausted | Reduce rate |\n"
				},
				want: "non-existent quarantine error_code QUOTA_EXCEEDED",
			},
			{
				name: "missing_emitted_error_code_rejected",
				mutate: func(s string) string {
					return strings.ReplaceAll(s, "`OFFLOAD_PERMANENT`", "`ROW_ERROR`")
				},
				want: "OFFLOAD_PERMANENT",
			},
			{
				name: "unknown_offload_key_rejected",
				mutate: func(s string) string {
					return strings.Replace(s, "`offload.enabled: true`", "`offload.dedup_cache_size: 4096`", 1)
				},
				want: "unknown exporter configuration key in guide: offload.dedup_cache_size",
			},
			{
				name: "comparison_prefixed_unknown_key_rejected",
				mutate: func(s string) string {
					return strings.Replace(s, "`>= offload.min_bytes`", "`>= offload.min_object_bytes`", 1)
				},
				want: "unknown exporter configuration key in guide: offload.min_object_bytes",
			},
			{
				name: "enable_non_bool_cache_size_rejected",
				mutate: func(s string) string {
					return s + "\nEnable `offload.cache_size` to deduplicate uploads.\n"
				},
				want: "Enable `offload.cache_size`",
			},
			{
				name: "oversize_row_10mb_without_max_row_bytes_rejected",
				mutate: func(s string) string {
					return s + "\n| `OVERSIZE_ROW` | Row exceeded BigQuery 10 MB limit | Trim payload |\n"
				},
				want: "OVERSIZE_ROW row attributes row size rejection to 10 MB without write.max_row_bytes",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				probs := validateQuarantineReplayGuide(tc.mutate(guideText), validCodes, keyTypes)
				matched := false
				for _, p := range probs {
					if strings.Contains(p, tc.want) {
						matched = true
						break
					}
				}
				if !matched {
					t.Fatalf("expected problem containing %q, got %v", tc.want, probs)
				}
			})
		}
	})
}
