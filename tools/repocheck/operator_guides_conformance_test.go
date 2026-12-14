// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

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
	quarantineGuideBacktickRe            = regexp.MustCompile("`([^`\n]+)`")
	quarantineGuideEnableKeyRe           = regexp.MustCompile(`(?i)\benable\s+` + "`" + `([a-z_]+(?:\.[a-z_]+)+)(?::[^` + "`" + `\n]+)?` + "`")
	quarantineGuideFetchingDepthClauseRe = regexp.MustCompile("`redaction\\.enabled: false`[^;.]*\\bdeeper than\\s+`limits\\.max_nesting_depth`[^;.]*`\\[REDACTED\\]`")
	quarantineGuideFetchingRaiseClauseRe = regexp.MustCompile("\\braising\\s+`limits\\.max_nesting_depth`\\s+later\\s+cannot\\s+restore\\b")
)

// extractFlags parses the Go source of cmd/<dir>/main.go and returns the
// flag names defined via flag.NewFlagSet methods (fs.String, fs.Int, fs.Bool,
// fs.Float64, fs.Duration, fs.Var), flag package equivalents, and any shared
// cliauth.RegisterFlags registration.
func extractFlags(t *testing.T, dir string) []string {
	t.Helper()
	repoRoot := testsupport.RepoRoot(t)
	src := filepath.Join(repoRoot, filepath.FromSlash(dir), "main.go")
	flags, usesCliauth := extractFlagsFromFile(t, src)
	if usesCliauth {
		sharedSrc := filepath.Join(repoRoot, "internal", "cliauth", "cliauth.go")
		sharedFlags, _ := extractFlagsFromFile(t, sharedSrc)
		flags = append(flags, sharedFlags...)
	}
	return flags
}

func extractFlagsFromFile(t *testing.T, src string) ([]string, bool) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, src, nil, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", src, err)
	}
	importsCliauth := false
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) == "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth" {
			importsCliauth = true
			break
		}
	}
	var (
		flags       []string
		usesCliauth bool
	)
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
		if importsCliauth && sel.Sel.Name == "RegisterFlags" {
			usesCliauth = true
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
	return flags, usesCliauth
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
	limitsPath := filepath.Join(repoRoot, "internal", "transform", "limits.go")
	rowsPath := filepath.Join(repoRoot, "internal", "transform", "rows.go")
	limitsSrc, err := os.ReadFile(limitsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", limitsPath, err)
	}
	rowsSrc, err := os.ReadFile(rowsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", rowsPath, err)
	}
	return extractQuarantineErrorCodesFromSource(t, limitsPath, limitsSrc, rowsPath, rowsSrc)
}

func isReasonSelector(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Reason"
}

func hasTopLevelStringReturn(stmts []ast.Stmt) bool {
	for _, stmt := range stmts {
		ret, ok := stmt.(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 1 {
			continue
		}
		if lit, ok := ret.Results[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			return true
		}
	}
	return false
}

// unconditionalReasonMatches returns the Reason constant identifiers that, on
// their own, unconditionally satisfy expr (handling both r.Reason == ReasonX
// and ReasonX == r.Reason as well as || combinations, while ignoring &&
// conjunctions that depend on extra predicates like FieldPath).
func unconditionalReasonMatches(expr ast.Expr, reasonsByIdent map[string]string) []string {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return unconditionalReasonMatches(e.X, reasonsByIdent)
	case *ast.BinaryExpr:
		switch e.Op {
		case token.EQL:
			if isReasonSelector(e.X) {
				if id, ok := e.Y.(*ast.Ident); ok {
					if _, isReason := reasonsByIdent[id.Name]; isReason {
						return []string{id.Name}
					}
				}
			}
			if isReasonSelector(e.Y) {
				if id, ok := e.X.(*ast.Ident); ok {
					if _, isReason := reasonsByIdent[id.Name]; isReason {
						return []string{id.Name}
					}
				}
			}
		case token.LOR:
			left := unconditionalReasonMatches(e.X, reasonsByIdent)
			right := unconditionalReasonMatches(e.Y, reasonsByIdent)
			return append(left, right...)
		}
	}
	return nil
}

func extractQuarantineErrorCodesFromSource(
	t *testing.T,
	limitsPath string,
	limitsSrc []byte,
	rowsPath string,
	rowsSrc []byte,
) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()

	limitsFile, err := parser.ParseFile(fset, limitsPath, limitsSrc, 0)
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

	rowsFile, err := parser.ParseFile(fset, rowsPath, rowsSrc, 0)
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
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			ret, ok := n.(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				return true
			}
			if lit, ok := ret.Results[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				val, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatalf("unquoting quarantineErrorCode literal %s: %v", lit.Value, err)
				}
				codes[val] = true
			}
			return true
		})
		for _, stmt := range fd.Body.List {
			if ifStmt, ok := stmt.(*ast.IfStmt); ok && ifStmt.Body != nil && hasTopLevelStringReturn(ifStmt.Body.List) {
				for _, ident := range unconditionalReasonMatches(ifStmt.Cond, reasonsByIdent) {
					unconditionalReasons[ident] = true
				}
				continue
			}
			sw, ok := stmt.(*ast.SwitchStmt)
			if !ok || sw.Body == nil {
				continue
			}
			taggedReasonSwitch := isReasonSelector(sw.Tag)
			for _, clause := range sw.Body.List {
				cc, ok := clause.(*ast.CaseClause)
				if !ok || !hasTopLevelStringReturn(cc.Body) {
					continue
				}
				for _, expr := range cc.List {
					if taggedReasonSwitch {
						if id, ok := expr.(*ast.Ident); ok {
							if _, isReason := reasonsByIdent[id.Name]; isReason {
								unconditionalReasons[id.Name] = true
							}
						}
						continue
					}
					if sw.Tag == nil {
						for _, ident := range unconditionalReasonMatches(expr, reasonsByIdent) {
							unconditionalReasons[ident] = true
						}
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

func validateConfigValueForType(rawVal, goType string) bool {
	val := strings.TrimSpace(rawVal)
	if val == "" {
		return false
	}
	switch goType {
	case "bool":
		return val == "true" || val == "false"
	case "int":
		_, err := strconv.ParseInt(val, 10, 64)
		return err == nil
	case "float64":
		f, err := strconv.ParseFloat(val, 64)
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case "time.Duration":
		_, err := time.ParseDuration(val)
		return err == nil
	case "string", "configopaque.String":
		// Reject bare YAML booleans (which unmarshal as bool, not string).
		return val != "true" && val != "false"
	case "[]string":
		return strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]")
	case "map[string]string":
		return strings.HasPrefix(val, "{") && strings.HasSuffix(val, "}")
	default:
		// Opaque upstream struct/optional blocks (sending_queue, retry_on_failure).
		return true
	}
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
	inFetchingOffloaded := false
	var fetchingOffloadedLines []string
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
			inFetchingOffloaded = false
			continue
		}
		if strings.HasPrefix(line, "### ") {
			inFetchingOffloaded = line == "### Fetching Offloaded Payloads"
			continue
		}
		if inFetchingOffloaded {
			fetchingOffloadedLines = append(fetchingOffloadedLines, rawLine)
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
			if code == "OVERSIZE_ROW" && !strings.Contains(line, "write.max_row_bytes") {
				problems = append(problems, "OVERSIZE_ROW row must reference write.max_row_bytes as the per-row size limit")
			}
			if code == "NESTING_DEPTH" {
				meaningCell := cells[2]
				actionCell := cells[3]
				meaningHasDepth := strings.Contains(meaningCell, "limits.max_nesting_depth")
				actionHasWarning := strings.Contains(actionCell, "limits.max_nesting_depth") &&
					strings.Contains(actionCell, "redaction.enabled: false") &&
					strings.Contains(actionCell, "[REDACTED]")
				if !meaningHasDepth || !actionHasWarning {
					problems = append(problems, "NESTING_DEPTH row must warn that over-depth values exceeding limits.max_nesting_depth are masked with [REDACTED] even when redaction.enabled: false, and reference limits.max_nesting_depth in both meaning and suggested action")
				}
			}
		}
	}

	normalizedFetchingOffloaded := strings.Join(strings.Fields(strings.Join(fetchingOffloadedLines, "\n")), " ")
	hasFetchingDepthWarning := quarantineGuideFetchingDepthClauseRe.MatchString(normalizedFetchingOffloaded) &&
		quarantineGuideFetchingRaiseClauseRe.MatchString(normalizedFetchingOffloaded)
	if !hasFetchingDepthWarning {
		problems = append(problems, "Fetching Offloaded Payloads section must warn that values deeper than limits.max_nesting_depth are masked with [REDACTED] even when redaction.enabled: false and note that raising limits.max_nesting_depth later cannot restore them")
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

	// 2. Verify every dotted native exporter YAML key referenced in the guide exists
	// in docs/config-inventory.md, validate every backticked `key: value` literal
	// against the key's declared type regardless of preceding verb, and catch
	// "Enable `<non-bool-key>`" remediation typos.
	//
	// Derive native section prefixes from docs/config-inventory.md rather than
	// hardcoding them, so opaque upstream Collector blocks (sending_queue,
	// retry_on_failure) whose subkeys are not enumerated in the inventory do not
	// false-fail on valid upstream subkeys like sending_queue.queue_size.
	nativeSectionPrefixes := map[string]bool{}
	for key := range configKeyTypes {
		if dot := strings.IndexByte(key, '.'); dot > 0 {
			nativeSectionPrefixes[key[:dot+1]] = true
		}
	}
	nonFencedDoc := strings.Join(nonFencedLines, "\n")
	for _, m := range quarantineGuideBacktickRe.FindAllStringSubmatch(nonFencedDoc, -1) {
		tokenText := strings.TrimSpace(m[1])
		keyCandidate := strings.TrimSpace(strings.TrimLeft(tokenText, "<>="))
		hasValue := false
		rawVal := ""
		if colon := strings.IndexByte(keyCandidate, ':'); colon > 0 {
			rawVal = strings.TrimSpace(keyCandidate[colon+1:])
			keyCandidate = strings.TrimSpace(keyCandidate[:colon])
			hasValue = true
		}
		if sp := strings.IndexAny(keyCandidate, " <=>"); sp > 0 {
			keyCandidate = strings.TrimSpace(keyCandidate[:sp])
		}
		if dot := strings.IndexByte(keyCandidate, '.'); dot > 0 && nativeSectionPrefixes[keyCandidate[:dot+1]] && !strings.HasSuffix(keyCandidate, ".*") {
			if _, ok := configKeyTypes[keyCandidate]; !ok {
				problems = append(problems, "unknown exporter configuration key in guide: "+keyCandidate)
				continue
			}
		}
		if hasValue {
			if typ, ok := configKeyTypes[keyCandidate]; ok && !validateConfigValueForType(rawVal, typ) {
				problems = append(problems, fmt.Sprintf("config key %s has type %s, incompatible with value %q in `%s`", keyCandidate, typ, rawVal, tokenText))
			}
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

func TestExtractQuarantineErrorCodesFromSource(t *testing.T) {
	const limitsSrc = `package transform
type Reason string
const (
	ReasonRowBytes  Reason = "row_bytes"
	ReasonInvalidID Reason = "invalid_id"
	ReasonValueSize Reason = "value_size"
)
`
	t.Run("lhs_reason_comparison", func(t *testing.T) {
		const rowsSrc = `package transform
import "strings"
func quarantineErrorCode(r Rejection) string {
	switch {
	case ReasonRowBytes == r.Reason:
		return "OVERSIZE_ROW"
	case r.Reason == ReasonInvalidID && r.FieldPath == "trace_id":
		return "INVALID_TRACE_ID"
	}
	return strings.ToUpper(string(r.Reason))
}
`
		got := extractQuarantineErrorCodesFromSource(t, "limits.go", []byte(limitsSrc), "rows.go", []byte(rowsSrc))
		want := map[string]bool{
			"OVERSIZE_ROW":     true,
			"INVALID_TRACE_ID": true,
			"INVALID_ID":       true,
			"VALUE_SIZE":       true,
		}
		if len(got) != len(want) {
			t.Fatalf("got codes %v, want %v", got, want)
		}
		for k := range want {
			if !got[k] {
				t.Errorf("missing expected code %q in %v", k, got)
			}
		}
	})

	t.Run("tagged_switch_with_nested_conditional_return", func(t *testing.T) {
		const rowsSrc = `package transform
import "strings"
func quarantineErrorCode(r Rejection) string {
	switch r.Reason {
	case ReasonRowBytes:
		return "OVERSIZE_ROW"
	case ReasonInvalidID:
		if r.FieldPath == "trace_id" {
			return "INVALID_TRACE_ID"
		}
	}
	return strings.ToUpper(string(r.Reason))
}
`
		got := extractQuarantineErrorCodesFromSource(t, "limits.go", []byte(limitsSrc), "rows.go", []byte(rowsSrc))
		want := map[string]bool{
			"OVERSIZE_ROW":     true,
			"INVALID_TRACE_ID": true,
			"INVALID_ID":       true,
			"VALUE_SIZE":       true,
		}
		if len(got) != len(want) {
			t.Fatalf("got codes %v, want %v", got, want)
		}
		for k := range want {
			if !got[k] {
				t.Errorf("missing expected code %q in %v", k, got)
			}
		}
	})
}

func TestQuarantineReplayGuideErrorCodesAndConfigKeys(t *testing.T) {
	validCodes := extractQuarantineErrorCodes(t)
	invText := testsupport.ReadRepoText(t, "docs/config-inventory.md")
	keyTypes := parseConfigInventoryKeyTypes(t, invText)
	guideText := testsupport.ReadRepoText(t, "docs/operator-guides/quarantine-replay-and-dlq.md")

	if problems := validateQuarantineReplayGuide(guideText, validCodes, keyTypes); len(problems) > 0 {
		t.Fatalf("docs/operator-guides/quarantine-replay-and-dlq.md conformance failures:\n- %s", strings.Join(problems, "\n- "))
	}

	t.Run("positive_cases", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			append string
		}{
			{
				name:   "upstream_sending_queue_and_retry_subkeys_allowed",
				append: "\nTune `sending_queue.queue_size`, `sending_queue.queue_size: 2048`, and `retry_on_failure.max_elapsed_time`.\n",
			},
			{
				name:   "valid_typed_key_value_references_allowed",
				append: "\nSet `offload.cache_size: 4096`, `offload.timeout: 15s`, and `write.backpressure.decrease_factor: 0.5`.\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if probs := validateQuarantineReplayGuide(guideText+tc.append, validCodes, keyTypes); len(probs) > 0 {
					t.Fatalf("expected zero problems, got %v", probs)
				}
			})
		}
	})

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
				name: "enable_non_bool_cache_size_with_int_value_rejected",
				mutate: func(s string) string {
					return s + "\nEnable `offload.cache_size: 4096` to deduplicate uploads.\n"
				},
				want: "Enable `offload.cache_size`",
			},
			{
				name: "enable_non_bool_cache_size_with_bool_value_rejected",
				mutate: func(s string) string {
					return s + "\nEnable `offload.cache_size: true` to deduplicate uploads.\n"
				},
				want: "config key offload.cache_size has type int, incompatible with value \"true\"",
			},
			{
				name: "set_non_bool_cache_size_to_bool_rejected",
				mutate: func(s string) string {
					return s + "\nSet `offload.cache_size: true` to deduplicate uploads.\n"
				},
				want: "config key offload.cache_size has type int, incompatible with value \"true\"",
			},
			{
				name: "set_bool_key_to_int_rejected",
				mutate: func(s string) string {
					return s + "\nSet `offload.enabled: 1`.\n"
				},
				want: "config key offload.enabled has type bool, incompatible with value \"1\"",
			},
			{
				name: "set_duration_key_to_bool_rejected",
				mutate: func(s string) string {
					return s + "\nSet `offload.timeout: true`.\n"
				},
				want: "config key offload.timeout has type time.Duration, incompatible with value \"true\"",
			},
			{
				name: "set_string_key_to_bool_rejected",
				mutate: func(s string) string {
					return s + "\nSet `offload.bucket: true`.\n"
				},
				want: "config key offload.bucket has type string, incompatible with value \"true\"",
			},
			{
				name: "oversize_row_10mb_without_max_row_bytes_rejected",
				mutate: func(s string) string {
					return s + "\n| `OVERSIZE_ROW` | Row exceeded BigQuery 10 MB limit | Trim payload |\n"
				},
				want: "OVERSIZE_ROW row must reference write.max_row_bytes",
			},
			{
				name: "oversize_row_replacing_real_row_without_max_row_bytes_or_10mb_rejected",
				mutate: func(s string) string {
					lines := strings.Split(s, "\n")
					for i, line := range lines {
						if strings.HasPrefix(strings.TrimSpace(line), "| `OVERSIZE_ROW` |") {
							lines[i] = "| `OVERSIZE_ROW` | Serialized row was too large | Trim payload |"
						}
					}
					return strings.Join(lines, "\n")
				},
				want: "OVERSIZE_ROW row must reference write.max_row_bytes",
			},
			{
				name: "fetching_offloaded_payloads_missing_redacted_only_rejected",
				mutate: func(s string) string {
					return strings.Replace(s, "are masked with `[REDACTED]` to bound", "are masked with `placeholder` to bound", 1)
				},
				want: "Fetching Offloaded Payloads section must warn",
			},
			{
				name: "fetching_offloaded_payloads_missing_redaction_enabled_false_only_rejected",
				mutate: func(s string) string {
					return strings.Replace(s, "when `redaction.enabled: false`, values nested deeper than", "when `redaction.enabled: true`, values nested deeper than", 1)
				},
				want: "Fetching Offloaded Payloads section must warn",
			},
			{
				name: "fetching_offloaded_payloads_missing_max_nesting_depth_only_rejected",
				mutate: func(s string) string {
					const startMarker = "### Fetching Offloaded Payloads"
					const endMarker = "### Enterprise Authentication"
					start := strings.Index(s, startMarker)
					end := strings.Index(s, endMarker)
					if start < 0 || end <= start {
						return s
					}
					section := strings.ReplaceAll(s[start:end], "limits.max_nesting_depth", "limits.max_collection_size")
					return s[:start] + section + s[end:]
				},
				want: "Fetching Offloaded Payloads section must warn",
			},
			{
				name: "fetching_offloaded_payloads_threshold_clause_swapped_key_rejected",
				mutate: func(s string) string {
					return strings.Replace(s, "deeper than\n`limits.max_nesting_depth`", "deeper than\n`limits.max_collection_size`", 1)
				},
				want: "Fetching Offloaded Payloads section must warn",
			},
			{
				name: "fetching_offloaded_payloads_raise_clause_swapped_key_rejected",
				mutate: func(s string) string {
					return strings.Replace(s, "raising `limits.max_nesting_depth` later", "raising `limits.max_collection_size` later", 1)
				},
				want: "Fetching Offloaded Payloads section must warn",
			},
			{
				name: "fetching_offloaded_payloads_resets_at_h2_section_boundary",
				mutate: func(s string) string {
					const fetchMarker = "### Fetching Offloaded Payloads"
					const enterpriseMarker = "### Enterprise Authentication"
					const triageMarker = "## Error Triage"
					fetchIdx := strings.Index(s, fetchMarker)
					entIdx := strings.Index(s, enterpriseMarker)
					triageIdx := strings.Index(s, triageMarker)
					if fetchIdx < 0 || entIdx <= fetchIdx || triageIdx <= entIdx {
						return s
					}
					strippedFetch := strings.ReplaceAll(s[fetchIdx:entIdx], "redaction.enabled: false", "redaction.enabled: true")
					strippedFetch = strings.ReplaceAll(strippedFetch, "limits.max_nesting_depth", "limits.max_collection_size")
					strippedFetch = strings.ReplaceAll(strippedFetch, "[REDACTED]", "placeholder")
					return s[:fetchIdx] + strippedFetch + s[triageIdx:]
				},
				want: "Fetching Offloaded Payloads section must warn",
			},
			{
				name: "nesting_depth_row_missing_redaction_enabled_false_only_rejected",
				mutate: func(s string) string {
					lines := strings.Split(s, "\n")
					for i, line := range lines {
						if strings.HasPrefix(strings.TrimSpace(line), "| `NESTING_DEPTH` |") {
							lines[i] = strings.Replace(line, "redaction.enabled: false", "redaction.enabled: true", 1)
						}
					}
					return strings.Join(lines, "\n")
				},
				want: "NESTING_DEPTH row must warn",
			},
			{
				name: "nesting_depth_row_missing_redacted_only_rejected",
				mutate: func(s string) string {
					lines := strings.Split(s, "\n")
					for i, line := range lines {
						if strings.HasPrefix(strings.TrimSpace(line), "| `NESTING_DEPTH` |") {
							lines[i] = strings.Replace(line, "`[REDACTED]`", "`placeholder`", 1)
						}
					}
					return strings.Join(lines, "\n")
				},
				want: "NESTING_DEPTH row must warn",
			},
			{
				name: "nesting_depth_row_meaning_swapped_key_rejected",
				mutate: func(s string) string {
					lines := strings.Split(s, "\n")
					for i, line := range lines {
						if strings.HasPrefix(strings.TrimSpace(line), "| `NESTING_DEPTH` |") {
							lines[i] = strings.Replace(line, "exceeded `limits.max_nesting_depth`", "exceeded `limits.max_collection_size`", 1)
						}
					}
					return strings.Join(lines, "\n")
				},
				want: "NESTING_DEPTH row must warn",
			},
			{
				name: "nesting_depth_row_action_swapped_key_rejected",
				mutate: func(s string) string {
					lines := strings.Split(s, "\n")
					for i, line := range lines {
						if strings.HasPrefix(strings.TrimSpace(line), "| `NESTING_DEPTH` |") {
							lines[i] = strings.Replace(line, "raise `limits.max_nesting_depth`", "raise `limits.max_collection_size`", 1)
						}
					}
					return strings.Join(lines, "\n")
				},
				want: "NESTING_DEPTH row must warn",
			},
			{
				name: "nesting_depth_row_both_keys_swapped_rejected",
				mutate: func(s string) string {
					lines := strings.Split(s, "\n")
					for i, line := range lines {
						if strings.HasPrefix(strings.TrimSpace(line), "| `NESTING_DEPTH` |") {
							lines[i] = strings.ReplaceAll(line, "limits.max_nesting_depth", "limits.max_collection_size")
						}
					}
					return strings.Join(lines, "\n")
				},
				want: "NESTING_DEPTH row must warn",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mutated := tc.mutate(guideText)
				if mutated == guideText {
					t.Fatalf("mutation %q did not change guideText", tc.name)
				}
				probs := validateQuarantineReplayGuide(mutated, validCodes, keyTypes)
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
