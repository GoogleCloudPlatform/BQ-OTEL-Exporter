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

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/validate"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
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

// The depth-masking clauses below match the shape of the sentence, not just
// the tokens it mentions: the affirmative condition ("even when
// `redaction.enabled: false`"), then the affirmative outcome ("are masked
// with `[REDACTED]`") inside the same clause. "except when ..." and "are not
// masked ..." do not match. Whitespace is matched with \s+ so re-wrapping
// the prose does not matter, and "raise"/"raising" may start a sentence.
const (
	quarantineGuideEvenRedactionOffPattern = "(?i:\\beven\\s+(?:when|with|if))\\s+`redaction\\.enabled: false`"
	quarantineGuideMaskedPattern           = "\\b(?:are|is)\\s+masked\\s+with\\s+`\\[REDACTED\\]`"
	quarantineGuideDepthKeyPattern         = "`limits\\.max_nesting_depth`"
	// quarantineGuideSameClauseSpan matches prose and inline code spans inside
	// a single clause (allowing dots inside backticked identifiers without
	// crossing a prose semicolon or period).
	quarantineGuideSameClauseSpan = "(?:[^;.`]|`[^`\n]*`)*"
)

var (
	quarantineGuideBacktickRe            = regexp.MustCompile("`([^`\n]+)`")
	quarantineGuideEnableKeyRe           = regexp.MustCompile(`(?i)\benable\s+` + "`" + `([a-z_]+(?:\.[a-z_]+)+)(?::[^` + "`" + `\n]+)?` + "`")
	quarantineGuideFetchingDepthClauseRe = regexp.MustCompile("(?:" +
		quarantineGuideEvenRedactionOffPattern + quarantineGuideSameClauseSpan +
		"\\bdeeper\\s+than\\s+" + quarantineGuideDepthKeyPattern + quarantineGuideSameClauseSpan +
		quarantineGuideMaskedPattern +
		"|" +
		"\\bdeeper\\s+than\\s+" + quarantineGuideDepthKeyPattern + quarantineGuideSameClauseSpan +
		quarantineGuideMaskedPattern + quarantineGuideSameClauseSpan +
		quarantineGuideEvenRedactionOffPattern +
		"|" +
		"\\bdeeper\\s+than\\s+" + quarantineGuideDepthKeyPattern + quarantineGuideSameClauseSpan +
		quarantineGuideEvenRedactionOffPattern + quarantineGuideSameClauseSpan +
		quarantineGuideMaskedPattern +
		")")
	quarantineGuideFetchingRaiseClauseRe = regexp.MustCompile("(?i:\\braising)\\s+" + quarantineGuideDepthKeyPattern +
		"\\s+later\\s+cannot\\s+restore\\b")
	quarantineGuideNestingMeaningClauseRe = regexp.MustCompile("\\bexceeded\\s+" + quarantineGuideDepthKeyPattern)
	quarantineGuideNestingRaiseClauseRe   = regexp.MustCompile("(?i:\\brais(?:e|ing))\\s+" + quarantineGuideDepthKeyPattern)
	quarantineGuideNestingMaskClauseRe    = regexp.MustCompile("(?:" +
		quarantineGuideEvenRedactionOffPattern + quarantineGuideSameClauseSpan + quarantineGuideMaskedPattern +
		"|" +
		quarantineGuideMaskedPattern + quarantineGuideSameClauseSpan + quarantineGuideEvenRedactionOffPattern +
		")")

	// guideConfigKeyTokenRe matches one configuration key token such as
	// `timeout`, `offload.cache_size`, or `limits.*`.
	guideConfigKeyTokenRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*(?:\.\*)?$`)

	guideHTTPStatusRe = regexp.MustCompile("`([1-5][0-9]{2})`")
	// guideRetryableStatusListRe captures the statuses a triage row lists as
	// retried, including slash-separated and Oxford-comma lists such as
	// "excluding retryable `401`/`408`/`429`" or
	// "excluding retryable `401`, `408`, and `429`", plus any `3xx` wildcard
	// so a retryable `3xx` entry is rejected rather than credited as permanent.
	guideRetryableStatusListRe = regexp.MustCompile(
		"(?i)\\bexcluding\\s+retryable\\s+(" +
			"(?:`(?:[1-5][0-9]{2}|3xx)`|\\b3xx\\b)" +
			"(?:(?:\\s*/\\s*|\\s*,\\s*(?:(?:and|or)\\s+)?|\\s+(?:and|or)\\s+)" +
			"(?:`(?:[1-5][0-9]{2}|3xx)`|\\b3xx\\b))*)",
	)
	// guideOffload3xxWildcardRe matches standalone 3xx shorthand in triage prose.
	guideOffload3xxWildcardRe = regexp.MustCompile("(?i)`?\\b3xx\\b`?")
	// guideOffload3xxCauseRe requires the OFFLOAD_PERMANENT cause prose to
	// mention HTTP 3xx (or a backticked 3xx status code) and redirect(s) in
	// the same clause, so an unrelated 3xx code elsewhere cannot satisfy it.
	guideOffload3xxCauseRe = regexp.MustCompile(
		"(?i)(?:`?\\b3xx\\b`?|`3[0-9][0-9]`)" + quarantineGuideSameClauseSpan + "\\bredirects?\\b" +
			"|\\bredirects?\\b" + quarantineGuideSameClauseSpan + "(?:`?\\b3xx\\b`?|`3[0-9][0-9]`)",
	)
	// guideOffloadRedirectActionRe requires the OFFLOAD_PERMANENT suggested
	// action to instruct operators to check the GCS endpoint or proxy for HTTP
	// 3xx redirects within the same clause.
	guideOffloadRedirectActionRe = regexp.MustCompile(
		"(?i)(?:\\b(?:gcs\\s+)?endpoint\\b|\\bproxy\\b)" + quarantineGuideSameClauseSpan + "(?:\\b3xx\\b|\\bredirects?\\b)" +
			"|(?:\\b3xx\\b|\\bredirects?\\b)" + quarantineGuideSameClauseSpan + "(?:\\b(?:gcs\\s+)?endpoint\\b|\\bproxy\\b)",
	)
	// guideNegatedEncryptionServiceAgentRe rejects prose that excludes the
	// BigQuery encryption service agent (for example after swapping identities
	// into "(not the BigQuery encryption service agent)").
	guideNegatedEncryptionServiceAgentRe = regexp.MustCompile(
		`(?i)\b(?:not|rather\s+than|instead\s+of|except)\s+(?:the\s+)?BigQuery\s+encryption\s+service\s+agent\b`,
	)
	// guideEncryptionServiceAgentKMSClauseRe requires an affirmative clause
	// attributing the Cloud KMS role/permissions to the BigQuery encryption
	// service agent, allowing an optional balanced parenthetical like
	// "(not the Collector identity)" before the verb.
	guideEncryptionServiceAgentKMSClauseRe = regexp.MustCompile(
		`(?i)\bBigQuery\s+encryption\s+service\s+agent\b` +
			`(?:\s*\([^()]*\))?` +
			`\s+(?:holds|has|needs|requires|is\s+granted)\b` +
			quarantineGuideSameClauseSpan +
			"(?:`roles/cloudkms\\.cryptoKeyEncrypterDecrypter`|\\bCloud\\s+KMS\\b)",
	)
)

const validateCommandName = "bq-otel-validate"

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

// cliGuideSection returns the Markdown section belonging to cliName. In a
// multi-CLI guide (such as schema-validation-and-backfill.md) each CLI lives
// under its own `## <cliName>` heading; in a single-CLI guide with no `## bq-`
// headings the entire document belongs to that CLI.
func cliGuideSection(doc, cliName string) string {
	normalized := strings.ReplaceAll(strings.ReplaceAll(doc, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(normalized, "\n")
	targetHeading := "## " + cliName

	inFence := false
	hasMultiCLISections := false
	startIdx := -1
	endIdx := len(lines)

	for i, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if strings.HasPrefix(line, "## bq-") {
			hasMultiCLISections = true
		}
		if startIdx < 0 {
			if line == targetHeading {
				startIdx = i
			}
			continue
		}
		if strings.HasPrefix(line, "## ") {
			endIdx = i
			break
		}
	}

	if startIdx >= 0 {
		return strings.Join(lines[startIdx:endIdx], "\n")
	}
	if hasMultiCLISections {
		return ""
	}
	return normalized
}

// missingDocumentedCLIFlags returns sorted flag names that are not documented
// as backticked `-$flag` tokens inside cliName's own section of doc.
func missingDocumentedCLIFlags(doc, cliName string, flags []string) []string {
	section := cliGuideSection(doc, cliName)
	var missing []string
	for _, flag := range flags {
		if !strings.Contains(section, "`-"+flag+"`") {
			missing = append(missing, flag)
		}
	}
	sort.Strings(missing)
	return missing
}

func TestOperatorGuidesDocumentEveryCLIFlag(t *testing.T) {
	for dir, guide := range cliFlagDoc {
		flags := extractFlags(t, dir)
		if len(flags) == 0 {
			t.Fatalf("no flags found in %s/main.go", dir)
		}
		doc := testsupport.ReadRepoText(t, guide)
		cliName := filepath.Base(dir)
		if missing := missingDocumentedCLIFlags(doc, cliName, flags); len(missing) > 0 {
			t.Errorf("%s/main.go defines flags not documented in %s section %q: %v", dir, guide, cliName, missing)
		}
	}
}

func TestMissingDocumentedCLIFlags(t *testing.T) {
	backfillFlags := extractFlags(t, "cmd/bq-otel-backfill")
	schemaGuide := testsupport.ReadRepoText(t, "docs/operator-guides/schema-validation-and-backfill.md")

	t.Run("omitted_dry_run_in_backfill_fails_despite_validate_prose", func(t *testing.T) {
		doc := strings.ReplaceAll(schemaGuide, "`-dry-run`", "`-dry-run-removed`")
		doc = strings.Replace(doc, "## bq-otel-validate\n", "## bq-otel-validate\n\nDry-run (`-dry-run` and dry-run) notes belong only to validate here.\n", 1)
		doc = strings.Replace(doc, "## bq-otel-backfill\n", "## bq-otel-backfill\n\nProse mentioning dry-run without a backticked flag token.\n", 1)
		missing := missingDocumentedCLIFlags(doc, "bq-otel-backfill", backfillFlags)
		if !strings.Contains(strings.Join(missing, ","), "dry-run") {
			t.Fatalf("expected missing dry-run in bq-otel-backfill section, got %v", missing)
		}
	})

	t.Run("missing_section_heading_in_multi_cli_guide_fails", func(t *testing.T) {
		doc := strings.Replace(schemaGuide, "## bq-otel-backfill", "## Historical Backfill", 1)
		missing := missingDocumentedCLIFlags(doc, "bq-otel-backfill", backfillFlags)
		if len(missing) != len(backfillFlags) {
			t.Fatalf("expected all %d flags missing when section heading is absent, got %v", len(backfillFlags), missing)
		}
	})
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
			if ifStmt, ok := stmt.(*ast.IfStmt); ok {
				// Walk the whole if / else if chain: an else-if branch that
				// returns a literal claims its Reason just like the first one.
				for cur := ifStmt; cur != nil; {
					if cur.Body != nil && hasTopLevelStringReturn(cur.Body.List) {
						for _, ident := range unconditionalReasonMatches(cur.Cond, reasonsByIdent) {
							unconditionalReasons[ident] = true
						}
					}
					next, _ := cur.Else.(*ast.IfStmt)
					cur = next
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

// yamlScalarIsBool reports whether YAML decodes val as a boolean. It covers
// every spelling the decoder accepts (true, True, TRUE, false, ...), not only
// the lowercase ones.
func yamlScalarIsBool(val string) bool {
	var decoded any
	if err := yaml.Unmarshal([]byte(val), &decoded); err != nil {
		return false
	}
	_, ok := decoded.(bool)
	return ok
}

func isYAMLFlowMapping(val string) bool {
	return strings.HasPrefix(val, "{") && strings.HasSuffix(val, "}")
}

func isYAMLString(val string) bool {
	// A bare YAML boolean unmarshals as bool, not string.
	return !yamlScalarIsBool(val)
}

// configInventoryValueValidators lists every Go type docs/config-inventory.md
// may declare, with the check an inline `key: value` literal must pass. A type
// that is not listed here fails validation, so a new inventory type has to be
// added on purpose.
var configInventoryValueValidators = map[string]func(val string) bool{
	"bool": yamlScalarIsBool,
	"int": func(val string) bool {
		_, err := strconv.ParseInt(val, 10, 64)
		return err == nil
	},
	"float64": func(val string) bool {
		f, err := strconv.ParseFloat(val, 64)
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	},
	"time.Duration": func(val string) bool {
		_, err := time.ParseDuration(val)
		return err == nil
	},
	"string":              isYAMLString,
	"configopaque.String": isYAMLString,
	"[]string": func(val string) bool {
		return strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]")
	},
	"[]bigqueryexporter.RoutingDestination": func(val string) bool {
		return strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]")
	},
	"map[string]string": isYAMLFlowMapping,
	// Upstream Collector blocks (sending_queue, retry_on_failure, endpoint.tls)
	// are mappings: a scalar such as `sending_queue: true` is never valid.
	"configoptional.Optional[queuebatch.Config]": isYAMLFlowMapping,
	"configretry.BackOffConfig":                  isYAMLFlowMapping,
	"configtls.ClientConfig":                     isYAMLFlowMapping,
}

func validateConfigValueForType(rawVal, goType string) bool {
	val := strings.TrimSpace(rawVal)
	check, known := configInventoryValueValidators[goType]
	return known && val != "" && check(val)
}

// hasNativeSectionPrefix reports whether key is a dotted key under one of the
// exporter's own configuration sections (offload., limits., write., ...).
func hasNativeSectionPrefix(key string, nativeSectionPrefixes map[string]bool) bool {
	dot := strings.IndexByte(key, '.')
	return dot > 0 && nativeSectionPrefixes[key[:dot+1]]
}

// parseGuideConfigToken reads one backticked guide token and returns the
// configuration key it names and, when the token is a `key: value` literal,
// the value.
//
// A colon makes the token an assignment only when a key token stands right
// before it: either the whole text before the colon is one key token
// (`offload.timeout: 15s`), or prose is followed by a dotted native key
// (`set offload.cache_size: true`). A log string such as
// `timeout exceeded: retrying` is not an assignment.
func parseGuideConfigToken(tokenText string, nativeSectionPrefixes map[string]bool) (key, rawVal string, hasValue bool) {
	text := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(tokenText), "<>="))
	if colon := strings.IndexByte(text, ':'); colon > 0 {
		before := strings.TrimSpace(text[:colon])
		val := strings.TrimSpace(text[colon+1:])
		if guideConfigKeyTokenRe.MatchString(before) {
			return before, val, true
		}
		if words := strings.Fields(before); len(words) > 1 {
			last := words[len(words)-1]
			if guideConfigKeyTokenRe.MatchString(last) && hasNativeSectionPrefix(last, nativeSectionPrefixes) {
				return last, val, true
			}
		}
	}
	if sp := strings.IndexAny(text, " <=>"); sp > 0 {
		text = text[:sp]
	}
	return strings.TrimSpace(text), "", false
}

// validateCommand is one `bq-otel-validate ...` invocation found in a guide.
type validateCommand struct {
	text       string
	flags      map[string]string
	unexpected []string
}

// validateFlagArgRe matches one flag argument: -name, --name, or -name=value.
// Go's flag package allows underscores and dots in flag names (for example
// -probe_timeout or -offload.bucket), so capture them rather than dropping them.
var validateFlagArgRe = regexp.MustCompile(`^--?([A-Za-z][A-Za-z0-9_.-]*)(?:=(.*))?$`)

func isShellFenceLang(info string) bool {
	fields := strings.Fields(strings.ToLower(info))
	if len(fields) == 0 {
		return false
	}
	switch fields[0] {
	case "bash", "sh", "shell", "zsh", "console":
		return true
	default:
		return false
	}
}

// parseValidateCommand parses an inline backticked bq-otel-validate invocation
// that begins with a flag-like token. It returns false for prose that only
// names the tool.
func parseValidateCommand(text string) (validateCommand, bool) {
	return parseValidateCommandLine(text, false, false)
}

func isDiagramArrow(tok string) bool {
	return tok == "->" || tok == "-->" || tok == "→"
}

// parseValidateCommandLine parses text as a bq-otel-validate invocation.
// When allowBare is true, a bare executable name alone on a line (such as a
// broken backslash continuation in a code fence) is recognized as an
// invocation. When allowPositionalStart is true (shell fences), any line whose
// first token is bq-otel-validate is recognized regardless of its second token.
func parseValidateCommandLine(text string, allowBare, allowPositionalStart bool) (validateCommand, bool) {
	fields := strings.Fields(text)
	if len(fields) == 0 || fields[0] != validateCommandName {
		return validateCommand{}, false
	}
	if len(fields) == 1 {
		if !allowBare {
			return validateCommand{}, false
		}
	} else if !allowPositionalStart && (!strings.HasPrefix(fields[1], "-") || isDiagramArrow(fields[1])) {
		return validateCommand{}, false
	}
	cmd := validateCommand{text: strings.Join(fields, " "), flags: map[string]string{}}
	args := fields[1:]
	for i := 0; i < len(args); i++ {
		m := validateFlagArgRe.FindStringSubmatch(args[i])
		if m == nil {
			cmd.unexpected = append(cmd.unexpected, args[i])
			continue
		}
		name, val := m[1], m[2]
		if !strings.Contains(args[i], "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			i++
			val = args[i]
		}
		cmd.flags[name] = strings.Trim(val, `"'`)
	}
	return cmd, true
}

// extractValidateCommands returns every bq-otel-validate invocation in doc:
// inline backticked commands, and commands in fenced code blocks with their
// backslash line continuations joined.
func extractValidateCommands(doc string) []validateCommand {
	var (
		out       []validateCommand
		inFence   bool
		fenceLang string
		pending   string
		proseBuf  []string
	)
	flushPending := func(tail string) {
		combined := pending + tail
		pending = ""
		if strings.TrimSpace(combined) == "" {
			return
		}
		allowBare := fenceLang == "" || isShellFenceLang(fenceLang)
		allowPositionalStart := isShellFenceLang(fenceLang)
		if cmd, ok := parseValidateCommandLine(combined, allowBare, allowPositionalStart); ok {
			out = append(out, cmd)
		}
	}
	for _, rawLine := range strings.Split(doc, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "```") {
			if inFence {
				flushPending("")
				inFence = false
				fenceLang = ""
			} else {
				inFence = true
				fenceLang = strings.TrimSpace(strings.TrimPrefix(line, "```"))
			}
			continue
		}
		if !inFence {
			proseBuf = append(proseBuf, rawLine)
			continue
		}
		if cont, ok := strings.CutSuffix(line, `\`); ok {
			pending += cont + " "
			continue
		}
		flushPending(line)
	}
	if inFence {
		flushPending("")
	}
	for _, m := range quarantineGuideBacktickRe.FindAllStringSubmatch(strings.Join(proseBuf, "\n"), -1) {
		if cmd, ok := parseValidateCommand(m[1]); ok {
			out = append(out, cmd)
		}
	}
	return out
}

// validateGuideValidateCommands checks every bq-otel-validate invocation in
// doc against the CLI: no unexpected arguments, each flag must exist, each
// required flag must be passed with a non-empty value, and -checks must name
// categories validate.ParseCategories accepts.
func validateGuideValidateCommands(doc string, knownFlags, requiredFlags map[string]bool) []string {
	var problems []string
	for _, cmd := range extractValidateCommands(doc) {
		for _, arg := range cmd.unexpected {
			problems = append(problems, fmt.Sprintf("`%s` passes unexpected %s argument %q", cmd.text, validateCommandName, arg))
		}
		names := make([]string, 0, len(cmd.flags))
		for name := range cmd.flags {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if !knownFlags[name] {
				problems = append(problems, fmt.Sprintf("`%s` passes unknown %s flag -%s", cmd.text, validateCommandName, name))
			}
		}
		var (
			missing []string
			empty   []string
		)
		for name := range requiredFlags {
			val, ok := cmd.flags[name]
			switch {
			case !ok:
				missing = append(missing, "-"+name)
			case strings.TrimSpace(val) == "":
				empty = append(empty, "-"+name)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			problems = append(problems, fmt.Sprintf("`%s` omits required %s flags: %s", cmd.text, validateCommandName, strings.Join(missing, ", ")))
		}
		sort.Strings(empty)
		if len(empty) > 0 {
			problems = append(problems, fmt.Sprintf("`%s` passes empty value for required %s flags: %s", cmd.text, validateCommandName, strings.Join(empty, ", ")))
		}
		if checks, ok := cmd.flags["checks"]; ok {
			if _, err := validate.ParseCategories(checks); err != nil {
				problems = append(problems, fmt.Sprintf("`%s` has invalid -checks value: %v", cmd.text, err))
			}
		}
	}
	return problems
}

type flagCallSpec struct {
	argCount int
	nameIdx  int
	usageIdx int
}

var stdFlagCallSpecs = map[string]flagCallSpec{
	"Bool":        {argCount: 3, nameIdx: 0, usageIdx: 2},
	"Duration":    {argCount: 3, nameIdx: 0, usageIdx: 2},
	"Float64":     {argCount: 3, nameIdx: 0, usageIdx: 2},
	"Int":         {argCount: 3, nameIdx: 0, usageIdx: 2},
	"Int64":       {argCount: 3, nameIdx: 0, usageIdx: 2},
	"String":      {argCount: 3, nameIdx: 0, usageIdx: 2},
	"Uint":        {argCount: 3, nameIdx: 0, usageIdx: 2},
	"Uint64":      {argCount: 3, nameIdx: 0, usageIdx: 2},
	"BoolVar":     {argCount: 4, nameIdx: 1, usageIdx: 3},
	"DurationVar": {argCount: 4, nameIdx: 1, usageIdx: 3},
	"Float64Var":  {argCount: 4, nameIdx: 1, usageIdx: 3},
	"IntVar":      {argCount: 4, nameIdx: 1, usageIdx: 3},
	"Int64Var":    {argCount: 4, nameIdx: 1, usageIdx: 3},
	"StringVar":   {argCount: 4, nameIdx: 1, usageIdx: 3},
	"TextVar":     {argCount: 4, nameIdx: 1, usageIdx: 3},
	"UintVar":     {argCount: 4, nameIdx: 1, usageIdx: 3},
	"Uint64Var":   {argCount: 4, nameIdx: 1, usageIdx: 3},
	"Var":         {argCount: 3, nameIdx: 1, usageIdx: 2},
	"Func":        {argCount: 3, nameIdx: 0, usageIdx: 1},
	"BoolFunc":    {argCount: 3, nameIdx: 0, usageIdx: 1},
}

func isFlagNewFlagSetCall(expr ast.Expr, flagPkg string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "NewFlagSet" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == flagPkg
}

func isFlagSetType(expr ast.Expr, flagPkg string) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "FlagSet" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == flagPkg
}

func isFlagReceiver(expr ast.Expr, flagPkg string, flagReceivers map[string]bool) bool {
	if id, ok := expr.(*ast.Ident); ok {
		return flagReceivers[id.Name]
	}
	if sel, ok := expr.(*ast.SelectorExpr); ok && sel.Sel.Name == "CommandLine" {
		id, ok := sel.X.(*ast.Ident)
		return ok && id.Name == flagPkg
	}
	return false
}

// extractValidateRequiredFlags returns the bq-otel-validate flags whose usage
// text in cmd/bq-otel-validate/main.go says "(required)".
func extractValidateRequiredFlags(t *testing.T) map[string]bool {
	t.Helper()
	src := filepath.Join(testsupport.RepoRoot(t), "cmd", validateCommandName, "main.go")
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("reading %s: %v", src, err)
	}
	required := extractValidateRequiredFlagsFromSource(t, src, raw)
	if len(required) == 0 {
		t.Fatalf("found no flags marked (required) in %s", src)
	}
	return required
}

func extractValidateRequiredFlagsFromSource(t *testing.T, srcPath string, src []byte) map[string]bool {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), srcPath, src, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", srcPath, err)
	}
	flagPkg := ""
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) == "flag" {
			if imp.Name != nil {
				flagPkg = imp.Name.Name
			} else {
				flagPkg = "flag"
			}
			break
		}
	}
	if flagPkg == "" || flagPkg == "_" {
		return map[string]bool{}
	}
	flagReceivers := map[string]bool{flagPkg: true}
	ast.Inspect(f, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range node.Rhs {
				if isFlagNewFlagSetCall(rhs, flagPkg) && i < len(node.Lhs) {
					if id, ok := node.Lhs[i].(*ast.Ident); ok {
						flagReceivers[id.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			if isFlagSetType(node.Type, flagPkg) {
				for _, name := range node.Names {
					flagReceivers[name.Name] = true
				}
			}
			for i, val := range node.Values {
				if isFlagNewFlagSetCall(val, flagPkg) && i < len(node.Names) {
					flagReceivers[node.Names[i].Name] = true
				}
			}
		case *ast.FuncType:
			if node.Params != nil {
				for _, field := range node.Params.List {
					if isFlagSetType(field.Type, flagPkg) {
						for _, name := range field.Names {
							flagReceivers[name.Name] = true
						}
					}
				}
			}
		}
		return true
	})

	required := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !isFlagReceiver(sel.X, flagPkg, flagReceivers) {
			return true
		}
		spec, ok := stdFlagCallSpecs[sel.Sel.Name]
		if !ok || len(call.Args) != spec.argCount {
			return true
		}
		nameLit, ok := call.Args[spec.nameIdx].(*ast.BasicLit)
		if !ok || nameLit.Kind != token.STRING {
			return true
		}
		usageLit, ok := call.Args[spec.usageIdx].(*ast.BasicLit)
		if !ok || usageLit.Kind != token.STRING {
			return true
		}
		name, err := strconv.Unquote(nameLit.Value)
		if err != nil {
			t.Fatalf("unquoting flag name %s: %v", nameLit.Value, err)
		}
		usage, err := strconv.Unquote(usageLit.Value)
		if err != nil {
			t.Fatalf("unquoting usage of flag %s: %v", name, err)
		}
		if strings.Contains(usage, "(required)") {
			required[name] = true
		}
		return true
	})
	return required
}

// offloadHTTPStatusIsPermanent reports whether the exporter quarantines a GCS
// offload upload that fails with the HTTP status, instead of retrying it.
func offloadHTTPStatusIsPermanent(status int) bool {
	_, permanent := offload.ClassifyOffloadError(&offload.GCSHTTPError{StatusCode: status})
	return permanent
}

// offloadPermanent3xxClasses returns the sorted offload error classes emitted
// for permanent HTTP 3xx statuses, along with whether any 3xx status is
// classified as permanent.
func offloadPermanent3xxClasses() (bool, []string) {
	seen := map[string]bool{}
	anyPermanent := false
	for status := 300; status <= 399; status++ {
		class, permanent := offload.ClassifyOffloadError(&offload.GCSHTTPError{StatusCode: status})
		if !permanent {
			continue
		}
		anyPermanent = true
		if class != "" {
			seen[class] = true
		}
	}
	classes := make([]string, 0, len(seen))
	for class := range seen {
		classes = append(classes, class)
	}
	sort.Strings(classes)
	return anyPermanent, classes
}

// validateOffloadPermanentStatuses checks the HTTP statuses the
// OFFLOAD_PERMANENT row names against offload.ClassifyOffloadError: statuses
// after "excluding retryable" must be retried, every other status in the cell
// must be permanent, no status may appear in both lists, and when any 3xx
// status is permanent the cell must document HTTP 3xx redirects and their
// permanent offload class.
func validateOffloadPermanentStatuses(meaningCell string) []string {
	var problems []string
	retryable := map[string]bool{}
	retryable3xxWildcard := false
	for _, loc := range guideRetryableStatusListRe.FindAllStringSubmatchIndex(meaningCell, -1) {
		listText := meaningCell[loc[2]:loc[3]]
		if guideOffload3xxWildcardRe.MatchString(listText) {
			retryable3xxWildcard = true
		}
		for _, sm := range guideHTTPStatusRe.FindAllStringSubmatch(listText, -1) {
			retryable[sm[1]] = true
		}
	}
	permanentCell := guideRetryableStatusListRe.ReplaceAllString(meaningCell, " ")
	permanentListed := map[string]bool{}
	for _, sm := range guideHTTPStatusRe.FindAllStringSubmatch(permanentCell, -1) {
		permanentListed[sm[1]] = true
	}

	var both []string
	for code := range retryable {
		if permanentListed[code] {
			both = append(both, code)
		}
	}
	sort.Strings(both)
	for _, code := range both {
		problems = append(problems, fmt.Sprintf("OFFLOAD_PERMANENT row lists HTTP %s as both permanent and retryable", code))
	}

	retryableCodes := make([]string, 0, len(retryable))
	for code := range retryable {
		retryableCodes = append(retryableCodes, code)
	}
	sort.Strings(retryableCodes)
	for _, code := range retryableCodes {
		status, err := strconv.Atoi(code)
		if err != nil {
			continue
		}
		if offloadHTTPStatusIsPermanent(status) {
			problems = append(problems, fmt.Sprintf("OFFLOAD_PERMANENT row lists HTTP %d as retryable, but the exporter quarantines it as permanent", status))
		}
	}

	permanentCodes := make([]string, 0, len(permanentListed))
	for code := range permanentListed {
		permanentCodes = append(permanentCodes, code)
	}
	sort.Strings(permanentCodes)
	hasPermanent3xxCode := false
	for _, code := range permanentCodes {
		status, err := strconv.Atoi(code)
		if err != nil {
			continue
		}
		if !offloadHTTPStatusIsPermanent(status) {
			problems = append(problems, fmt.Sprintf("OFFLOAD_PERMANENT row lists HTTP %d as a permanent failure, but the exporter retries it (name retried statuses after \"excluding retryable\")", status))
		} else if status >= 300 && status <= 399 {
			hasPermanent3xxCode = true
		}
	}
	if len(permanentListed) == 0 {
		problems = append(problems, "OFFLOAD_PERMANENT row must name at least one permanent GCS HTTP status (for example `403`)")
	}
	if any3xxPermanent, classes := offloadPermanent3xxClasses(); any3xxPermanent {
		if retryable3xxWildcard {
			problems = append(problems,
				"OFFLOAD_PERMANENT row lists HTTP 3xx as retryable, "+
					"but the exporter quarantines it as permanent",
			)
		}
		if (!hasPermanent3xxCode && !guideOffload3xxWildcardRe.MatchString(permanentCell)) ||
			!guideOffload3xxCauseRe.MatchString(permanentCell) {
			problems = append(problems,
				"OFFLOAD_PERMANENT row must document refused HTTP 3xx redirects "+
					"as a permanent offload cause",
			)
		}
		backticks := map[string]bool{}
		for _, m := range quarantineGuideBacktickRe.FindAllStringSubmatch(permanentCell, -1) {
			backticks[m[1]] = true
		}
		for _, class := range classes {
			if !backticks[class] {
				problems = append(problems, fmt.Sprintf("OFFLOAD_PERMANENT row must name permanent 3xx offload class %s", class))
			}
		}
	}
	return problems
}

// validateOffloadPermanentAction checks the OFFLOAD_PERMANENT remediation: when
// internal/offload classifies HTTP 3xx redirects as permanent, the action must
// instruct operators to verify the GCS endpoint or proxy is not returning HTTP
// 3xx redirects.
func validateOffloadPermanentAction(actionCell string) []string {
	any3xxPermanent, _ := offloadPermanent3xxClasses()
	if !any3xxPermanent {
		return nil
	}
	if !guideOffloadRedirectActionRe.MatchString(actionCell) {
		return []string{
			"OFFLOAD_PERMANENT row must instruct operators to verify the GCS endpoint or proxy " +
				"is not returning HTTP 3xx redirects",
		}
	}
	return nil
}

// validateRequestPermanentAction checks the REQUEST_PERMANENT remediation: it
// must give a bq-otel-validate command that runs the iam and storage-write
// checks, and affirmatively attribute the Cloud KMS permissions to the
// BigQuery encryption service agent.
func validateRequestPermanentAction(actionCell string) []string {
	var problems []string
	runsAccessChecks := false
	for _, m := range quarantineGuideBacktickRe.FindAllStringSubmatch(actionCell, -1) {
		cmd, ok := parseValidateCommand(m[1])
		if !ok {
			continue
		}
		cats, err := validate.ParseCategories(cmd.flags["checks"])
		if err != nil {
			continue
		}
		hasIAM, hasStorageWrite := false, false
		for _, cat := range cats {
			hasIAM = hasIAM || cat == validate.CategoryIAM
			hasStorageWrite = hasStorageWrite || cat == validate.CategoryStorageWrite
		}
		runsAccessChecks = runsAccessChecks || (hasIAM && hasStorageWrite)
	}
	if !runsAccessChecks {
		problems = append(problems, "REQUEST_PERMANENT row must give a `bq-otel-validate ... -checks=iam,storage-write` command")
	}
	if guideNegatedEncryptionServiceAgentRe.MatchString(actionCell) || !guideEncryptionServiceAgentKMSClauseRe.MatchString(actionCell) {
		problems = append(problems, "REQUEST_PERMANENT row must say the Cloud KMS permissions belong to the BigQuery encryption service agent")
	}
	return problems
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
				meaningHasDepth := quarantineGuideNestingMeaningClauseRe.MatchString(meaningCell)
				actionHasWarning := quarantineGuideNestingRaiseClauseRe.MatchString(actionCell) &&
					quarantineGuideNestingMaskClauseRe.MatchString(actionCell)
				if !meaningHasDepth || !actionHasWarning {
					problems = append(problems, "NESTING_DEPTH row must warn that over-depth values exceeding limits.max_nesting_depth are masked with [REDACTED] even when redaction.enabled: false, and reference limits.max_nesting_depth in both meaning and suggested action")
				}
			}
			if code == "REQUEST_PERMANENT" {
				problems = append(problems, validateRequestPermanentAction(cells[3])...)
			}
			if code == "OFFLOAD_PERMANENT" {
				problems = append(problems, validateOffloadPermanentStatuses(cells[2])...)
				problems = append(problems, validateOffloadPermanentAction(cells[3])...)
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
		keyCandidate, rawVal, hasValue := parseGuideConfigToken(tokenText, nativeSectionPrefixes)
		if hasNativeSectionPrefix(keyCandidate, nativeSectionPrefixes) && !strings.HasSuffix(keyCandidate, ".*") {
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

	t.Run("else_if_chain", func(t *testing.T) {
		const rowsSrc = `package transform
import "strings"
func quarantineErrorCode(r Rejection) string {
	if r.Reason == ReasonInvalidID && r.FieldPath == "trace_id" {
		return "INVALID_TRACE_ID"
	} else if r.Reason == ReasonRowBytes {
		return "OVERSIZE_ROW"
	} else if ReasonValueSize == r.Reason {
		return "OVERSIZE_VALUE"
	}
	return strings.ToUpper(string(r.Reason))
}
`
		got := extractQuarantineErrorCodesFromSource(t, "limits.go", []byte(limitsSrc), "rows.go", []byte(rowsSrc))
		want := map[string]bool{
			"OVERSIZE_ROW":     true,
			"OVERSIZE_VALUE":   true,
			"INVALID_TRACE_ID": true,
			"INVALID_ID":       true,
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

func TestValidateConfigValueForType(t *testing.T) {
	for _, tc := range []struct {
		goType string
		val    string
		want   bool
	}{
		{"bool", "true", true},
		{"bool", "False", true},
		{"bool", "TRUE", true},
		{"bool", "1", false},
		{"bool", "yes", false},
		{"int", "4096", true},
		{"int", "true", false},
		{"float64", "0.5", true},
		{"float64", "NaN", false},
		{"time.Duration", "15s", true},
		{"time.Duration", "15", false},
		{"string", "my-bucket", true},
		{"string", "true", false},
		{"string", "True", false},
		{"string", "FALSE", false},
		{"configopaque.String", "False", false},
		{"[]string", "[a, b]", true},
		{"[]string", "a", false},
		{"[]bigqueryexporter.RoutingDestination", "[{project: p, dataset: d, traces_table: t}]", true},
		{"[]bigqueryexporter.RoutingDestination", "p.d.t", false},
		{"map[string]string", "{team: obs}", true},
		{"map[string]string", "obs", false},
		{"configoptional.Optional[queuebatch.Config]", "{queue_size: 2048}", true},
		{"configoptional.Optional[queuebatch.Config]", "true", false},
		{"configretry.BackOffConfig", "{max_elapsed_time: 900s}", true},
		{"configretry.BackOffConfig", "42", false},
		// Types the inventory does not use today fail closed.
		{"int64", "42", false},
		{"configcompression.Type", "gzip", false},
		{"", "anything", false},
		{"string", "  ", false},
	} {
		if got := validateConfigValueForType(tc.val, tc.goType); got != tc.want {
			t.Errorf("validateConfigValueForType(%q, %q) = %v, want %v", tc.val, tc.goType, got, tc.want)
		}
	}
}

func TestParseGuideConfigToken(t *testing.T) {
	native := map[string]bool{"offload.": true, "limits.": true}
	for _, tc := range []struct {
		token    string
		wantKey  string
		wantVal  string
		wantHasV bool
	}{
		{"offload.timeout: 15s", "offload.timeout", "15s", true},
		{"timeout: 5s", "timeout", "5s", true},
		{"offload.enabled:true", "offload.enabled", "true", true},
		{">= offload.min_bytes", "offload.min_bytes", "", false},
		{"offload.cache_size", "offload.cache_size", "", false},
		{"limits.*", "limits.*", "", false},
		// A log string that starts with a top-level key name is not an
		// assignment, even though it has a later colon.
		{"timeout exceeded: retrying", "timeout", "", false},
		// Prose before a dotted native key keeps the assignment.
		{"set offload.cache_size: true", "offload.cache_size", "true", true},
		{"then set offload.bogus: 1", "offload.bogus", "1", true},
		// A dotted word outside the native sections is not a key.
		{"see sending_queue.queue_size: 10", "see", "", false},
		{"-since=2026-01-01T00:00:00Z", "-since", "", false},
	} {
		key, val, hasVal := parseGuideConfigToken(tc.token, native)
		if key != tc.wantKey || val != tc.wantVal || hasVal != tc.wantHasV {
			t.Errorf("parseGuideConfigToken(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.token, key, val, hasVal, tc.wantKey, tc.wantVal, tc.wantHasV)
		}
	}
}

func TestExtractValidateCommands(t *testing.T) {
	doc := strings.Join([]string{
		"Run `bq-otel-validate -project=p -dataset d --checks='iam,storage-write'` first.",
		"The `bq-otel-validate` CLI and `bq-otel-validate then deploy` are prose.",
		"```",
		"bq-otel-validate  →  (schema passes?)  →  deploy collector",
		"bq-otel-validate  ->  deploy",
		"```",
		"```bash",
		"# comment",
		"bq-otel-validate \\",
		"  -project=\"$PROJECT\" \\",
		"  -dataset=otel \\",
		"  -quarantine=false",
		"bq-otel-validate",
		"bq-otel-validate \\",
		"  -project=trailing \\",
		"  -dataset=otel \\",
		"```",
	}, "\n")
	got := extractValidateCommands(doc)
	want := []map[string]string{
		{"project": "$PROJECT", "dataset": "otel", "quarantine": "false"},
		{},
		{"project": "trailing", "dataset": "otel"},
		{"project": "p", "dataset": "d", "checks": "iam,storage-write"},
	}
	if len(got) != len(want) {
		t.Fatalf("extractValidateCommands found %d commands (%+v), want %d", len(got), got, len(want))
	}
	for i := range want {
		if len(got[i].flags) != len(want[i]) || len(got[i].unexpected) != 0 {
			t.Errorf("command %d = %+v, want flags %v", i, got[i], want[i])
			continue
		}
		for name, val := range want[i] {
			if gotVal, ok := got[i].flags[name]; !ok || gotVal != val {
				t.Errorf("command %d flags = %v, want %v", i, got[i].flags, want[i])
				break
			}
		}
	}
}

func TestExtractValidateRequiredFlagsFromSource(t *testing.T) {
	const src = `package main

import (
	"flag"
	"fmt"
)

type fake struct{}
func (fake) String(a, b, c string) string { return "" }

func register(fset *flag.FlagSet) {
	var ds string
	fset.StringVar(&ds, "dataset", "", "BigQuery dataset (required)")
	var custom flag.Value
	fset.Var(custom, "custom", "Custom required flag (required)")
}

func run() {
	fs := flag.NewFlagSet("bq-otel-validate", flag.ContinueOnError)
	_ = fs.String("project", "", "BigQuery project (required)")
	_ = fs.Duration("timeout", 0, "Optional timeout")
	var loc string
	flag.CommandLine.StringVar(&loc, "location", "", "Location (required)")
	var other fake
	_ = other.String("not-a-flag", "", "Fake (required)")
	_ = fmt.Sprintf("also-not-a-flag", "x", "(required)")
}
`
	got := extractValidateRequiredFlagsFromSource(t, "main.go", []byte(src))
	want := map[string]bool{
		"project":  true,
		"dataset":  true,
		"custom":   true,
		"location": true,
	}
	if len(got) != len(want) {
		t.Fatalf("got required flags %v, want %v", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Errorf("missing required flag %q in %v", k, got)
		}
	}
}

func TestValidateOffloadPermanentStatuses(t *testing.T) {
	const (
		want3xxCause     = "OFFLOAD_PERMANENT row must document refused HTTP 3xx redirects as a permanent offload cause"
		want3xxRetryable = "OFFLOAD_PERMANENT row lists HTTP 3xx as retryable"
	)
	for _, tc := range []struct {
		name  string
		cell  string
		wants []string
	}{
		{
			name: "slash_list_valid",
			cell: "GCS HTTP `3xx` redirect (`307`, class `invalid_argument`) or " +
				"`4xx` (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`).",
		},
		{
			name: "oxford_comma_and_list_valid",
			cell: "GCS HTTP `3xx` redirect (`307`, class `invalid_argument`) or " +
				"`4xx` (`400`, `403`, and `404`, excluding retryable `401`, `408`, and `429`).",
		},
		{
			name: "oxford_comma_or_list_valid",
			cell: "GCS HTTP `3xx` redirect (`307`, class `invalid_argument`) or " +
				"`4xx` (`400`, `403`, or `404`, excluding retryable `401`, `408`, or `429`).",
		},
		{
			name: "3xx_wildcard_only_rewording_valid",
			cell: "GCS HTTP `3xx` redirect (class `invalid_argument`) or " +
				"`4xx` (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`).",
		},
		{
			name: "307_code_only_redirect_rewording_valid",
			cell: "GCS HTTP redirect (for example `307`, class `invalid_argument`) or " +
				"`4xx` (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`).",
		},
		{
			name: "307_before_redirect_rewording_valid",
			cell: "Refused GCS HTTP `307` redirect (class `invalid_argument`) or " +
				"`4xx` (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`).",
		},
		{
			name:  "missing_3xx_cause_rejected",
			cell:  "GCS HTTP `4xx` (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`).",
			wants: []string{want3xxCause},
		},
		{
			name:  "missing_invalid_argument_class_rejected",
			cell:  "GCS HTTP `3xx` redirect (`307`) or `4xx` (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`).",
			wants: []string{"OFFLOAD_PERMANENT row must name permanent 3xx offload class invalid_argument"},
		},
		{
			name: "oxford_comma_trailing_permanent_status_rejected",
			cell: "GCS HTTP `3xx` redirect (`307`, `invalid_argument`) or " +
				"`4xx` (`400`/`404`, excluding retryable `401`, `408`, and `403`).",
			wants: []string{"OFFLOAD_PERMANENT row lists HTTP 403 as retryable"},
		},
		{
			name: "permanent_307_listed_as_retryable_rejected",
			cell: "GCS HTTP `3xx` redirect (`invalid_argument`) or " +
				"`4xx` (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`/`307`).",
			wants: []string{"OFFLOAD_PERMANENT row lists HTTP 307 as retryable"},
		},
		{
			name: "3xx_listed_as_retryable_keeps_cause_rejected",
			cell: "GCS HTTP `3xx` redirect (`307`, class `invalid_argument`) or " +
				"`4xx` (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`/`3xx`).",
			wants: []string{want3xxRetryable},
		},
		{
			name: "3xx_listed_as_retryable_without_cause_3xx_rejected",
			cell: "GCS HTTP redirect (class `invalid_argument`) or " +
				"`4xx` (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`/`3xx`).",
			wants: []string{want3xxRetryable, want3xxCause},
		},
		{
			name: "3xx_only_in_retryable_list_with_class_in_4xx_rejected",
			cell: "GCS HTTP `4xx` (`400`/`403`/`404`, class `invalid_argument`, " +
				"excluding retryable `401`/`408`/`429`/`3xx`).",
			wants: []string{want3xxRetryable, want3xxCause},
		},
		{
			name: "3xx_in_comma_retryable_list_rejected",
			cell: "GCS HTTP `3xx` redirect (`307`, class `invalid_argument`) or " +
				"`4xx` (`400`/`403`/`404`, excluding retryable `401`, `408`, `429`, and `3xx`).",
			wants: []string{want3xxRetryable},
		},
		{
			name: "unrelated_304_without_redirect_cause_rejected",
			cell: "GCS HTTP `4xx` (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`). " +
				"A replayed object can also return `304` Not Modified; " +
				"class `invalid_argument` marks malformed rows.",
			wants: []string{want3xxCause},
		},
		{
			name: "304_and_redirect_in_separate_sentences_rejected",
			cell: "GCS HTTP `4xx` (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`). " +
				"A replayed object can also return `304` Not Modified; " +
				"class `invalid_argument` marks malformed rows. Redirect handling is documented below.",
			wants: []string{want3xxCause},
		},
		{
			name: "retryable_status_in_both_lists_rejected",
			cell: "GCS HTTP `3xx` redirect (`307`, `invalid_argument`) or " +
				"`4xx` (`400`/`401`/`403`/`404`, excluding retryable `401`/`408`/`429`).",
			wants: []string{"OFFLOAD_PERMANENT row lists HTTP 401 as both permanent and retryable"},
		},
		{
			name: "permanent_status_in_both_lists_rejected",
			cell: "GCS HTTP `3xx` redirect (`307`, `invalid_argument`) or " +
				"`4xx` (`400`/`403`/`404`, excluding retryable `401`/`403`/`408`/`429`).",
			wants: []string{"OFFLOAD_PERMANENT row lists HTTP 403 as both permanent and retryable"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probs := validateOffloadPermanentStatuses(tc.cell)
			if len(tc.wants) == 0 {
				if len(probs) != 0 {
					t.Fatalf("expected zero problems, got %v", probs)
				}
				return
			}
			for _, want := range tc.wants {
				matched := false
				for _, p := range probs {
					if strings.Contains(p, want) {
						matched = true
						break
					}
				}
				if !matched {
					t.Fatalf("expected problem containing %q, got %v", want, probs)
				}
			}
		})
	}
}

func TestValidateOffloadPermanentAction(t *testing.T) {
	const wantAction = "OFFLOAD_PERMANENT row must instruct operators to verify the GCS endpoint " +
		"or proxy is not returning HTTP 3xx redirects"
	for _, tc := range []struct {
		name string
		cell string
		want string
	}{
		{
			name: "endpoint_and_proxy_redirect_check_valid",
			cell: "Verify `offload.bucket` existence, IAM permissions, that the GCS endpoint and " +
				"any proxy path are not returning HTTP `3xx` redirects, and object integrity, then replay.",
		},
		{
			name: "redirect_before_proxy_in_same_clause_valid",
			cell: "Verify `offload.bucket` existence, that HTTP `3xx` redirects are not " +
				"returned by any proxy path, and object integrity, then replay.",
		},
		{
			name: "missing_redirect_remediation_rejected",
			cell: "Verify `offload.bucket` existence, Storage Object Creator/Viewer IAM permissions, " +
				"and object integrity across any proxy path, then replay.",
			want: wantAction,
		},
		{
			name: "redirect_without_endpoint_or_proxy_rejected",
			cell: "Verify `offload.bucket` existence, Storage Object Creator/Viewer IAM " +
				"permissions, that HTTP `3xx` redirects are not returned, and object integrity, then replay.",
			want: wantAction,
		},
		{
			name: "endpoint_and_redirect_in_separate_sentences_rejected",
			cell: "Verify the GCS endpoint and `offload.bucket` existence. " +
				"Do not return HTTP `3xx` redirects, and check object integrity before replay.",
			want: wantAction,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probs := validateOffloadPermanentAction(tc.cell)
			if tc.want == "" {
				if len(probs) != 0 {
					t.Fatalf("expected zero problems, got %v", probs)
				}
				return
			}
			for _, p := range probs {
				if strings.Contains(p, tc.want) {
					return
				}
			}
			t.Fatalf("expected problem containing %q, got %v", tc.want, probs)
		})
	}
}

func TestValidateGuideValidateCommandsNegativeCases(t *testing.T) {
	knownFlags := map[string]bool{}
	for _, name := range extractFlags(t, "cmd/"+validateCommandName) {
		knownFlags[name] = true
	}
	requiredFlags := extractValidateRequiredFlags(t)
	schemaGuide := testsupport.ReadRepoText(t, "docs/operator-guides/schema-validation-and-backfill.md")

	for _, tc := range []struct {
		name  string
		doc   string
		wants []string
	}{
		{
			name:  "unknown_flag_with_underscore_in_schema_guide",
			doc:   strings.Replace(schemaGuide, "-dataset=otel\n```", "-dataset=otel \\\n  -probe_timeout=30s\n```", 1),
			wants: []string{"passes unknown bq-otel-validate flag -probe_timeout"},
		},
		{
			name: "leading_unknown_flag_with_underscore_reports_unknown_and_missing",
			doc:  "Run `bq-otel-validate -project_id=my-project -dataset=otel`.",
			wants: []string{
				"passes unknown bq-otel-validate flag -project_id",
				"omits required bq-otel-validate flags: -project",
			},
		},
		{
			name:  "trailing_unknown_flag_with_dot_rejected",
			doc:   "Run `bq-otel-validate -project=my-project -dataset=otel -offload.bucket=my-bucket`.",
			wants: []string{"passes unknown bq-otel-validate flag -offload.bucket"},
		},
		{
			name:  "empty_required_dataset_in_schema_guide",
			doc:   strings.Replace(schemaGuide, "-dataset=otel\n```", "-dataset=\n```", 1),
			wants: []string{"passes empty value for required bq-otel-validate flags: -dataset"},
		},
		{
			name:  "empty_required_project_before_next_flag",
			doc:   "Run `bq-otel-validate -project -dataset=otel`.",
			wants: []string{"passes empty value for required bq-otel-validate flags: -project"},
		},
		{
			name:  "empty_quoted_required_project",
			doc:   "Run `bq-otel-validate -project=\"\" -dataset=otel`.",
			wants: []string{"passes empty value for required bq-otel-validate flags: -project"},
		},
		{
			name:  "lost_trailing_backslash_leaves_bare_executable",
			doc:   strings.Replace(schemaGuide, "bq-otel-validate \\\n", "bq-otel-validate\n", 1),
			wants: []string{"omits required bq-otel-validate flags: -dataset, -project"},
		},
		{
			name:  "trailing_backslash_before_closing_fence_flushed",
			doc:   "```bash\nbq-otel-validate \\\n  -project=my-project \\\n  -dataset=otel \\\n  -probe_timeout=30s \\\n```\n",
			wants: []string{"passes unknown bq-otel-validate flag -probe_timeout"},
		},
		{
			name:  "malformed_triple_dash_flag_reported",
			doc:   "Run `bq-otel-validate ---bad=1 -project=my-project -dataset=otel`.",
			wants: []string{`passes unexpected bq-otel-validate argument "---bad=1"`},
		},
		{
			name:  "unexpected_positional_argument_in_shell_fence",
			doc:   "```bash\nbq-otel-validate -project=my-project -dataset=otel extra-arg\n```\n",
			wants: []string{`passes unexpected bq-otel-validate argument "extra-arg"`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.doc == schemaGuide {
				t.Fatalf("mutation %q did not change schema guide", tc.name)
			}
			probs := validateGuideValidateCommands(tc.doc, knownFlags, requiredFlags)
			for _, want := range tc.wants {
				matched := false
				for _, p := range probs {
					if strings.Contains(p, want) {
						matched = true
						break
					}
				}
				if !matched {
					t.Errorf("expected problem containing %q, got %v", want, probs)
				}
			}
		})
	}
}

// TestOperatorGuidesValidateCommandsMatchCLI checks every bq-otel-validate
// invocation in the operator guides, inline or in a code block, against the
// CLI's flags and check categories.
func TestOperatorGuidesValidateCommandsMatchCLI(t *testing.T) {
	knownFlags := map[string]bool{}
	for _, name := range extractFlags(t, "cmd/"+validateCommandName) {
		knownFlags[name] = true
	}
	requiredFlags := extractValidateRequiredFlags(t)
	commandsByGuide := map[string]int{}
	for _, path := range operatorGuideFiles {
		doc := testsupport.ReadRepoText(t, path)
		commandsByGuide[path] = len(extractValidateCommands(doc))
		for _, problem := range validateGuideValidateCommands(doc, knownFlags, requiredFlags) {
			t.Errorf("%s: %s", path, problem)
		}
	}
	for _, path := range []string{
		"docs/operator-guides/quarantine-replay-and-dlq.md",
		"docs/operator-guides/schema-validation-and-backfill.md",
	} {
		if commandsByGuide[path] == 0 {
			t.Errorf("%s: found no %s command with flags to check", path, validateCommandName)
		}
	}
}

// replaceFirstRegexp replaces the first match of re in s with repl, which may
// refer to capture groups as ${1}. It returns s unchanged when re does not
// match.
func replaceFirstRegexp(s string, re *regexp.Regexp, repl string) string {
	loc := re.FindStringSubmatchIndex(s)
	if loc == nil {
		return s
	}
	return s[:loc[0]] + string(re.ExpandString(nil, repl, s, loc)) + s[loc[1]:]
}

// guidePhraseRe compiles phrase so that any run of whitespace, including a
// line break, matches wherever phrase has a space.
func guidePhraseRe(phrase string) *regexp.Regexp {
	words := strings.Fields(phrase)
	for i, w := range words {
		words[i] = regexp.QuoteMeta(w)
	}
	return regexp.MustCompile(strings.Join(words, `\s+`))
}

const guideFetchingHeading = "### Fetching Offloaded Payloads\n"

// mutateFetchingSection applies fn to the Fetching Offloaded Payloads section
// (up to the next ### or ## heading, or EOF) and leaves the rest of the guide alone.
func mutateFetchingSection(s string, fn func(string) string) string {
	start := strings.Index(s, guideFetchingHeading)
	if start < 0 {
		return s
	}
	start += len(guideFetchingHeading)
	end := len(s)
	for _, sep := range []string{"\n### ", "\n## "} {
		if rel := strings.Index(s[start:], sep); rel >= 0 && start+rel < end {
			end = start + rel
		}
	}
	return s[:start] + fn(s[start:end]) + s[end:]
}

func TestMutateFetchingSectionBoundaries(t *testing.T) {
	eofDoc := "# Guide\n\n### Fetching Offloaded Payloads\nbody at eof"
	if got := mutateFetchingSection(eofDoc, strings.ToUpper); got != "# Guide\n\n### Fetching Offloaded Payloads\nBODY AT EOF" {
		t.Errorf("mutateFetchingSection at EOF = %q", got)
	}
	h2Doc := "### Fetching Offloaded Payloads\nbody\n## Next\nkeep"
	if got := mutateFetchingSection(h2Doc, strings.ToUpper); got != "### Fetching Offloaded Payloads\nBODY\n## Next\nkeep" {
		t.Errorf("mutateFetchingSection before H2 = %q", got)
	}
}

// mutateTriageRow applies fn to the Error Triage row of code.
func mutateTriageRow(s, code string, fn func(string) string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "| `"+code+"` |") {
			lines[i] = fn(line)
		}
	}
	return strings.Join(lines, "\n")
}

// rewrapFetchingProse re-wraps the prose that opens the Fetching Offloaded
// Payloads section (everything before its code block) with tokensPerLine
// words on each line, or on a single line when tokensPerLine is 0. Code spans
// stay on one line. The rendered Markdown does not change.
func rewrapFetchingProse(t *testing.T, s string, tokensPerLine int) string {
	t.Helper()
	start := strings.Index(s, guideFetchingHeading)
	if start < 0 {
		t.Fatalf("guide has no %q heading", strings.TrimSpace(guideFetchingHeading))
	}
	start += len(guideFetchingHeading)
	rel := strings.Index(s[start:], "```")
	if rel < 0 {
		t.Fatal("Fetching Offloaded Payloads section has no code block")
	}
	end := start + rel
	var tokens []string
	inCodeSpan := false
	for _, word := range strings.Fields(s[start:end]) {
		if inCodeSpan {
			tokens[len(tokens)-1] += " " + word
		} else {
			tokens = append(tokens, word)
		}
		if strings.Count(word, "`")%2 == 1 {
			inCodeSpan = !inCodeSpan
		}
	}
	if len(tokens) < 2 {
		t.Fatalf("Fetching Offloaded Payloads prose has %d tokens, want a paragraph", len(tokens))
	}
	if tokensPerLine <= 0 {
		tokensPerLine = len(tokens)
	}
	var lines []string
	for i := 0; i < len(tokens); i += tokensPerLine {
		lines = append(lines, strings.Join(tokens[i:min(i+tokensPerLine, len(tokens))], " "))
	}
	return s[:start] + "\n" + strings.Join(lines, "\n") + "\n\n" + s[end:]
}

var (
	guideRaisingInitialRe    = regexp.MustCompile("(?i)\\b(r)aising\\s+" + quarantineGuideDepthKeyPattern)
	guideEvenRedactionOffRe  = regexp.MustCompile("(?i)\\beven(\\s+(?:when|with|if)\\s+`redaction\\.enabled: false`)")
	guideAreMaskedWithRe     = regexp.MustCompile(`\bare(\s+masked\s+with)\b`)
	guideDeeperThanDepthRe   = regexp.MustCompile("(\\bdeeper\\s+than\\s+`)limits\\.max_nesting_depth(`)")
	guideRaisingDepthLaterRe = regexp.MustCompile("(?i)(\\braising\\s+`)limits\\.max_nesting_depth(`\\s+later)")
)

// toggleFetchingRaisingCase flips the case of the first letter of "raising"
// in the Fetching section's "raising `limits.max_nesting_depth`" clause, as
// if the clause had been moved to or from the start of a sentence.
func toggleFetchingRaisingCase(t *testing.T, s string) string {
	t.Helper()
	out := mutateFetchingSection(s, func(section string) string {
		loc := guideRaisingInitialRe.FindStringSubmatchIndex(section)
		if loc == nil {
			return section
		}
		initial := section[loc[2]:loc[3]]
		toggled := strings.ToUpper(initial)
		if toggled == initial {
			toggled = strings.ToLower(initial)
		}
		return section[:loc[2]] + toggled + section[loc[3]:]
	})
	if out == s {
		t.Fatal("Fetching Offloaded Payloads section has no \"raising `limits.max_nesting_depth`\" clause")
	}
	return out
}

func TestQuarantineReplayGuideErrorCodesAndConfigKeys(t *testing.T) {
	validCodes := extractQuarantineErrorCodes(t)
	invText := testsupport.ReadRepoText(t, "docs/config-inventory.md")
	keyTypes := parseConfigInventoryKeyTypes(t, invText)
	guideText := testsupport.ReadRepoText(t, "docs/operator-guides/quarantine-replay-and-dlq.md")
	validateFlags := map[string]bool{}
	for _, name := range extractFlags(t, "cmd/"+validateCommandName) {
		validateFlags[name] = true
	}
	requiredValidateFlags := extractValidateRequiredFlags(t)
	check := func(doc string) []string {
		problems := validateQuarantineReplayGuide(doc, validCodes, keyTypes)
		return append(problems, validateGuideValidateCommands(doc, validateFlags, requiredValidateFlags)...)
	}

	for key, typ := range keyTypes {
		if _, ok := configInventoryValueValidators[typ]; !ok {
			t.Errorf("docs/config-inventory.md declares %s as %s, a type configInventoryValueValidators does not cover", key, typ)
		}
	}

	// Editing the prose without changing what it says must not break the
	// checks: the guide also has to pass, and every negative probe below has
	// to bite, with the Fetching Offloaded Payloads prose re-wrapped and with
	// its "raising" clause in the other letter case.
	bases := []struct{ name, text string }{
		{"guide", guideText},
		{"fetching_prose_on_one_line", rewrapFetchingProse(t, guideText, 0)},
		{"fetching_prose_one_token_per_line", rewrapFetchingProse(t, guideText, 1)},
		{"fetching_raising_case_toggled", toggleFetchingRaisingCase(t, guideText)},
	}
	if bases[1].text == bases[2].text {
		t.Fatal("rewrapFetchingProse produced the same text for one line and one token per line")
	}
	for _, base := range bases {
		if problems := check(base.text); len(problems) > 0 {
			t.Fatalf("docs/operator-guides/quarantine-replay-and-dlq.md (%s) conformance failures:\n- %s", base.name, strings.Join(problems, "\n- "))
		}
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
			{
				name:   "log_string_starting_with_top_level_key_name_allowed",
				append: "\nThe Collector logs `timeout exceeded: retrying` when an export is slow.\n",
			},
			{
				name:   "upstream_blocks_as_mappings_allowed",
				append: "\nSet `sending_queue: {queue_size: 2048}` or `retry_on_failure: {max_elapsed_time: 900s}`.\n",
			},
			{
				name:   "capitalized_yaml_bool_on_bool_key_allowed",
				append: "\nSet `offload.enabled: True`.\n",
			},
			{
				name:   "validate_command_with_space_separated_values_allowed",
				append: "\nRun `bq-otel-validate -project my-project -dataset otel -checks schema,views`.\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if probs := check(guideText + tc.append); len(probs) > 0 {
					t.Fatalf("expected zero problems, got %v", probs)
				}
			})
		}
		t.Run("nesting_depth_outcome_before_condition_with_dotted_key_allowed", func(t *testing.T) {
			mutated := mutateTriageRow(guideText, "NESTING_DEPTH", func(string) string {
				return "| `NESTING_DEPTH` | Nested depth exceeded `limits.max_nesting_depth` (default `16`). | Flatten upstream or raise `limits.max_nesting_depth` (over-depth values are masked with `[REDACTED]` beyond `limits.max_nesting_depth` even when `redaction.enabled: false`). |"
			})
			if probs := check(mutated); len(probs) > 0 {
				t.Fatalf("expected zero problems, got %v", probs)
			}
		})
		t.Run("offload_permanent_oxford_comma_status_list_allowed", func(t *testing.T) {
			mutated := mutateTriageRow(guideText, "OFFLOAD_PERMANENT", func(row string) string {
				return guideRetryableStatusListRe.ReplaceAllString(row, "excluding retryable `401`, `408`, and `429`")
			})
			if probs := check(mutated); len(probs) > 0 {
				t.Fatalf("expected zero problems, got %v", probs)
			}
		})
		mutateTriageRowCells := func(
			s, code string,
			fn func(meaning, action string) (string, string),
		) string {
			return mutateTriageRow(s, code, func(row string) string {
				parts := strings.Split(row, "|")
				if len(parts) < 5 {
					return row
				}
				meaning, action := fn(strings.TrimSpace(parts[2]), strings.TrimSpace(parts[3]))
				parts[2] = " " + meaning + " "
				parts[3] = " " + action + " "
				return strings.Join(parts, "|")
			})
		}
		for _, tc := range []struct {
			name    string
			meaning string
		}{
			{
				name: "offload_permanent_3xx_wildcard_only_rewording_allowed",
				meaning: "Cloud Storage payload offload failed permanently due to a refused " +
					"GCS HTTP `3xx` redirect (class `invalid_argument`), a non-retryable " +
					"GCS HTTP `4xx` response (`400`/`403`/`404`, excluding retryable " +
					"`401`/`408`/`429`), or an object integrity mismatch " +
					"(`content_type_mismatch`, `md5_mismatch`, `size_mismatch`).",
			},
			{
				name: "offload_permanent_307_code_only_rewording_allowed",
				meaning: "Cloud Storage payload offload failed permanently due to a refused " +
					"GCS HTTP redirect (for example `307`, class `invalid_argument`), a " +
					"non-retryable GCS HTTP `4xx` response (`400`/`403`/`404`, excluding " +
					"retryable `401`/`408`/`429`), or an object integrity mismatch " +
					"(`content_type_mismatch`, `md5_mismatch`, `size_mismatch`).",
			},
			{
				name: "offload_permanent_307_redirect_rewording_allowed",
				meaning: "Cloud Storage payload offload failed permanently due to a refused " +
					"GCS HTTP `307` redirect (class `invalid_argument`), a non-retryable " +
					"GCS HTTP `4xx` response (`400`/`403`/`404`, excluding retryable " +
					"`401`/`408`/`429`), or an object integrity mismatch " +
					"(`content_type_mismatch`, `md5_mismatch`, `size_mismatch`).",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mutated := mutateTriageRowCells(guideText, "OFFLOAD_PERMANENT",
					func(_, action string) (string, string) {
						return tc.meaning, action
					},
				)
				if probs := check(mutated); len(probs) > 0 {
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
					return mutateFetchingSection(s, func(section string) string {
						return replaceFirstRegexp(section, guidePhraseRe("are masked with `[REDACTED]`"), "are masked with `placeholder`")
					})
				},
				want: "Fetching Offloaded Payloads section must warn",
			},
			{
				name: "fetching_offloaded_payloads_missing_redaction_enabled_false_only_rejected",
				mutate: func(s string) string {
					return mutateFetchingSection(s, func(section string) string {
						return strings.Replace(section, "`redaction.enabled: false`", "`redaction.enabled: true`", 1)
					})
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
					return mutateFetchingSection(s, func(section string) string {
						return replaceFirstRegexp(section, guideDeeperThanDepthRe, "${1}limits.max_collection_size${2}")
					})
				},
				want: "Fetching Offloaded Payloads section must warn",
			},
			{
				name: "fetching_offloaded_payloads_raise_clause_swapped_key_rejected",
				mutate: func(s string) string {
					return mutateFetchingSection(s, func(section string) string {
						return replaceFirstRegexp(section, guideRaisingDepthLaterRe, "${1}limits.max_collection_size${2}")
					})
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
			{
				name: "fetching_offloaded_payloads_inverted_condition_rejected",
				mutate: func(s string) string {
					return mutateFetchingSection(s, func(section string) string {
						return replaceFirstRegexp(section, guideEvenRedactionOffRe, "except${1}")
					})
				},
				want: "Fetching Offloaded Payloads section must warn",
			},
			{
				name: "fetching_offloaded_payloads_negated_masking_rejected",
				mutate: func(s string) string {
					return mutateFetchingSection(s, func(section string) string {
						return replaceFirstRegexp(section, guideAreMaskedWithRe, "are not${1}")
					})
				},
				want: "Fetching Offloaded Payloads section must warn",
			},
			{
				name: "nesting_depth_row_inverted_condition_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "NESTING_DEPTH", func(row string) string {
						return replaceFirstRegexp(row, guideEvenRedactionOffRe, "except${1}")
					})
				},
				want: "NESTING_DEPTH row must warn",
			},
			{
				name: "nesting_depth_row_negated_masking_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "NESTING_DEPTH", func(row string) string {
						return replaceFirstRegexp(row, guideAreMaskedWithRe, "are not${1}")
					})
				},
				want: "NESTING_DEPTH row must warn",
			},
			{
				name: "nesting_depth_row_tokens_side_by_side_without_masking_clause_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "NESTING_DEPTH", func(string) string {
						return "| `NESTING_DEPTH` | Nested depth exceeded `limits.max_nesting_depth` (default `16`). | Flatten upstream or raise `limits.max_nesting_depth`; see also `redaction.enabled: false` and `[REDACTED]`. |"
					})
				},
				want: "NESTING_DEPTH row must warn",
			},
			{
				name: "sending_queue_scalar_rejected",
				mutate: func(s string) string {
					return s + "\nSet `sending_queue: true`.\n"
				},
				want: "config key sending_queue has type configoptional.Optional[queuebatch.Config], incompatible with value \"true\"",
			},
			{
				name: "retry_on_failure_scalar_rejected",
				mutate: func(s string) string {
					return s + "\nSet `retry_on_failure: 42`.\n"
				},
				want: "config key retry_on_failure has type configretry.BackOffConfig, incompatible with value \"42\"",
			},
			{
				name: "set_string_key_to_capitalized_bool_rejected",
				mutate: func(s string) string {
					return s + "\nSet `offload.bucket: True`.\n"
				},
				want: "config key offload.bucket has type string, incompatible with value \"True\"",
			},
			{
				name: "set_string_key_to_uppercase_bool_rejected",
				mutate: func(s string) string {
					return s + "\nSet `offload.bucket: FALSE`.\n"
				},
				want: "config key offload.bucket has type string, incompatible with value \"FALSE\"",
			},
			{
				name: "prose_prefixed_assignment_type_checked",
				mutate: func(s string) string {
					return s + "\nUse `set offload.cache_size: true` to deduplicate uploads.\n"
				},
				want: "config key offload.cache_size has type int, incompatible with value \"true\"",
			},
			{
				name: "prose_prefixed_assignment_unknown_key_rejected",
				mutate: func(s string) string {
					return s + "\nUse `set offload.dedup_cache_size: 4096` to deduplicate uploads.\n"
				},
				want: "unknown exporter configuration key in guide: offload.dedup_cache_size",
			},
			{
				name: "request_permanent_validate_command_without_project_and_dataset_rejected",
				mutate: func(s string) string {
					flagRe := regexp.MustCompile(`\s+--?(?:project|dataset)(?:=[^` + "`" + `\s]+|\s+[^` + "`" + `\s]+)`)
					return mutateTriageRow(s, "REQUEST_PERMANENT", func(row string) string {
						return flagRe.ReplaceAllString(row, "")
					})
				},
				want: "omits required bq-otel-validate flags: -dataset, -project",
			},
			{
				name: "request_permanent_validate_command_unknown_check_rejected",
				mutate: func(s string) string {
					checksRe := regexp.MustCompile(`(--?checks(?:=|\s+))[^` + "`" + `\s]+`)
					return mutateTriageRow(s, "REQUEST_PERMANENT", func(row string) string {
						return replaceFirstRegexp(row, checksRe, "${1}iam,storage")
					})
				},
				want: "has invalid -checks value",
			},
			{
				name: "request_permanent_validate_command_without_access_checks_rejected",
				mutate: func(s string) string {
					checksRe := regexp.MustCompile(`(--?checks(?:=|\s+))[^` + "`" + `\s]+`)
					return mutateTriageRow(s, "REQUEST_PERMANENT", func(row string) string {
						return replaceFirstRegexp(row, checksRe, "${1}schema,iam")
					})
				},
				want: "REQUEST_PERMANENT row must give a `bq-otel-validate",
			},
			{
				name: "request_permanent_kms_permissions_on_wrong_identity_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "REQUEST_PERMANENT", func(row string) string {
						return strings.Replace(row, "BigQuery encryption service agent", "exporter service account", 1)
					})
				},
				want: "REQUEST_PERMANENT row must say the Cloud KMS permissions belong to the BigQuery encryption service agent",
			},
			{
				name: "request_permanent_kms_identities_swapped_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "REQUEST_PERMANENT", func(row string) string {
						r := strings.NewReplacer(
							"BigQuery encryption service agent", "Collector identity",
							"Collector identity", "BigQuery encryption service agent",
						)
						return r.Replace(row)
					})
				},
				want: "REQUEST_PERMANENT row must say the Cloud KMS permissions belong to the BigQuery encryption service agent",
			},
			{
				name: "validate_command_unknown_flag_rejected",
				mutate: func(s string) string {
					return s + "\nRun `bq-otel-validate -project=my-project -dataset=otel -check=iam`.\n"
				},
				want: "passes unknown bq-otel-validate flag -check",
			},
			{
				name: "validate_command_unknown_flag_with_underscore_leading_rejected",
				mutate: func(s string) string {
					return s + "\nRun `bq-otel-validate -project_id=my-project -dataset=otel`.\n"
				},
				want: "passes unknown bq-otel-validate flag -project_id",
			},
			{
				name: "validate_command_unknown_flag_with_dot_trailing_rejected",
				mutate: func(s string) string {
					return s + "\nRun `bq-otel-validate -project=my-project -dataset=otel -offload.bucket=my-bucket`.\n"
				},
				want: "passes unknown bq-otel-validate flag -offload.bucket",
			},
			{
				name: "validate_command_empty_required_flag_rejected",
				mutate: func(s string) string {
					return s + "\nRun `bq-otel-validate -project=my-project -dataset=`.\n"
				},
				want: "passes empty value for required bq-otel-validate flags: -dataset",
			},
			{
				name: "offload_permanent_row_lists_retried_401_as_permanent_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						row = guideRetryableStatusListRe.ReplaceAllString(row, "excluding retryable `408`/`429`")
						return replaceFirstRegexp(row, guideHTTPStatusRe, "`401`/`${1}`")
					})
				},
				want: "OFFLOAD_PERMANENT row lists HTTP 401 as a permanent failure",
			},
			{
				name: "offload_permanent_row_lists_permanent_403_as_retryable_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						row = strings.Replace(row, "`403`", "`400`", 1)
						return guideRetryableStatusListRe.ReplaceAllString(row, "excluding retryable `401`/`403`/`408`/`429`")
					})
				},
				want: "OFFLOAD_PERMANENT row lists HTTP 403 as retryable",
			},
			{
				name: "offload_permanent_row_lists_status_in_both_lists_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						return replaceFirstRegexp(row, guideHTTPStatusRe, "`401`/`${1}`")
					})
				},
				want: "OFFLOAD_PERMANENT row lists HTTP 401 as both permanent and retryable",
			},
			{
				name: "offload_permanent_row_without_permanent_status_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						loc := guideRetryableStatusListRe.FindStringIndex(row)
						if loc == nil {
							return row
						}
						return guideHTTPStatusRe.ReplaceAllString(row[:loc[0]], "") +
							row[loc[0]:loc[1]] +
							guideHTTPStatusRe.ReplaceAllString(row[loc[1]:], "")
					})
				},
				want: "OFFLOAD_PERMANENT row must name at least one permanent GCS HTTP status",
			},
			{
				name: "offload_permanent_row_missing_3xx_cause_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						parts := strings.Split(row, "|")
						if len(parts) < 5 {
							return row
						}
						parts[2] = " Cloud Storage payload offload failed permanently due to " +
							"a non-retryable GCS HTTP `4xx` response (`400`/`403`/`404`, " +
							"excluding retryable `401`/`408`/`429`), or an object integrity " +
							"mismatch (`content_type_mismatch`, `md5_mismatch`, `size_mismatch`). "
						return strings.Join(parts, "|")
					})
				},
				want: "OFFLOAD_PERMANENT row must document refused HTTP 3xx redirects as a permanent offload cause",
			},
			{
				name: "offload_permanent_row_missing_invalid_argument_class_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						parts := strings.Split(row, "|")
						if len(parts) < 5 {
							return row
						}
						parts[2] = " Cloud Storage payload offload failed permanently due to " +
							"a refused GCS HTTP `3xx` redirect (`307`), a non-retryable " +
							"GCS HTTP `4xx` response (`400`/`403`/`404`, excluding retryable " +
							"`401`/`408`/`429`), or an object integrity mismatch " +
							"(`content_type_mismatch`, `md5_mismatch`, `size_mismatch`). "
						return strings.Join(parts, "|")
					})
				},
				want: "OFFLOAD_PERMANENT row must name permanent 3xx offload class invalid_argument",
			},
			{
				name: "offload_permanent_row_missing_3xx_redirect_action_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						parts := strings.Split(row, "|")
						if len(parts) < 5 {
							return row
						}
						parts[3] = " Verify `offload.bucket` existence, Storage Object " +
							"Creator/Viewer IAM permissions, and object integrity across " +
							"any proxy path, then replay. "
						return strings.Join(parts, "|")
					})
				},
				want: "OFFLOAD_PERMANENT row must instruct operators to verify the GCS endpoint " +
					"or proxy is not returning HTTP 3xx redirects",
			},
			{
				name: "offload_permanent_row_lists_permanent_307_as_retryable_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						parts := strings.Split(row, "|")
						if len(parts) < 5 {
							return row
						}
						parts[2] = " Cloud Storage payload offload failed permanently due to " +
							"a refused GCS HTTP `3xx` redirect (class `invalid_argument`), " +
							"a non-retryable GCS HTTP `4xx` response (`400`/`403`/`404`, " +
							"excluding retryable `401`/`408`/`429`/`307`), or an object " +
							"integrity mismatch (`content_type_mismatch`, `md5_mismatch`, " +
							"`size_mismatch`). "
						return strings.Join(parts, "|")
					})
				},
				want: "OFFLOAD_PERMANENT row lists HTTP 307 as retryable",
			},
			{
				name: "offload_permanent_row_lists_3xx_as_retryable_keeps_cause_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						return replaceFirstRegexp(row, guideRetryableStatusListRe, "${0}/`3xx`")
					})
				},
				want: "OFFLOAD_PERMANENT row lists HTTP 3xx as retryable",
			},
			{
				name: "offload_permanent_row_lists_3xx_as_retryable_drops_cause_3xx_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						parts := strings.Split(row, "|")
						if len(parts) < 5 {
							return row
						}
						parts[2] = " Cloud Storage payload offload failed permanently due to " +
							"a refused GCS HTTP redirect (class `invalid_argument`), a " +
							"non-retryable GCS HTTP `4xx` response (`400`/`403`/`404`, " +
							"excluding retryable `401`/`408`/`429`/`3xx`), or an object " +
							"integrity mismatch (`content_type_mismatch`, `md5_mismatch`, " +
							"`size_mismatch`). "
						return strings.Join(parts, "|")
					})
				},
				want: "OFFLOAD_PERMANENT row must document refused HTTP 3xx redirects as a permanent offload cause",
			},
			{
				name: "offload_permanent_row_moves_3xx_to_retryable_and_class_to_4xx_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						parts := strings.Split(row, "|")
						if len(parts) < 5 {
							return row
						}
						parts[2] = " Cloud Storage payload offload failed permanently due to " +
							"a non-retryable GCS HTTP `4xx` response (`400`/`403`/`404`, " +
							"class `invalid_argument`, excluding retryable " +
							"`401`/`408`/`429`/`3xx`), or an object integrity mismatch " +
							"(`content_type_mismatch`, `md5_mismatch`, `size_mismatch`). "
						return strings.Join(parts, "|")
					})
				},
				want: "OFFLOAD_PERMANENT row lists HTTP 3xx as retryable",
			},
			{
				name: "offload_permanent_row_unrelated_304_without_redirect_rejected",
				mutate: func(s string) string {
					return mutateTriageRow(s, "OFFLOAD_PERMANENT", func(row string) string {
						parts := strings.Split(row, "|")
						if len(parts) < 5 {
							return row
						}
						parts[2] = " Cloud Storage payload offload failed permanently due to " +
							"a non-retryable GCS HTTP `4xx` response (`400`/`403`/`404`, " +
							"excluding retryable `401`/`408`/`429`), or an object integrity " +
							"mismatch (`content_type_mismatch`, `md5_mismatch`, `size_mismatch`). " +
							"A replayed object can also return `304` Not Modified; " +
							"class `invalid_argument` marks malformed rows. "
						return strings.Join(parts, "|")
					})
				},
				want: "OFFLOAD_PERMANENT row must document refused HTTP 3xx redirects as a permanent offload cause",
			},
		} {
			for _, base := range bases {
				t.Run(tc.name+"/"+base.name, func(t *testing.T) {
					mutated := tc.mutate(base.text)
					if mutated == base.text {
						t.Fatalf("mutation %q did not change the %s text", tc.name, base.name)
					}
					probs := check(mutated)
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
		}
	})
}
