// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// semconvAllowlist documents every non-standard, vendor, pre-release, template,
// or deprecated-fallback attribute key intentionally referenced across
// internal/schema, internal/transform, and deploy/terraform/main.tf.
//
// TestSemConvConformanceBaseline enforces two invariants on this map:
//  1. Every allowlisted key must still appear in at least one scanned source
//     file (no stale entries).
//  2. No allowlisted key may duplicate a key already published in the pinned
//     OpenTelemetry semconv packages (upgrade hygiene).
var semconvAllowlist = map[string]string{
	// GCP / Cloud Logging vendor attributes.
	"gcp.insert.id":                   "Cloud Logging vendor insert-ID attribute fallback in log transform",
	"gcp.insert_id":                   "Cloud Logging vendor insert-ID attribute fallback in log transform",
	"gcp.log_name":                    "Cloud Logging vendor log-name attribute fallback in log transform",
	"gcp.resource_type":               "Cloud Logging vendor resource-type attribute fallback in otel_logs_as_alllogs",
	"logging.googleapis.com/insertId": "Cloud Logging legacy insertId attribute fallback in log transform",
	"logging.googleapis.com/logName":  "Cloud Logging legacy logName attribute fallback in log transform",

	// Vertex AI Agent Development Kit (ADK) vendor attributes.
	"gcp.vertex.agent.event_id":      "ADK vendor attribute promoted in GenAI span and trajectory views",
	"gcp.vertex.agent.invocation_id": "ADK vendor attribute promoted in GenAI span and trajectory views",
	"gcp.vertex.agent.name":          "ADK vendor attribute coalesced behind gen_ai.agent.name",
	"gcp.vertex.agent.session_id":    "ADK vendor attribute coalesced with gen_ai.conversation.id",

	// Pre-release / draft GenAI conventions and backwards-compatibility aliases.
	"gen_ai.agent.parent.id":                   "GenAI parent-agent linkage attribute promoted in GenAI span views",
	"gen_ai.evaluation.score":                  "Legacy alias coalesced behind gen_ai.evaluation.score.value in GenAI span views",
	"gen_ai.main_agent.description":            "Main-agent entity attribute from semantic-conventions-genai@f3c6d0c9",
	"gen_ai.main_agent.id":                     "Main-agent entity attribute from semantic-conventions-genai@f3c6d0c9",
	"gen_ai.main_agent.name":                   "Main-agent entity attribute from semantic-conventions-genai@f3c6d0c9",
	"gen_ai.system":                            "Deprecated in semconv v1.37.0 in favor of gen_ai.provider.name; retained as COALESCE fallback",
	"gen_ai.token.modality":                    "GenAI token modality attribute promoted in v_gen_ai_metrics",
	"gen_ai.usage.cache_creation_input_tokens": "Pre-v1.40 alias coalesced behind gen_ai.usage.cache_creation.input_tokens",
	"gen_ai.usage.cache_read_input_tokens":     "Pre-v1.40 alias coalesced behind gen_ai.usage.cache_read.input_tokens",
	"gen_ai.usage.reasoning_tokens":            "Pre-v1.40 alias coalesced behind gen_ai.usage.reasoning.output_tokens",
	"gen_ai.user.id":                           "GenAI end-user identifier coalesced alongside user.id",

	// Deprecated / legacy OTel HTTP, network, and event fallbacks plus concrete header template key.
	"event.name":                   "Deprecated in semconv v1.29.0 in favor of OTLP LogRecord.event_name; retained as log fallback",
	"http.client_ip":               "Legacy pre-v1.21 HTTP fallback in otel_logs_as_alllogs, superseded by client.address",
	"http.flavor":                  "Legacy pre-v1.21 HTTP fallback in otel_logs_as_alllogs, superseded by network.protocol.version",
	"http.method":                  "Legacy pre-v1.21 HTTP fallback in otel_logs_as_alllogs, superseded by http.request.method",
	"http.referer":                 "Legacy HTTP referer fallback in otel_logs_as_alllogs, coalesced behind http.request.header.referer",
	"http.request.header.referer":  "Concrete instantiation of semconv template http.request.header.<key> for HTTP Referer",
	"http.request_content_length":  "Legacy pre-v1.21 HTTP fallback in otel_logs_as_alllogs, superseded by http.request.body.size",
	"http.response_content_length": "Legacy pre-v1.21 HTTP fallback in otel_logs_as_alllogs, superseded by http.response.body.size",
	"http.status_code":             "Legacy pre-v1.21 HTTP fallback in otel_logs_as_alllogs, superseded by http.response.status_code",
	"http.target":                  "Legacy pre-v1.21 HTTP fallback in otel_logs_as_alllogs, superseded by url.path",
	"http.url":                     "Legacy pre-v1.21 HTTP fallback in otel_logs_as_alllogs, superseded by url.full",
	"http.user_agent":              "Legacy pre-v1.21 HTTP fallback in otel_logs_as_alllogs, superseded by user_agent.original",
	"net.host.ip":                  "Legacy pre-v1.21 network fallback in otel_logs_as_alllogs, superseded by server.address",
	"net.peer.ip":                  "Legacy pre-v1.21 network fallback in otel_logs_as_alllogs, superseded by client.address",
}

type semconvAttrRef struct {
	Key  string
	File string
	Line int
}

type semconvVersion struct {
	raw   string
	major int
	minor int
	patch int
}

func parseSemconvVersion(name string) (semconvVersion, bool) {
	if !strings.HasPrefix(name, "v") {
		return semconvVersion{}, false
	}
	parts := strings.Split(strings.TrimPrefix(name, "v"), ".")
	if len(parts) != 3 {
		return semconvVersion{}, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return semconvVersion{}, false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return semconvVersion{}, false
	}
	patch, err := strconv.Atoi(parts[2])
	if err != nil {
		return semconvVersion{}, false
	}
	return semconvVersion{raw: name, major: major, minor: minor, patch: patch}, true
}

func compareSemconvVersion(a, b semconvVersion) int {
	if a.major != b.major {
		return a.major - b.major
	}
	if a.minor != b.minor {
		return a.minor - b.minor
	}
	return a.patch - b.patch
}

var (
	pinnedSemConvOnce     sync.Once
	pinnedSemConvKeys     map[string]string
	pinnedSemConvVersions []string
	pinnedSemConvErr      error
)

// loadPinnedSemConvKeys resolves the go.opentelemetry.io/otel module directory
// pinned by go.mod and parses all attribute.Key("...") constants from the
// latest semconv/v1.* package plus the latest semconv/v1.* package that still
// ships genaiconv (upstream moved GenAI and MCP conventions out of core
// semconv after v1.41.0). The returned map must be treated as read-only.
func loadPinnedSemConvKeys(t *testing.T, repoRoot string) (keys map[string]string, versions []string) {
	t.Helper()

	pinnedSemConvOnce.Do(func() {
		pinnedSemConvKeys, pinnedSemConvVersions, pinnedSemConvErr = parsePinnedSemConvKeys(repoRoot)
	})
	if pinnedSemConvErr != nil {
		t.Fatal(pinnedSemConvErr)
	}
	return pinnedSemConvKeys, pinnedSemConvVersions
}

func parsePinnedSemConvKeys(repoRoot string) (keys map[string]string, versions []string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "go", "list", "-m", "-f", "{{.Dir}}", "go.opentelemetry.io/otel")
	cmd.Dir = repoRoot
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		return nil, nil, fmt.Errorf("resolve go.opentelemetry.io/otel module directory: %w\nstderr: %s", runErr, stderr.String())
	}
	otelDir := strings.TrimSpace(stdout.String())
	if otelDir == "" {
		return nil, nil, errors.New("go list -m returned empty directory for go.opentelemetry.io/otel")
	}

	semconvRoot := filepath.Join(otelDir, "semconv")
	entries, readErr := os.ReadDir(semconvRoot)
	if readErr != nil {
		return nil, nil, fmt.Errorf("read pinned semconv directory %s: %w", semconvRoot, readErr)
	}

	var allVersions []semconvVersion
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if ver, ok := parseSemconvVersion(entry.Name()); ok {
			allVersions = append(allVersions, ver)
		}
	}
	if len(allVersions) == 0 {
		return nil, nil, fmt.Errorf("no semconv/v* directories found in %s", semconvRoot)
	}
	slices.SortFunc(allVersions, compareSemconvVersion)

	latest := allVersions[len(allVersions)-1]
	selected := []semconvVersion{latest}

	// Find the highest semconv/v1.* release in the pinned module that includes
	// genaiconv so GenAI and MCP attributes are validated directly against the
	// pinned module without hand-copying standard keys.
	var latestGenAI semconvVersion
	foundGenAI := false
	for i := len(allVersions) - 1; i >= 0; i-- {
		candidate := filepath.Join(semconvRoot, allVersions[i].raw, "genaiconv")
		if info, statErr := os.Stat(candidate); statErr == nil && info.IsDir() {
			latestGenAI = allVersions[i]
			foundGenAI = true
			break
		}
	}
	if !foundGenAI {
		return nil, nil, fmt.Errorf("no semconv/v*/genaiconv directory found in %s", semconvRoot)
	}
	if latestGenAI.raw != latest.raw {
		selected = append(selected, latestGenAI)
	}

	keys = make(map[string]string, 1024)
	for _, ver := range selected {
		versions = append(versions, ver.raw)
		verDir := filepath.Join(semconvRoot, ver.raw)
		verKeys, parseErr := parseSemconvDirKeys(verDir)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("parse semconv keys from %s: %w", verDir, parseErr)
		}
		if len(verKeys) < 100 {
			return nil, nil, fmt.Errorf("parsed only %d attribute keys from %s; expected at least 100", len(verKeys), verDir)
		}
		for k := range verKeys {
			if _, exists := keys[k]; !exists {
				keys[k] = ver.raw
			}
		}
	}

	// Sanity-check that both core and GenAI namespaces loaded cleanly.
	for _, sentinel := range []string{"service.name", "http.request.method", "gen_ai.operation.name", "mcp.method.name"} {
		if _, ok := keys[sentinel]; !ok {
			return nil, nil, fmt.Errorf("pinned semconv (%s) missing expected sentinel key %q", strings.Join(versions, ", "), sentinel)
		}
	}
	return keys, versions, nil
}

func parseSemconvDirKeys(dir string) (map[string]struct{}, error) {
	keys := make(map[string]struct{}, 512)
	fset := token.NewFileSet()
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Key" {
				return true
			}
			pkgIdent, ok := sel.X.(*ast.Ident)
			if !ok || pkgIdent.Name != "attribute" {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			unquoted, unquoteErr := strconv.Unquote(lit.Value)
			if unquoteErr == nil && unquoted != "" {
				keys[unquoted] = struct{}{}
			}
			return true
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return keys, nil
}

var (
	// Matches quoted BigQuery JSONPath attribute lookups such as
	// JSON_VALUE(attributes, '$."gen_ai.usage.input_tokens"') and
	// JSON_VALUE(attributes, '$."gen_ai.response.finish_reasons"[0]').
	sqlJSONPathQuotedAttrRe = regexp.MustCompile(`\$\."([^"]+)"`)

	// Matches BigQuery JSON subscript lookups on attributes,
	// resource_attributes, resource.attributes, or scope_attributes such as
	// LAX_INT64(attributes['gen_ai.usage.input_tokens']).
	sqlBracketAttrRe = regexp.MustCompile(`\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:resource_attributes|scope_attributes|attributes)\s*\[\s*(?:'([^']+)'|"([^"]+)")\s*\]`)

	// Matches accidental unquoted BigQuery JSONPath lookups on attributes such
	// as JSON_VALUE(attributes, '$.gen_ai.usage.input_tokens').
	sqlJSONPathUnquotedAttrRe = regexp.MustCompile(`\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:resource_attributes|scope_attributes|attributes)\s*,\s*'\$\.([A-Za-z_][A-Za-z0-9_.]*)'`)
)

func extractSQLAttributeRefs(file, src string, baseLine int) []semconvAttrRef {
	var refs []semconvAttrRef
	lines := strings.Split(src, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		lineNo := baseLine + i
		for _, m := range sqlJSONPathQuotedAttrRe.FindAllStringSubmatch(line, -1) {
			refs = append(refs, semconvAttrRef{Key: m[1], File: file, Line: lineNo})
		}
		for _, m := range sqlBracketAttrRe.FindAllStringSubmatch(line, -1) {
			key := m[1]
			if key == "" {
				key = m[2]
			}
			refs = append(refs, semconvAttrRef{Key: key, File: file, Line: lineNo})
		}
		for _, m := range sqlJSONPathUnquotedAttrRe.FindAllStringSubmatch(line, -1) {
			refs = append(refs, semconvAttrRef{Key: m[1], File: file, Line: lineNo})
		}
	}
	return refs
}

func extractGoSQLAttributeRefs(file, src string) ([]semconvAttrRef, error) {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file, src, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	var refs []semconvAttrRef
	ast.Inspect(parsed, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		unquoted, unquoteErr := strconv.Unquote(lit.Value)
		if unquoteErr != nil {
			return true
		}
		startLine := fset.Position(lit.Pos()).Line
		refs = append(refs, extractSQLAttributeRefs(file, unquoted, startLine)...)
		return true
	})
	return refs, nil
}

func isAttrIdentifierName(name string) bool {
	return strings.HasSuffix(name, "Attr") || strings.HasSuffix(name, "Attrs")
}

func extractStringLiteralsFromExpr(fset *token.FileSet, file string, expr ast.Expr) []semconvAttrRef {
	var refs []semconvAttrRef
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return nil
		}
		if v, err := strconv.Unquote(e.Value); err == nil && v != "" {
			refs = append(refs, semconvAttrRef{Key: v, File: file, Line: fset.Position(e.Pos()).Line})
		}
	case *ast.CompositeLit:
		for _, elt := range e.Elts {
			refs = append(refs, extractStringLiteralsFromExpr(fset, file, elt)...)
		}
	}
	return refs
}

func isAttributesCallExpr(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Attributes"
}

// extractTransformAttributeRefs extracts OTel attribute literals from
// internal/transform Go source files:
//   - package-level or local const/var declarations named *Attr or *Attrs
//   - string literals passed directly to stringAttr, firstStringAttr, or
//     <expr>.Attributes().Get(...)
func extractTransformAttributeRefs(file, src string) ([]semconvAttrRef, error) {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file, src, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	var refs []semconvAttrRef
	ast.Inspect(parsed, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			for i, ident := range node.Names {
				if !isAttrIdentifierName(ident.Name) || i >= len(node.Values) {
					continue
				}
				refs = append(refs, extractStringLiteralsFromExpr(fset, file, node.Values[i])...)
			}
		case *ast.CallExpr:
			switch fn := node.Fun.(type) {
			case *ast.Ident:
				switch fn.Name {
				case "stringAttr":
					if len(node.Args) >= 2 {
						refs = append(refs, extractStringLiteralsFromExpr(fset, file, node.Args[1])...)
					}
				case "firstStringAttr":
					if len(node.Args) >= 2 {
						refs = append(refs, extractStringLiteralsFromExpr(fset, file, node.Args[1])...)
					}
					if len(node.Args) >= 3 {
						refs = append(refs, extractStringLiteralsFromExpr(fset, file, node.Args[2])...)
					}
				}
			case *ast.SelectorExpr:
				if fn.Sel.Name == "Get" && len(node.Args) == 1 && isAttributesCallExpr(fn.X) {
					refs = append(refs, extractStringLiteralsFromExpr(fset, file, node.Args[0])...)
				}
			}
		}
		return true
	})
	return refs, nil
}

func checkSemConvConformance(refs []semconvAttrRef, standardKeys, allowlist map[string]string) []string {
	var violations []string
	if len(refs) == 0 {
		return []string{"extracted zero attribute references; extractor or target paths are misconfigured"}
	}

	referenced := make(map[string]struct{}, len(refs))
	unknownLocations := make(map[string][]string)

	for _, ref := range refs {
		referenced[ref.Key] = struct{}{}
		if _, ok := standardKeys[ref.Key]; ok {
			continue
		}
		if _, ok := allowlist[ref.Key]; ok {
			continue
		}
		loc := fmt.Sprintf("%s:%d", ref.File, ref.Line)
		unknownLocations[ref.Key] = append(unknownLocations[ref.Key], loc)
	}

	unknownKeys := slices.Sorted(maps.Keys(unknownLocations))
	for _, key := range unknownKeys {
		locs := unknownLocations[key]
		slices.Sort(locs)
		locs = slices.Compact(locs)
		violations = append(violations, fmt.Sprintf(
			"unrecognized OpenTelemetry attribute %q (referenced at %s): not found in pinned go.opentelemetry.io/otel/semconv and not in semconvAllowlist",
			key, strings.Join(locs, ", "),
		))
	}

	allowKeys := slices.Sorted(maps.Keys(allowlist))
	for _, key := range allowKeys {
		reason := strings.TrimSpace(allowlist[key])
		if reason == "" {
			violations = append(violations, fmt.Sprintf(
				"semconvAllowlist entry %q has an empty rationale", key,
			))
		}
		if ver, ok := standardKeys[key]; ok {
			violations = append(violations, fmt.Sprintf(
				"redundant semconvAllowlist entry %q: already defined in pinned go.opentelemetry.io/otel/semconv/%s",
				key, ver,
			))
		}
		if _, used := referenced[key]; !used {
			violations = append(violations, fmt.Sprintf(
				"stale semconvAllowlist entry %q: not referenced by any scanned file",
				key,
			))
		}
	}

	return violations
}

func listNonTestGoFiles(repoRoot, relDir string) ([]string, error) {
	dirPath := filepath.Join(repoRoot, filepath.FromSlash(relDir))
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", relDir, err)
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files = append(files, filepath.ToSlash(filepath.Join(relDir, name)))
	}
	slices.Sort(files)
	if len(files) == 0 {
		return nil, errors.New("no non-test Go files found in " + relDir)
	}
	return files, nil
}

func TestSemConvConformanceBaseline(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	standardKeys, pinnedVersions := loadPinnedSemConvKeys(t, repoRoot)

	var allRefs []semconvAttrRef

	schemaFiles, err := listNonTestGoFiles(repoRoot, "internal/schema")
	if err != nil {
		t.Fatalf("list internal/schema files: %v", err)
	}
	var schemaRefCount int
	for _, relPath := range schemaFiles {
		src := testsupport.ReadRepoText(t, relPath)
		refs, extractErr := extractGoSQLAttributeRefs(relPath, src)
		if extractErr != nil {
			t.Fatalf("extract SQL attributes from %s: %v", relPath, extractErr)
		}
		schemaRefCount += len(refs)
		allRefs = append(allRefs, refs...)
	}
	if schemaRefCount == 0 {
		t.Fatal("extracted 0 attribute references from internal/schema/*.go")
	}

	transformFiles, err := listNonTestGoFiles(repoRoot, "internal/transform")
	if err != nil {
		t.Fatalf("list internal/transform files: %v", err)
	}
	var transformRefCount int
	for _, relPath := range transformFiles {
		src := testsupport.ReadRepoText(t, relPath)
		refs, extractErr := extractTransformAttributeRefs(relPath, src)
		if extractErr != nil {
			t.Fatalf("extract transform attributes from %s: %v", relPath, extractErr)
		}
		transformRefCount += len(refs)
		allRefs = append(allRefs, refs...)
	}
	if transformRefCount == 0 {
		t.Fatal("extracted 0 attribute references from internal/transform/*.go")
	}

	const terraformRelPath = "deploy/terraform/main.tf"
	tfSrc := testsupport.ReadRepoText(t, terraformRelPath)
	tfRefs := extractSQLAttributeRefs(terraformRelPath, tfSrc, 1)
	if len(tfRefs) == 0 {
		t.Fatalf("extracted 0 attribute references from %s", terraformRelPath)
	}
	allRefs = append(allRefs, tfRefs...)

	violations := checkSemConvConformance(allRefs, standardKeys, semconvAllowlist)
	if len(violations) > 0 {
		t.Fatalf("OpenTelemetry Semantic Conventions conformance check failed (%d violation(s)):\n- %s",
			len(violations), strings.Join(violations, "\n- "))
	}

	uniqueKeys := make(map[string]struct{}, len(allRefs))
	var standardCount, allowlistedCount int
	for _, ref := range allRefs {
		if _, seen := uniqueKeys[ref.Key]; seen {
			continue
		}
		uniqueKeys[ref.Key] = struct{}{}
		if _, ok := standardKeys[ref.Key]; ok {
			standardCount++
		} else {
			allowlistedCount++
		}
	}
	t.Logf(
		"verified %d unique attributes (%d pinned semconv [%s], %d explicitly allowlisted) across %d references (schema=%d, transform=%d, terraform=%d)",
		len(uniqueKeys), standardCount, strings.Join(pinnedVersions, "+"), allowlistedCount,
		len(allRefs), schemaRefCount, transformRefCount, len(tfRefs),
	)
}

func TestSemConvConformanceRejectsTypo(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	standardKeys, _ := loadPinnedSemConvKeys(t, repoRoot)

	tests := []struct {
		name     string
		extract  func(t *testing.T) []semconvAttrRef
		wantKey  string
		wantFile string
	}{
		{
			name: "sql_json_value_genai_typo",
			extract: func(*testing.T) []semconvAttrRef {
				sql := `SELECT JSON_VALUE(attributes, '$."gen_ai.usge.input_tokens"') FROM t`
				return extractSQLAttributeRefs("deploy/terraform/main.tf", sql, 42)
			},
			wantKey:  "gen_ai.usge.input_tokens",
			wantFile: "deploy/terraform/main.tf:42",
		},
		{
			name: "sql_json_value_http_typo",
			extract: func(*testing.T) []semconvAttrRef {
				sql := `SELECT JSON_VALUE(attributes, '$."http.req_bad.method"') FROM t`
				return extractSQLAttributeRefs("deploy/terraform/main.tf", sql, 17)
			},
			wantKey:  "http.req_bad.method",
			wantFile: "deploy/terraform/main.tf:17",
		},
		{
			name: "sql_bracket_access_typo",
			extract: func(*testing.T) []semconvAttrRef {
				sql := `SELECT LAX_INT64(attributes['gen_ai.usge.output_tokens']) FROM t`
				return extractSQLAttributeRefs("internal/schema/schema.go", sql, 761)
			},
			wantKey:  "gen_ai.usge.output_tokens",
			wantFile: "internal/schema/schema.go:761",
		},
		{
			name: "sql_http_header_template_typo",
			extract: func(*testing.T) []semconvAttrRef {
				sql := `SELECT JSON_VALUE(attributes, '$."http.request.header.x_typo_hdr"') FROM t`
				return extractSQLAttributeRefs("internal/schema/schema.go", sql, 685)
			},
			wantKey:  "http.request.header.x_typo_hdr",
			wantFile: "internal/schema/schema.go:685",
		},
		{
			name: "sql_unquoted_jsonpath_typo",
			extract: func(*testing.T) []semconvAttrRef {
				sql := `SELECT JSON_VALUE(attributes, '$.gen_ai.usge.input_tokens') FROM t`
				return extractSQLAttributeRefs("deploy/terraform/main.tf", sql, 99)
			},
			wantKey:  "gen_ai.usge.input_tokens",
			wantFile: "deploy/terraform/main.tf:99",
		},
		{
			name: "go_schema_string_literal_typo",
			extract: func(t *testing.T) []semconvAttrRef {
				t.Helper()
				src := "package schema\nconst q = `SELECT JSON_VALUE(attributes, '$.\"gen_ai.usge.input_tokens\"')`\n"
				refs, err := extractGoSQLAttributeRefs("internal/schema/schema.go", src)
				if err != nil {
					t.Fatalf("extractGoSQLAttributeRefs: %v", err)
				}
				return refs
			},
			wantKey:  "gen_ai.usge.input_tokens",
			wantFile: "internal/schema/schema.go:2",
		},
		{
			name: "go_transform_const_typo",
			extract: func(t *testing.T) []semconvAttrRef {
				t.Helper()
				src := "package transform\nconst badServiceAttr = \"servce.name\"\n"
				refs, err := extractTransformAttributeRefs("internal/transform/rows.go", src)
				if err != nil {
					t.Fatalf("extractTransformAttributeRefs: %v", err)
				}
				return refs
			},
			wantKey:  "servce.name",
			wantFile: "internal/transform/rows.go:2",
		},
		{
			name: "go_transform_string_attr_call_typo",
			extract: func(t *testing.T) []semconvAttrRef {
				t.Helper()
				src := "package transform\nfunc f(m any) { _ = stringAttr(m, \"log.recrd.uid\") }\n"
				refs, err := extractTransformAttributeRefs("internal/transform/rows.go", src)
				if err != nil {
					t.Fatalf("extractTransformAttributeRefs: %v", err)
				}
				return refs
			},
			wantKey:  "log.recrd.uid",
			wantFile: "internal/transform/rows.go:2",
		},
		{
			name: "go_transform_attributes_get_typo",
			extract: func(t *testing.T) []semconvAttrRef {
				t.Helper()
				src := "package transform\nfunc f(lr any) { _, _ = lr.Attributes().Get(\"gcp.unknwn.key\") }\n"
				refs, err := extractTransformAttributeRefs("internal/transform/rows.go", src)
				if err != nil {
					t.Fatalf("extractTransformAttributeRefs: %v", err)
				}
				return refs
			},
			wantKey:  "gcp.unknwn.key",
			wantFile: "internal/transform/rows.go:2",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			refs := tc.extract(t)
			violations := checkSemConvConformance(refs, standardKeys, map[string]string{})
			if len(violations) == 0 {
				t.Fatalf("expected conformance failure for mistyped key %q, got none", tc.wantKey)
			}
			joined := strings.Join(violations, "\n")
			if !strings.Contains(joined, tc.wantKey) || !strings.Contains(joined, tc.wantFile) {
				t.Fatalf("violations = %q, want both %q and %q", joined, tc.wantKey, tc.wantFile)
			}
		})
	}
}

func TestSemConvConformanceRejectsStaleAllowlist(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	standardKeys, _ := loadPinnedSemConvKeys(t, repoRoot)

	baseRefs := []semconvAttrRef{
		{Key: "service.name", File: "internal/transform/rows.go", Line: 388},
		{Key: "gcp.log_name", File: "internal/transform/rows.go", Line: 396},
	}

	t.Run("unused_allowlist_entry", func(t *testing.T) {
		allow := map[string]string{
			"gcp.log_name":          "active vendor attribute",
			"gcp.stale.unused_attr": "leftover entry no longer referenced anywhere",
		}
		violations := checkSemConvConformance(baseRefs, standardKeys, allow)
		joined := strings.Join(violations, "\n")
		if !strings.Contains(joined, "stale semconvAllowlist entry") || !strings.Contains(joined, "gcp.stale.unused_attr") {
			t.Fatalf("expected stale allowlist violation for gcp.stale.unused_attr, got: %q", joined)
		}
	})

	t.Run("redundant_standard_semconv_entry", func(t *testing.T) {
		allow := map[string]string{
			"gcp.log_name": "active vendor attribute",
			"service.name": "redundant entry already in pinned semconv",
		}
		violations := checkSemConvConformance(baseRefs, standardKeys, allow)
		joined := strings.Join(violations, "\n")
		if !strings.Contains(joined, "redundant semconvAllowlist entry") || !strings.Contains(joined, "service.name") {
			t.Fatalf("expected redundant allowlist violation for service.name, got: %q", joined)
		}
	})

	t.Run("empty_rationale", func(t *testing.T) {
		allow := map[string]string{
			"gcp.log_name": "   ",
		}
		violations := checkSemConvConformance(baseRefs, standardKeys, allow)
		joined := strings.Join(violations, "\n")
		if !strings.Contains(joined, "empty rationale") || !strings.Contains(joined, "gcp.log_name") {
			t.Fatalf("expected empty rationale violation for gcp.log_name, got: %q", joined)
		}
	})
}
