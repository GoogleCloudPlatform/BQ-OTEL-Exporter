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
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// semconvAllowlist documents every non-standard, vendor, pre-release, template,
// renamed, or deprecated-fallback attribute key intentionally referenced across
// internal/schema, internal/transform, and deploy/terraform/main.tf.
//
// TestSemConvConformanceBaseline enforces two invariants on this map:
//  1. Every allowlisted key must still appear in at least one scanned source
//     file (no stale entries).
//  2. No allowlisted key may duplicate a key already accepted by the selected
//     pinned OpenTelemetry semconv baseline (latest release plus scoped
//     supplemental namespaces; upgrade hygiene).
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

	// Core keys that the MCP or legacy RPC conventions still emit but later
	// semconv releases renamed or removed.
	"rpc.grpc.status_code":     "Legacy pre-v1.39 gRPC integer status code retained as COALESCE fallback behind rpc.status_code and rpc.response.status_code in v_service_spans",
	"rpc.response.status_code": "Renamed to rpc.status_code in semconv v1.45.0; kept in v_mcp_spans (v1.41.0 MCP conventions) and as COALESCE fallback in v_service_spans",
	"rpc.service":              "Removed in semconv v1.39.0 in favor of fully-qualified rpc.method; retained in v_service_spans for legacy pre-v1.39 gRPC/RPC instrumentation",
	"rpc.system":               "Renamed to rpc.system.name in semconv v1.39.0; retained as COALESCE fallback in v_service_spans and v_error_summary",

	// Opt-in OpenInference fallback attributes (internal/schema/openinference.go).
	"input.value":                "OpenInference fallback coalesced behind gen_ai.input.messages in opt-in v_openinference_gen_ai_spans",
	"llm.invocation_parameters":  "OpenInference invocation parameters attribute projected in opt-in v_openinference_gen_ai_spans",
	"llm.model_name":             "OpenInference model name fallback coalesced behind gen_ai.request.model and gen_ai.response.model in opt-in v_openinference_gen_ai_spans",
	"llm.token_count.completion": "OpenInference completion token fallback coalesced behind gen_ai.usage.output_tokens in opt-in v_openinference_gen_ai_spans",
	"llm.token_count.prompt":     "OpenInference prompt token fallback coalesced behind gen_ai.usage.input_tokens in opt-in v_openinference_gen_ai_spans",
	"llm.token_count.total":      "OpenInference total token fallback coalesced behind OTel token sum in opt-in v_openinference_gen_ai_spans",
	"openinference.span.kind":    "OpenInference span kind fallback coalesced behind gen_ai.operation.name in opt-in v_openinference_gen_ai_spans",
	"output.value":               "OpenInference fallback coalesced behind gen_ai.output.messages in opt-in v_openinference_gen_ai_spans",
	"tool.name":                  "OpenInference tool name fallback coalesced behind gen_ai.tool.name in opt-in v_openinference_gen_ai_spans",
}

// semconvSupplementalKeyPrefixes lists the attribute namespaces taken from the
// supplemental semconv release, the newest one that still ships genaiconv.
// Every other key that release publishes is ignored, so core keys that later
// releases removed or renamed are not accepted as current standard keys.
var semconvSupplementalKeyPrefixes = []string{"gen_ai.", "mcp."}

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

// semconvVersionDirRe matches semconv release directory names such as v1.45.0.
// Each component is a plain decimal number: no sign and no leading zeros.
var semconvVersionDirRe = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

func parseSemconvVersion(name string) (semconvVersion, bool) {
	m := semconvVersionDirRe.FindStringSubmatch(name)
	if m == nil {
		return semconvVersion{}, false
	}
	var parts [3]int
	for i := range parts {
		// The pattern admits digits only, so Atoi can fail only on overflow.
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return semconvVersion{}, false
		}
		parts[i] = n
	}
	return semconvVersion{raw: name, major: parts[0], minor: parts[1], patch: parts[2]}, true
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

// semconvRelease is the attribute key set parsed from one semconv/vX.Y.Z
// directory of the pinned go.opentelemetry.io/otel module.
type semconvRelease struct {
	version string
	keys    map[string]struct{}
}

// semconvBaseline is the set of attribute keys accepted as standard.
type semconvBaseline struct {
	// keys maps each standard key to the release it was taken from.
	keys map[string]string
	// versions lists the loaded releases, latest first.
	versions []string
	// outOfScope maps each key that only the supplemental release publishes,
	// and that falls outside semconvSupplementalKeyPrefixes, to that release.
	// These are not standard keys.
	outOfScope map[string]string
}

// describe names the loaded releases for log messages, for example
// "v1.45.0 + gen_ai.*, mcp.* from v1.41.0".
func (b semconvBaseline) describe() string {
	if len(b.versions) < 2 {
		return strings.Join(b.versions, "")
	}
	return fmt.Sprintf("%s + %s* from %s",
		b.versions[0], strings.Join(semconvSupplementalKeyPrefixes, "*, "), b.versions[1])
}

func inSupplementalSemconvScope(key string) bool {
	for _, prefix := range semconvSupplementalKeyPrefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// buildSemconvBaseline accepts every key of the latest release. From the
// supplemental release, if there is one, it accepts only the keys under
// semconvSupplementalKeyPrefixes; the rest are recorded in outOfScope.
func buildSemconvBaseline(latest semconvRelease, supplemental *semconvRelease) semconvBaseline {
	baseline := semconvBaseline{
		keys:       make(map[string]string, len(latest.keys)+64),
		versions:   []string{latest.version},
		outOfScope: make(map[string]string),
	}
	for key := range latest.keys {
		baseline.keys[key] = latest.version
	}
	if supplemental == nil {
		return baseline
	}
	baseline.versions = append(baseline.versions, supplemental.version)
	for key := range supplemental.keys {
		if _, ok := baseline.keys[key]; ok {
			continue
		}
		if inSupplementalSemconvScope(key) {
			baseline.keys[key] = supplemental.version
		} else {
			baseline.outOfScope[key] = supplemental.version
		}
	}
	return baseline
}

var (
	pinnedSemConvOnce     sync.Once
	pinnedSemConvBaseline semconvBaseline
	pinnedSemConvErr      error
)

// loadPinnedSemConvBaseline resolves the go.opentelemetry.io/otel module
// directory pinned by go.mod and parses all attribute.Key("...") constants
// from the latest semconv/v1.* package. Upstream moved the GenAI and MCP
// conventions out of core semconv after v1.41.0, so the gen_ai.* and mcp.*
// keys are taken from the latest semconv/v1.* package that still ships
// genaiconv. The returned maps must be treated as read-only.
func loadPinnedSemConvBaseline(t *testing.T, repoRoot string) semconvBaseline {
	t.Helper()

	pinnedSemConvOnce.Do(func() {
		pinnedSemConvBaseline, pinnedSemConvErr = parsePinnedSemConvBaseline(repoRoot)
	})
	if pinnedSemConvErr != nil {
		t.Fatal(pinnedSemConvErr)
	}
	return pinnedSemConvBaseline
}

func parseSemconvRelease(semconvRoot, version string) (semconvRelease, error) {
	dir := filepath.Join(semconvRoot, version)
	keys, err := parseSemconvDirKeys(dir)
	if err != nil {
		return semconvRelease{}, fmt.Errorf("parse semconv keys from %s: %w", dir, err)
	}
	if len(keys) < 100 {
		return semconvRelease{}, fmt.Errorf("parsed only %d attribute keys from %s; expected at least 100", len(keys), dir)
	}
	return semconvRelease{version: version, keys: keys}, nil
}

func parsePinnedSemConvBaseline(repoRoot string) (semconvBaseline, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd := newBoundedCommand(ctx, "go", "list", "-m", "-f", "{{.Dir}}", "go.opentelemetry.io/otel")
	cmd.Dir = repoRoot
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		return semconvBaseline{}, fmt.Errorf("resolve go.opentelemetry.io/otel module directory: %w\nstderr: %s", runErr, stderr.String())
	}
	otelDir := strings.TrimSpace(stdout.String())
	if otelDir == "" {
		return semconvBaseline{}, errors.New("go list -m returned empty directory for go.opentelemetry.io/otel")
	}

	semconvRoot := filepath.Join(otelDir, "semconv")
	entries, readErr := os.ReadDir(semconvRoot)
	if readErr != nil {
		return semconvBaseline{}, fmt.Errorf("read pinned semconv directory %s: %w", semconvRoot, readErr)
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
		return semconvBaseline{}, fmt.Errorf("no semconv/v* directories found in %s", semconvRoot)
	}
	slices.SortFunc(allVersions, compareSemconvVersion)

	latest := allVersions[len(allVersions)-1]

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
		return semconvBaseline{}, fmt.Errorf("no semconv/v*/genaiconv directory found in %s", semconvRoot)
	}

	latestRelease, parseErr := parseSemconvRelease(semconvRoot, latest.raw)
	if parseErr != nil {
		return semconvBaseline{}, parseErr
	}
	var supplemental *semconvRelease
	if latestGenAI.raw != latest.raw {
		genAIRelease, genAIErr := parseSemconvRelease(semconvRoot, latestGenAI.raw)
		if genAIErr != nil {
			return semconvBaseline{}, genAIErr
		}
		supplemental = &genAIRelease
	}
	baseline := buildSemconvBaseline(latestRelease, supplemental)

	// Sanity-check that both core and GenAI namespaces loaded cleanly.
	for _, sentinel := range []string{"service.name", "http.request.method", "gen_ai.operation.name", "mcp.method.name"} {
		if _, ok := baseline.keys[sentinel]; !ok {
			return semconvBaseline{}, fmt.Errorf("pinned semconv (%s) missing expected sentinel key %q", strings.Join(baseline.versions, ", "), sentinel)
		}
	}
	return baseline, nil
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

// sqlAttrBagPattern matches the name of an attribute bag case-insensitively,
// optionally backtick-quoted: attributes itself or any identifier ending in
// _attributes, such as resource_attributes, scope_attributes,
// filtered_attributes (exemplars), and the exemplar_filtered_attributes view
// column. A qualified name such as s.resource.attributes or
// ex.`FILTERED_ATTRIBUTES` matches on its last component. Key case outside
// this group remains case-sensitive.
const sqlAttrBagPattern = `(?:` + "`" + `(?i:(?:[A-Za-z0-9_.]*\.)?(?:[A-Za-z0-9_]*_)?attributes)` + "`" + `|\b(?i:(?:[A-Za-z0-9_]*_)?attributes)\b)`

// sqlAttrBagFollowRe matches an attribute bag followed either by '[' (BigQuery
// JSON subscript) or by ',' (first argument of a JSONPath function such as
// JSON_VALUE or JSON_EXTRACT_SCALAR). Because \s matches newlines and
// maskSQLCommentLines blanks comment-only lines, multi-line calls and
// subscripts match directly.
var sqlAttrBagFollowRe = regexp.MustCompile(sqlAttrBagPattern + `\s*(\[|,)\s*`)

// maskSQLCommentLines blanks every line that holds only a comment (--, #, or
// //) and keeps all byte offsets and line breaks, so matches in the result
// map straight back to positions in src.
func maskSQLCommentLines(src string) string {
	lines := strings.SplitAfter(src, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "--") && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "//") {
			continue
		}
		body := strings.TrimSuffix(line, "\n")
		lines[i] = strings.Repeat(" ", len(body)) + line[len(body):]
	}
	return strings.Join(lines, "")
}

func isOctalDigit(b byte) bool {
	return b >= '0' && b <= '7'
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func hexDigitValue(b byte) (rune, bool) {
	switch {
	case b >= '0' && b <= '9':
		return rune(b - '0'), true
	case b >= 'a' && b <= 'f':
		return rune(b-'a') + 10, true
	case b >= 'A' && b <= 'F':
		return rune(b-'A') + 10, true
	default:
		return 0, false
	}
}

func parseHexRune(s string, start, digits int) (rune, bool) {
	if start+digits > len(s) {
		return 0, false
	}
	var val rune
	for j := range digits {
		d, ok := hexDigitValue(s[start+j])
		if !ok {
			return 0, false
		}
		val = (val << 4) | d
	}
	if !utf8.ValidRune(val) {
		return 0, false
	}
	return val, true
}

// decodeGoogleSQLString decodes GoogleSQL backslash escape sequences in a
// non-raw string literal body. Unknown or malformed escapes are kept verbatim
// so an undecodable attribute lookup is still reported rather than silently
// dropped.
func decodeGoogleSQLString(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		switch s[i+1] {
		case 'a':
			b.WriteByte('\a')
			i += 2
		case 'b':
			b.WriteByte('\b')
			i += 2
		case 'f':
			b.WriteByte('\f')
			i += 2
		case 'n':
			b.WriteByte('\n')
			i += 2
		case 'r':
			b.WriteByte('\r')
			i += 2
		case 't':
			b.WriteByte('\t')
			i += 2
		case 'v':
			b.WriteByte('\v')
			i += 2
		case '\\', '?', '"', '\'', '`':
			b.WriteByte(s[i+1])
			i += 2
		case 'x', 'X':
			if r, ok := parseHexRune(s, i+2, 2); ok {
				b.WriteRune(r)
				i += 4
				continue
			}
			b.WriteByte(s[i])
			i++
		case 'u':
			if r, ok := parseHexRune(s, i+2, 4); ok {
				b.WriteRune(r)
				i += 6
				continue
			}
			b.WriteByte(s[i])
			i++
		case 'U':
			if r, ok := parseHexRune(s, i+2, 8); ok {
				b.WriteRune(r)
				i += 10
				continue
			}
			b.WriteByte(s[i])
			i++
		case '0', '1', '2', '3':
			if i+4 <= len(s) && isOctalDigit(s[i+2]) && isOctalDigit(s[i+3]) {
				val := (rune(s[i+1]-'0') << 6) | (rune(s[i+2]-'0') << 3) | rune(s[i+3]-'0')
				b.WriteRune(val)
				i += 4
				continue
			}
			b.WriteByte(s[i])
			i++
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String()
}

// parseGoogleSQLStringLiteral parses a GoogleSQL string literal at the start
// of s (optional r/R raw prefix, single/double/triple quotes). Single-line
// quotes reject unescaped line breaks; non-raw literals decode GoogleSQL
// escapes while raw literals preserve backslashes verbatim.
func parseGoogleSQLStringLiteral(s string) (decoded string, consumed int, ok bool) {
	if s == "" {
		return "", 0, false
	}
	pos := 0
	raw := false
	if (s[0] == 'r' || s[0] == 'R') && len(s) > 1 && (s[1] == '\'' || s[1] == '"') {
		raw = true
		pos = 1
	}

	var delim string
	triple := false
	switch {
	case strings.HasPrefix(s[pos:], "'''"):
		delim = "'''"
		triple = true
	case strings.HasPrefix(s[pos:], `"""`):
		delim = `"""`
		triple = true
	case s[pos] == '\'':
		delim = "'"
	case s[pos] == '"':
		delim = `"`
	default:
		return "", 0, false
	}

	bodyStart := pos + len(delim)
	for i := bodyStart; i < len(s); {
		if !triple && (s[i] == '\n' || s[i] == '\r') {
			return "", 0, false
		}
		if s[i] == '\\' {
			if i+1 >= len(s) {
				return "", 0, false
			}
			if !triple && (s[i+1] == '\n' || s[i+1] == '\r') {
				return "", 0, false
			}
			i += 2
			continue
		}
		if strings.HasPrefix(s[i:], delim) {
			rawBody := s[bodyStart:i]
			consumed = i + len(delim)
			if raw {
				return rawBody, consumed, true
			}
			return decodeGoogleSQLString(rawBody), consumed, true
		}
		i++
	}
	return "", 0, false
}

// decodeJSONMemberString unescapes only backslash-escaped active quotes in a
// GoogleSQL JSONPath quoted member name and preserves all other backslashes
// and escape sequences verbatim.
func decodeJSONMemberString(s string, quote byte) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == quote {
			b.WriteByte(quote)
			i += 2
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// parseJSONPathQuotedMemberRest parses a single-line quoted member name at the
// start of s (delimited by quote) and returns the decoded member key plus the
// unparsed tail.
func parseJSONPathQuotedMemberRest(s string, quote byte) (key, rest string, ok bool) {
	if len(s) < 2 || s[0] != quote {
		return "", "", false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\r' {
			return "", "", false
		}
		if c == '\\' {
			if i+1 >= len(s) || s[i+1] == '\n' || s[i+1] == '\r' {
				return "", "", false
			}
			i++
			continue
		}
		if c == quote {
			if i == 1 {
				return "", "", false
			}
			decoded := decodeJSONMemberString(s[1:i], quote)
			if decoded == "" {
				return "", "", false
			}
			return decoded, s[i+1:], true
		}
	}
	return "", "", false
}

// parseJSONPathAttributeKey extracts the top-level member key from a BigQuery
// JSONPath string such as `$."service.name"`, `$['service.name']`, or
// `$.service.name`. Non-member paths such as `$` or `$[0]` return false.
func parseJSONPathAttributeKey(path string) (string, bool) {
	if !strings.HasPrefix(path, "$") || len(path) < 2 {
		return "", false
	}
	switch path[1] {
	case '.':
		rest := path[2:]
		if rest == "" {
			return "", false
		}
		if rest[0] == '"' {
			key, _, ok := parseJSONPathQuotedMemberRest(rest, '"')
			return key, ok
		}
		if !isIdentStart(rest[0]) {
			return "", false
		}
		end := 1
		for end < len(rest) && (isIdentStart(rest[end]) || (rest[end] >= '0' && rest[end] <= '9') || rest[end] == '.') {
			end++
		}
		return rest[:end], true
	case '[':
		rest := strings.TrimLeft(path[2:], " \t\n\r")
		if rest == "" || (rest[0] != '\'' && rest[0] != '"') {
			return "", false
		}
		key, after, ok := parseJSONPathQuotedMemberRest(rest, rest[0])
		if !ok {
			return "", false
		}
		after = strings.TrimLeft(after, " \t\n\r")
		if !strings.HasPrefix(after, "]") {
			return "", false
		}
		return key, true
	default:
		return "", false
	}
}

// extractSQLAttributeRefs returns the attribute keys that the SQL text src
// looks up on an attribute bag (subscripts and JSONPath calls). baseLine is
// the line number of the first line of src; each reference is reported at the
// line that holds its key.
func extractSQLAttributeRefs(file, src string, baseLine int) []semconvAttrRef {
	masked := maskSQLCommentLines(src)
	var refs []semconvAttrRef
	line, scanned := baseLine, 0
	for _, m := range sqlAttrBagFollowRe.FindAllStringSubmatchIndex(masked, -1) {
		op := masked[m[2]:m[3]]
		litStart := m[1]
		decoded, consumed, ok := parseGoogleSQLStringLiteral(masked[litStart:])
		if !ok {
			continue
		}

		var key string
		switch op {
		case "[":
			rest := strings.TrimLeft(masked[litStart+consumed:], " \t\r\n")
			if !strings.HasPrefix(rest, "]") || decoded == "" {
				continue
			}
			key = decoded
		case ",":
			var keyOK bool
			key, keyOK = parseJSONPathAttributeKey(decoded)
			if !keyOK {
				continue
			}
		default:
			continue
		}

		line += strings.Count(masked[scanned:litStart], "\n")
		scanned = litStart
		refs = append(refs, semconvAttrRef{Key: key, File: file, Line: line})
	}
	return refs
}

// extractGoSQLAttributeRefs returns the attribute keys looked up by the SQL
// held in the string literals of the Go source src.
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
		litRefs := extractSQLAttributeRefs(file, unquoted, startLine)
		if !strings.HasPrefix(lit.Value, "`") {
			// An interpreted literal sits on one source line. A line break in
			// its value comes from a "\n" escape, not from the source, so it
			// must not move the reported line.
			for i := range litRefs {
				litRefs[i].Line = startLine
			}
		}
		refs = append(refs, litRefs...)
		return true
	})
	return refs, nil
}

func isAttrIdentifierName(name string) bool {
	return strings.HasSuffix(name, "Attr") || strings.HasSuffix(name, "Attrs")
}

// extractStringLiteralsFromExpr returns the string literals that expr holds as
// attribute keys: expr itself, the elements of a slice or array literal, and
// the keys of a map literal such as map[string]struct{}{"service.name": {}}.
// Map values are not collected, because they commonly hold column names or
// defaults rather than attribute keys.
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
	case *ast.KeyValueExpr:
		refs = append(refs, extractStringLiteralsFromExpr(fset, file, e.Key)...)
	}
	return refs
}

// isAttributesCallExpr reports whether expr calls a pdata accessor that
// returns an attribute map, such as lr.Attributes() or
// ex.FilteredAttributes().
func isAttributesCallExpr(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return sel.Sel.Name == "Attributes" || sel.Sel.Name == "FilteredAttributes"
}

// transformAttrWalker walks a top-level Go declaration with lexical scope
// tracking so shadowed local variables, closure parameters, sibling blocks,
// and earlier Get calls do not inherit attribute-map status, while outer
// bindings read in nested blocks remain covered.
type transformAttrWalker struct {
	fset   *token.FileSet
	file   string
	scopes []map[string]bool
	refs   []semconvAttrRef
}

func (w *transformAttrWalker) addLiterals(expr ast.Expr) {
	w.refs = append(w.refs, extractStringLiteralsFromExpr(w.fset, w.file, expr)...)
}

func (w *transformAttrWalker) pushScope() {
	w.scopes = append(w.scopes, make(map[string]bool))
}

func (w *transformAttrWalker) popScope() {
	w.scopes = w.scopes[:len(w.scopes)-1]
}

func (w *transformAttrWalker) define(name string, isAttrMap bool) {
	if name == "" || name == "_" || len(w.scopes) == 0 {
		return
	}
	w.scopes[len(w.scopes)-1][name] = isAttrMap
}

func (w *transformAttrWalker) assign(name string, isAttrMap bool) {
	if name == "" || name == "_" || len(w.scopes) == 0 {
		return
	}
	for i := len(w.scopes) - 1; i >= 0; i-- {
		if _, ok := w.scopes[i][name]; ok {
			w.scopes[i][name] = isAttrMap
			return
		}
	}
	w.scopes[0][name] = isAttrMap
}

func (w *transformAttrWalker) isBoundAttrMap(name string) bool {
	for i := len(w.scopes) - 1; i >= 0; i-- {
		if bound, ok := w.scopes[i][name]; ok {
			return bound
		}
	}
	return false
}

func (w *transformAttrWalker) isAttributeMapExpr(expr ast.Expr) bool {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = p.X
	}
	if isAttributesCallExpr(expr) {
		return true
	}
	ident, ok := expr.(*ast.Ident)
	if !ok {
		return false
	}
	return w.isBoundAttrMap(ident.Name)
}

func cloneScopeStack(src []map[string]bool) []map[string]bool {
	out := make([]map[string]bool, len(src))
	for i, frame := range src {
		out[i] = maps.Clone(frame)
	}
	return out
}

func mergeScopeBranches(branches [][]map[string]bool) []map[string]bool {
	if len(branches) == 0 {
		return nil
	}
	depth := len(branches[0])
	merged := make([]map[string]bool, depth)
	for i := range depth {
		frame := make(map[string]bool)
		for _, branch := range branches {
			for k, v := range branch[i] {
				if v {
					frame[k] = true
				} else if _, exists := frame[k]; !exists {
					frame[k] = false
				}
			}
		}
		merged[i] = frame
	}
	return merged
}

func (w *transformAttrWalker) defineFieldList(fields *ast.FieldList) {
	if fields == nil {
		return
	}
	for _, field := range fields.List {
		for _, ident := range field.Names {
			w.define(ident.Name, false)
		}
	}
}

func (w *transformAttrWalker) walk(node ast.Node) {
	if node == nil {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncDecl:
			w.walkFuncDecl(x)
			return false
		case *ast.FuncLit:
			w.walkFuncLit(x)
			return false
		case *ast.BlockStmt:
			w.walkBlockStmt(x)
			return false
		case *ast.IfStmt:
			w.walkIfStmt(x)
			return false
		case *ast.ForStmt:
			w.walkForStmt(x)
			return false
		case *ast.RangeStmt:
			w.walkRangeStmt(x)
			return false
		case *ast.SwitchStmt:
			w.walkSwitchStmt(x)
			return false
		case *ast.TypeSwitchStmt:
			w.walkTypeSwitchStmt(x)
			return false
		case *ast.SelectStmt:
			w.walkSelectStmt(x)
			return false
		case *ast.ValueSpec:
			w.walkValueSpec(x)
			return false
		case *ast.AssignStmt:
			w.walkAssignStmt(x)
			return false
		case *ast.CallExpr:
			w.walkCallExpr(x)
			return false
		}
		return true
	})
}

func (w *transformAttrWalker) walkFuncDecl(fn *ast.FuncDecl) {
	if fn.Body == nil {
		return
	}
	w.pushScope()
	defer w.popScope()
	w.defineFieldList(fn.Recv)
	if fn.Type != nil {
		w.defineFieldList(fn.Type.Params)
		w.defineFieldList(fn.Type.Results)
	}
	for _, stmt := range fn.Body.List {
		w.walk(stmt)
	}
}

func (w *transformAttrWalker) walkFuncLit(fn *ast.FuncLit) {
	if fn.Body == nil {
		return
	}
	saved := cloneScopeStack(w.scopes)
	w.pushScope()
	if fn.Type != nil {
		w.defineFieldList(fn.Type.Params)
		w.defineFieldList(fn.Type.Results)
	}
	for _, stmt := range fn.Body.List {
		w.walk(stmt)
	}
	w.popScope()
	w.scopes = mergeScopeBranches([][]map[string]bool{saved, w.scopes})
}

func (w *transformAttrWalker) walkBlockStmt(block *ast.BlockStmt) {
	if block == nil {
		return
	}
	w.pushScope()
	defer w.popScope()
	for _, stmt := range block.List {
		w.walk(stmt)
	}
}

func (w *transformAttrWalker) walkIfStmt(stmt *ast.IfStmt) {
	w.pushScope()
	defer w.popScope()
	w.walk(stmt.Init)
	w.walk(stmt.Cond)

	pre := cloneScopeStack(w.scopes)
	w.walkBlockStmt(stmt.Body)
	thenBranch := w.scopes

	w.scopes = cloneScopeStack(pre)
	if stmt.Else != nil {
		w.walk(stmt.Else)
	}
	elseBranch := w.scopes

	w.scopes = mergeScopeBranches([][]map[string]bool{thenBranch, elseBranch})
}

func (w *transformAttrWalker) walkForStmt(stmt *ast.ForStmt) {
	w.pushScope()
	defer w.popScope()
	w.walk(stmt.Init)
	w.walk(stmt.Cond)

	pre := cloneScopeStack(w.scopes)
	w.walkBlockStmt(stmt.Body)
	w.walk(stmt.Post)
	w.scopes = mergeScopeBranches([][]map[string]bool{pre, w.scopes})
}

func (w *transformAttrWalker) walkRangeStmt(stmt *ast.RangeStmt) {
	// The range expression is evaluated in the enclosing scope before any
	// loop variables are declared.
	w.walk(stmt.X)

	w.pushScope()
	defer w.popScope()
	// Snapshot before assigning loop targets so a zero-iteration `=` loop
	// preserves an outer binding while the loop body sees the overwritten one.
	pre := cloneScopeStack(w.scopes)
	for _, target := range []ast.Expr{stmt.Key, stmt.Value} {
		if target == nil {
			continue
		}
		if ident, ok := target.(*ast.Ident); ok {
			switch stmt.Tok {
			case token.DEFINE:
				w.define(ident.Name, false)
			case token.ASSIGN:
				w.assign(ident.Name, false)
			}
		} else {
			w.walk(target)
		}
	}

	w.walkBlockStmt(stmt.Body)
	w.scopes = mergeScopeBranches([][]map[string]bool{pre, w.scopes})
}

func (w *transformAttrWalker) walkSwitchStmt(stmt *ast.SwitchStmt) {
	w.pushScope()
	defer w.popScope()
	w.walk(stmt.Init)
	w.walk(stmt.Tag)
	if stmt.Body == nil {
		return
	}

	pre := cloneScopeStack(w.scopes)
	branches := make([][]map[string]bool, 0, len(stmt.Body.List)+1)
	hasDefault := false
	for _, item := range stmt.Body.List {
		clause, ok := item.(*ast.CaseClause)
		if !ok {
			continue
		}
		w.scopes = cloneScopeStack(pre)
		if len(clause.List) == 0 {
			hasDefault = true
		} else {
			for _, expr := range clause.List {
				w.walk(expr)
			}
		}
		w.pushScope()
		for _, bodyStmt := range clause.Body {
			w.walk(bodyStmt)
		}
		w.popScope()
		branches = append(branches, w.scopes)
	}
	if !hasDefault {
		branches = append(branches, pre)
	}
	w.scopes = mergeScopeBranches(branches)
}

func (w *transformAttrWalker) walkTypeSwitchStmt(stmt *ast.TypeSwitchStmt) {
	w.pushScope()
	defer w.popScope()
	w.walk(stmt.Init)

	var boundName string
	switch assign := stmt.Assign.(type) {
	case *ast.AssignStmt:
		for _, rhs := range assign.Rhs {
			w.walk(rhs)
		}
		if len(assign.Lhs) == 1 {
			if ident, ok := assign.Lhs[0].(*ast.Ident); ok {
				boundName = ident.Name
			}
		}
	case *ast.ExprStmt:
		w.walk(assign.X)
	}
	if stmt.Body == nil {
		return
	}

	pre := cloneScopeStack(w.scopes)
	branches := make([][]map[string]bool, 0, len(stmt.Body.List)+1)
	hasDefault := false
	for _, item := range stmt.Body.List {
		clause, ok := item.(*ast.CaseClause)
		if !ok {
			continue
		}
		if len(clause.List) == 0 {
			hasDefault = true
		}
		w.scopes = cloneScopeStack(pre)
		w.pushScope()
		if boundName != "" {
			w.define(boundName, false)
		}
		for _, bodyStmt := range clause.Body {
			w.walk(bodyStmt)
		}
		w.popScope()
		branches = append(branches, w.scopes)
	}
	if !hasDefault {
		branches = append(branches, pre)
	}
	w.scopes = mergeScopeBranches(branches)
}

func (w *transformAttrWalker) walkSelectStmt(stmt *ast.SelectStmt) {
	if stmt.Body == nil {
		return
	}
	pre := cloneScopeStack(w.scopes)
	branches := make([][]map[string]bool, 0, len(stmt.Body.List))
	for _, item := range stmt.Body.List {
		clause, ok := item.(*ast.CommClause)
		if !ok {
			continue
		}
		w.scopes = cloneScopeStack(pre)
		w.pushScope()
		w.walk(clause.Comm)
		for _, bodyStmt := range clause.Body {
			w.walk(bodyStmt)
		}
		w.popScope()
		branches = append(branches, w.scopes)
	}
	if len(branches) > 0 {
		w.scopes = mergeScopeBranches(branches)
	}
}

func (w *transformAttrWalker) walkValueSpec(spec *ast.ValueSpec) {
	for _, val := range spec.Values {
		w.walk(val)
	}
	paired := len(spec.Names) == len(spec.Values)
	isMaps := make([]bool, len(spec.Names))
	if paired {
		for i, val := range spec.Values {
			isMaps[i] = w.isAttributeMapExpr(val)
		}
	}
	for i, ident := range spec.Names {
		if isAttrIdentifierName(ident.Name) && i < len(spec.Values) {
			w.addLiterals(spec.Values[i])
		}
		w.define(ident.Name, isMaps[i])
	}
}

func (w *transformAttrWalker) walkAssignStmt(stmt *ast.AssignStmt) {
	for _, lhs := range stmt.Lhs {
		w.walk(lhs)
	}
	for _, rhs := range stmt.Rhs {
		w.walk(rhs)
	}
	// Only := and = give the target a new value; a compound assignment such as
	// += holds a fragment, not a key or an attribute-map binding.
	if stmt.Tok != token.DEFINE && stmt.Tok != token.ASSIGN {
		return
	}
	paired := len(stmt.Lhs) == len(stmt.Rhs)
	isMaps := make([]bool, len(stmt.Lhs))
	if paired {
		for i, rhs := range stmt.Rhs {
			isMaps[i] = w.isAttributeMapExpr(rhs)
		}
	}
	for i, lhs := range stmt.Lhs {
		ident, ok := lhs.(*ast.Ident)
		if !ok {
			continue
		}
		if paired && isAttrIdentifierName(ident.Name) {
			w.addLiterals(stmt.Rhs[i])
		}
		if stmt.Tok == token.DEFINE {
			w.define(ident.Name, isMaps[i])
		} else {
			w.assign(ident.Name, isMaps[i])
		}
	}
}

func (w *transformAttrWalker) walkCallExpr(call *ast.CallExpr) {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		switch fn.Name {
		case "stringAttr":
			if len(call.Args) >= 2 {
				w.addLiterals(call.Args[1])
			}
		case "firstStringAttr":
			if len(call.Args) >= 2 {
				w.addLiterals(call.Args[1])
			}
			if len(call.Args) >= 3 {
				w.addLiterals(call.Args[2])
			}
		}
	case *ast.SelectorExpr:
		if fn.Sel.Name == "Get" && len(call.Args) == 1 && w.isAttributeMapExpr(fn.X) {
			w.addLiterals(call.Args[0])
		}
	}
	w.walk(call.Fun)
	for _, arg := range call.Args {
		w.walk(arg)
	}
}

// extractTransformAttributeRefs extracts OTel attribute literals from
// internal/transform Go source files:
//   - const, var, and short variable declarations, and plain assignments,
//     whose target is named *Attr or *Attrs
//   - string literals passed directly to stringAttr, firstStringAttr,
//     <expr>.Attributes().Get(...), or <expr>.FilteredAttributes().Get(...)
//   - string literals passed to <name>.Get(...) where <name> is lexically
//     bound in scope to the result of such an accessor
func extractTransformAttributeRefs(file, src string) ([]semconvAttrRef, error) {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file, src, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	walker := transformAttrWalker{fset: fset, file: file}
	for _, decl := range parsed.Decls {
		// Keep top-level declarations isolated so a binding in one function
		// cannot leak into an unrelated Get call in another declaration.
		walker.scopes = []map[string]bool{make(map[string]bool)}
		walker.walk(decl)
	}
	return walker.refs, nil
}

func checkSemConvConformance(refs []semconvAttrRef, baseline semconvBaseline, allowlist map[string]string) []string {
	var violations []string
	if len(refs) == 0 {
		return []string{"extracted zero attribute references; extractor or target paths are misconfigured"}
	}

	standardKeys := baseline.keys
	baselineDesc := baseline.describe()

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
		if outVer, outOfScope := baseline.outOfScope[key]; outOfScope {
			var detail string
			if baselineDesc != "" {
				detail = fmt.Sprintf("%s; only published in %s outside %s*",
					baselineDesc, outVer, strings.Join(semconvSupplementalKeyPrefixes, "*, "))
			} else {
				detail = fmt.Sprintf("only published in %s outside %s*",
					outVer, strings.Join(semconvSupplementalKeyPrefixes, "*, "))
			}
			violations = append(violations, fmt.Sprintf(
				"unrecognized OpenTelemetry attribute %q (referenced at %s): not in selected pinned go.opentelemetry.io/otel/semconv baseline (%s) and not in semconvAllowlist",
				key, strings.Join(locs, ", "), detail,
			))
			continue
		}
		if baselineDesc != "" {
			violations = append(violations, fmt.Sprintf(
				"unrecognized OpenTelemetry attribute %q (referenced at %s): not in selected pinned go.opentelemetry.io/otel/semconv baseline (%s) and not in semconvAllowlist",
				key, strings.Join(locs, ", "), baselineDesc,
			))
			continue
		}
		violations = append(violations, fmt.Sprintf(
			"unrecognized OpenTelemetry attribute %q (referenced at %s): not in selected pinned go.opentelemetry.io/otel/semconv baseline and not in semconvAllowlist",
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
	baseline := loadPinnedSemConvBaseline(t, repoRoot)
	standardKeys := baseline.keys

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

	violations := checkSemConvConformance(allRefs, baseline, semconvAllowlist)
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
		len(uniqueKeys), standardCount, baseline.describe(), allowlistedCount,
		len(allRefs), schemaRefCount, transformRefCount, len(tfRefs),
	)
}

func TestSemConvConformanceRejectsTypo(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	baseline := loadPinnedSemConvBaseline(t, repoRoot)

	tests := []struct {
		name           string
		extract        func(t *testing.T) []semconvAttrRef
		wantKey        string
		wantFile       string
		wantOutOfScope bool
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
			name: "sql_raw_jsonpath_literal_backslash_not_standard",
			extract: func(*testing.T) []semconvAttrRef {
				sql := `SELECT JSON_VALUE(attributes, r'$."service\u002ename"') FROM t`
				return extractSQLAttributeRefs("deploy/terraform/main.tf", sql, 58)
			},
			wantKey:  `service\u002ename`,
			wantFile: "deploy/terraform/main.tf:58",
		},
		{
			name: "sql_subscript_escaped_key_typo",
			extract: func(*testing.T) []semconvAttrRef {
				sql := `SELECT attributes['messaging\u002esystem'] FROM t`
				return extractSQLAttributeRefs("deploy/terraform/main.tf", sql, 55)
			},
			wantKey:        "messaging.system",
			wantFile:       "deploy/terraform/main.tf:55",
			wantOutOfScope: true,
		},
		{
			name: "sql_json_value_escaped_key_typo",
			extract: func(*testing.T) []semconvAttrRef {
				sql := `SELECT JSON_VALUE(attributes, '$."messaging\u002esystem"') FROM t`
				return extractSQLAttributeRefs("deploy/terraform/main.tf", sql, 56)
			},
			wantKey:        "messaging.system",
			wantFile:       "deploy/terraform/main.tf:56",
			wantOutOfScope: true,
		},
		{
			name: "sql_json_extract_scalar_escaped_key_typo",
			extract: func(*testing.T) []semconvAttrRef {
				sql := `SELECT JSON_EXTRACT_SCALAR(attributes, "$['messaging\u002esystem']") FROM t`
				return extractSQLAttributeRefs("deploy/terraform/main.tf", sql, 57)
			},
			wantKey:        "messaging.system",
			wantFile:       "deploy/terraform/main.tf:57",
			wantOutOfScope: true,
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
			violations := checkSemConvConformance(refs, baseline, map[string]string{})
			if len(violations) == 0 {
				t.Fatalf("expected conformance failure for mistyped key %q, got none", tc.wantKey)
			}
			joined := strings.Join(violations, "\n")
			if !strings.Contains(joined, strconv.Quote(tc.wantKey)) || !strings.Contains(joined, tc.wantFile) {
				t.Fatalf("violations = %q, want both %q and %q", joined, tc.wantKey, tc.wantFile)
			}
			if desc := baseline.describe(); desc != "" && !strings.Contains(joined, desc) {
				t.Fatalf("violations = %q, want selected baseline %q", joined, desc)
			}
			if !tc.wantOutOfScope && strings.Contains(joined, "only published in ") {
				t.Fatalf("violations = %q, plain typo must not include out-of-scope wording", joined)
			}
			if tc.wantOutOfScope && len(baseline.versions) > 1 {
				wantOutOfScope := "only published in " + baseline.versions[1] + " outside "
				if !strings.Contains(joined, wantOutOfScope) {
					t.Fatalf("violations = %q, want out-of-scope detail %q", joined, wantOutOfScope)
				}
			}
		})
	}
}

func TestSemConvConformanceRejectsStaleAllowlist(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	baseline := loadPinnedSemConvBaseline(t, repoRoot)

	baseRefs := []semconvAttrRef{
		{Key: "service.name", File: "internal/transform/rows.go", Line: 388},
		{Key: "gcp.log_name", File: "internal/transform/rows.go", Line: 396},
	}

	t.Run("unused_allowlist_entry", func(t *testing.T) {
		allow := map[string]string{
			"gcp.log_name":          "active vendor attribute",
			"gcp.stale.unused_attr": "leftover entry no longer referenced anywhere",
		}
		violations := checkSemConvConformance(baseRefs, baseline, allow)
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
		violations := checkSemConvConformance(baseRefs, baseline, allow)
		joined := strings.Join(violations, "\n")
		if !strings.Contains(joined, "redundant semconvAllowlist entry") || !strings.Contains(joined, "service.name") {
			t.Fatalf("expected redundant allowlist violation for service.name, got: %q", joined)
		}
	})

	t.Run("empty_rationale", func(t *testing.T) {
		allow := map[string]string{
			"gcp.log_name": "   ",
		}
		violations := checkSemConvConformance(baseRefs, baseline, allow)
		joined := strings.Join(violations, "\n")
		if !strings.Contains(joined, "empty rationale") || !strings.Contains(joined, "gcp.log_name") {
			t.Fatalf("expected empty rationale violation for gcp.log_name, got: %q", joined)
		}
	})
}

func TestSemConvConformanceOpenInferenceKeyCoupling(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	baseline := loadPinnedSemConvBaseline(t, repoRoot)

	const openInferencePath = "internal/schema/openinference.go"
	src := testsupport.ReadRepoText(t, openInferencePath)
	oiRefs, err := extractGoSQLAttributeRefs(openInferencePath, src)
	if err != nil {
		t.Fatalf("extract SQL attributes from %s: %v", openInferencePath, err)
	}
	if len(oiRefs) == 0 {
		t.Fatalf("extracted 0 attribute references from %s", openInferencePath)
	}

	openInferenceAllowKeys := []string{
		"input.value",
		"llm.invocation_parameters",
		"llm.model_name",
		"llm.token_count.completion",
		"llm.token_count.prompt",
		"llm.token_count.total",
		"openinference.span.kind",
		"output.value",
		"tool.name",
	}

	// Build a minimal allowlist matching only the non-standard keys referenced by openinference.go.
	scopedAllow := make(map[string]string, len(openInferenceAllowKeys)+8)
	for _, ref := range oiRefs {
		if _, isStd := baseline.keys[ref.Key]; isStd {
			continue
		}
		rationale, ok := semconvAllowlist[ref.Key]
		if !ok {
			t.Fatalf("%s references non-standard key %q missing from semconvAllowlist", openInferencePath, ref.Key)
		}
		scopedAllow[ref.Key] = rationale
	}
	for _, key := range openInferenceAllowKeys {
		if _, ok := scopedAllow[key]; !ok {
			t.Fatalf("expected OpenInference allowlist key %q to appear in %s", key, openInferencePath)
		}
	}
	if violations := checkSemConvConformance(oiRefs, baseline, scopedAllow); len(violations) != 0 {
		t.Fatalf("baseline check for %s failed: %v", openInferencePath, violations)
	}

	for _, key := range openInferenceAllowKeys {
		t.Run("removing_from_openinference_go_triggers_stale_"+key, func(t *testing.T) {
			filtered := make([]semconvAttrRef, 0, len(oiRefs))
			for _, ref := range oiRefs {
				if ref.Key != key {
					filtered = append(filtered, ref)
				}
			}
			violations := checkSemConvConformance(filtered, baseline, scopedAllow)
			joined := strings.Join(violations, "\n")
			if !strings.Contains(joined, "stale semconvAllowlist entry") || !strings.Contains(joined, key) {
				t.Fatalf("expected stale semconvAllowlist entry for %q, got: %q", key, joined)
			}
		})

		t.Run("removing_from_allowlist_triggers_unrecognized_"+key, func(t *testing.T) {
			trimmedAllow := maps.Clone(scopedAllow)
			delete(trimmedAllow, key)
			violations := checkSemConvConformance(oiRefs, baseline, trimmedAllow)
			joined := strings.Join(violations, "\n")
			if !strings.Contains(joined, "unrecognized OpenTelemetry attribute") || !strings.Contains(joined, key) {
				t.Fatalf("expected unrecognized OpenTelemetry attribute for %q, got: %q", key, joined)
			}
		})
	}
}

func TestParseSemconvVersion(t *testing.T) {
	valid := map[string]semconvVersion{
		"v0.0.0":    {raw: "v0.0.0"},
		"v1.6.1":    {raw: "v1.6.1", major: 1, minor: 6, patch: 1},
		"v1.45.0":   {raw: "v1.45.0", major: 1, minor: 45},
		"v10.20.30": {raw: "v10.20.30", major: 10, minor: 20, patch: 30},
	}
	for name, want := range valid {
		got, ok := parseSemconvVersion(name)
		if !ok || got != want {
			t.Errorf("parseSemconvVersion(%q) = %+v, %t; want %+v, true", name, got, ok, want)
		}
	}

	invalid := []string{
		"", "v", "internal", "templates",
		"1.45.0", "V1.45.0", "v1.45", "v1.45.0.1", "v1..0",
		"v-1.2.3", "v1.-1.0", "v1.2.-3", "v+1.2.3", "v1.+1.0",
		"v01.2.3", "v1.045.0", "v1.2.03",
		"v1.45.x", "v1.45.0-rc1", " v1.45.0", "v1.45.0 ", "v1.45.0\n",
		"v1.99999999999999999999.0",
	}
	for _, name := range invalid {
		if got, ok := parseSemconvVersion(name); ok {
			t.Errorf("parseSemconvVersion(%q) = %+v, true; want it rejected", name, got)
		}
	}
}

func TestBuildSemconvBaselineScopesSupplementalRelease(t *testing.T) {
	keySet := func(keys ...string) map[string]struct{} {
		set := make(map[string]struct{}, len(keys))
		for _, key := range keys {
			set[key] = struct{}{}
		}
		return set
	}
	latest := semconvRelease{
		version: "v1.45.0",
		keys:    keySet("service.name", "rpc.status_code", "gen_ai.kept.upstream"),
	}
	supplemental := semconvRelease{
		version: "v1.41.0",
		keys: keySet(
			// Also published by the latest release.
			"service.name", "gen_ai.kept.upstream",
			// GenAI and MCP keys that only the supplemental release has.
			"gen_ai.operation.name", "mcp.method.name",
			// Core keys that the latest release removed or renamed, and
			// near-miss prefixes.
			"messaging.system", "rpc.response.status_code", "openai.api.type",
			"gen_aix.operation.name", "mcpx.method.name", "gen_ai", "mcp",
		),
	}

	t.Run("with_supplemental_release", func(t *testing.T) {
		got := buildSemconvBaseline(latest, &supplemental)
		wantKeys := map[string]string{
			"service.name":          "v1.45.0",
			"rpc.status_code":       "v1.45.0",
			"gen_ai.kept.upstream":  "v1.45.0",
			"gen_ai.operation.name": "v1.41.0",
			"mcp.method.name":       "v1.41.0",
		}
		wantOutOfScope := map[string]string{
			"messaging.system":         "v1.41.0",
			"rpc.response.status_code": "v1.41.0",
			"openai.api.type":          "v1.41.0",
			"gen_aix.operation.name":   "v1.41.0",
			"mcpx.method.name":         "v1.41.0",
			"gen_ai":                   "v1.41.0",
			"mcp":                      "v1.41.0",
		}
		if !maps.Equal(got.keys, wantKeys) {
			t.Errorf("keys = %v, want %v", got.keys, wantKeys)
		}
		if !maps.Equal(got.outOfScope, wantOutOfScope) {
			t.Errorf("outOfScope = %v, want %v", got.outOfScope, wantOutOfScope)
		}
		if want := []string{"v1.45.0", "v1.41.0"}; !slices.Equal(got.versions, want) {
			t.Errorf("versions = %v, want %v", got.versions, want)
		}
		if want := "v1.45.0 + gen_ai.*, mcp.* from v1.41.0"; got.describe() != want {
			t.Errorf("describe() = %q, want %q", got.describe(), want)
		}
	})

	t.Run("without_supplemental_release", func(t *testing.T) {
		got := buildSemconvBaseline(latest, nil)
		wantKeys := map[string]string{
			"service.name":         "v1.45.0",
			"rpc.status_code":      "v1.45.0",
			"gen_ai.kept.upstream": "v1.45.0",
		}
		if !maps.Equal(got.keys, wantKeys) {
			t.Errorf("keys = %v, want %v", got.keys, wantKeys)
		}
		if len(got.outOfScope) != 0 {
			t.Errorf("outOfScope = %v, want none", got.outOfScope)
		}
		if want := []string{"v1.45.0"}; !slices.Equal(got.versions, want) {
			t.Errorf("versions = %v, want %v", got.versions, want)
		}
		if want := "v1.45.0"; got.describe() != want {
			t.Errorf("describe() = %q, want %q", got.describe(), want)
		}
	})
}

// TestSemConvConformanceRejectsRemovedCoreKey checks against the pinned module
// that a core key which the supplemental GenAI/MCP release still publishes,
// but which the latest release removed or renamed, is not a standard key: a
// view that reads it fails the baseline until the key is allowlisted.
func TestSemConvConformanceRejectsRemovedCoreKey(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	baseline := loadPinnedSemConvBaseline(t, repoRoot)

	removed := []string{
		"enduser.id",
		"faas.invocation_id",
		"faas.time",
		"messaging.gcp_pubsub.message.ack_id",
		"messaging.system",
		"rpc.response.status_code",
		"system.device",
	}
	for _, key := range removed {
		t.Run(key, func(t *testing.T) {
			if len(baseline.versions) > 1 {
				if _, ok := baseline.outOfScope[key]; !ok {
					t.Fatalf("%q is not a key that only semconv %s publishes outside %v; replace it with one that is",
						key, baseline.versions[1], semconvSupplementalKeyPrefixes)
				}
			}

			sql := `SELECT JSON_VALUE(attributes, '$."` + key + `"') FROM t`
			refs := extractSQLAttributeRefs("deploy/terraform/main.tf", sql, 7)

			violations := checkSemConvConformance(refs, baseline, map[string]string{})
			joined := strings.Join(violations, "\n")
			if len(violations) != 1 ||
				!strings.Contains(joined, "unrecognized OpenTelemetry attribute "+strconv.Quote(key)) ||
				!strings.Contains(joined, "deploy/terraform/main.tf:7)") {
				t.Fatalf("violations = %q, want exactly one unrecognized-attribute violation for %q at deploy/terraform/main.tf:7", violations, key)
			}
			if desc := baseline.describe(); desc != "" && !strings.Contains(joined, desc) {
				t.Fatalf("violations = %q, want selected baseline %q", joined, desc)
			}
			if len(baseline.versions) > 1 {
				wantOutOfScope := "only published in " + baseline.versions[1] + " outside "
				if !strings.Contains(joined, wantOutOfScope) {
					t.Fatalf("violations = %q, want out-of-scope detail %q", joined, wantOutOfScope)
				}
			}

			allow := map[string]string{key: "kept for instrumentations that still emit the older key"}
			if violations := checkSemConvConformance(refs, baseline, allow); len(violations) != 0 {
				t.Fatalf("allowlisting %q must be accepted, got: %q", key, violations)
			}
		})
	}

	for key, version := range baseline.outOfScope {
		if inSupplementalSemconvScope(key) {
			t.Errorf("out-of-scope key %q (semconv %s) is under %v", key, version, semconvSupplementalKeyPrefixes)
		}
		if got, ok := baseline.keys[key]; ok {
			t.Errorf("out-of-scope key %q (semconv %s) is also a standard key from %s", key, version, got)
		}
	}
	if len(baseline.versions) > 1 {
		for key, version := range baseline.keys {
			if version == baseline.versions[1] && !inSupplementalSemconvScope(key) {
				t.Errorf("standard key %q was taken from the supplemental semconv %s but is not under %v",
					key, version, semconvSupplementalKeyPrefixes)
			}
		}
	}
}

// requireSemconvRefs fails unless got holds exactly the references in want,
// in any order. When want is not empty it also checks that the conformance
// check reports every one of them as unrecognized.
func requireSemconvRefs(t *testing.T, got, want []semconvAttrRef) {
	t.Helper()

	format := func(refs []semconvAttrRef) []string {
		out := make([]string, 0, len(refs))
		for _, ref := range refs {
			out = append(out, fmt.Sprintf("%s:%d %s", ref.File, ref.Line, ref.Key))
		}
		slices.Sort(out)
		return out
	}
	if gotRefs, wantRefs := format(got), format(want); !slices.Equal(gotRefs, wantRefs) {
		t.Fatalf("extracted references = %q, want %q", gotRefs, wantRefs)
	}
	if len(want) == 0 {
		return
	}

	baseline := semconvBaseline{
		keys:     map[string]string{"service.name": "v1.45.0"},
		versions: []string{"v1.45.0"},
	}
	joined := strings.Join(checkSemConvConformance(got, baseline, map[string]string{}), "\n")
	for _, ref := range want {
		wantKey := "unrecognized OpenTelemetry attribute " + strconv.Quote(ref.Key)
		wantLoc := fmt.Sprintf("%s:%d", ref.File, ref.Line)
		if !strings.Contains(joined, wantKey) || !strings.Contains(joined, wantLoc) {
			t.Fatalf("violations = %q, want one for %q at %s", joined, ref.Key, wantLoc)
		}
	}
}

func TestSemConvSQLExtractorLookupForms(t *testing.T) {
	const (
		file     = "deploy/terraform/main.tf"
		baseLine = 40
		typo     = "gen_ai.usge.input_tokens"
	)
	at := func(line int, key string) semconvAttrRef {
		return semconvAttrRef{Key: key, File: file, Line: line}
	}

	tests := []struct {
		name string
		sql  string
		want []semconvAttrRef
	}{
		{
			name: "jsonpath_bracket_double_quoted_member",
			sql:  `SELECT JSON_EXTRACT_SCALAR(attributes, '$["gen_ai.usge.input_tokens"]') FROM t`,
			want: []semconvAttrRef{at(40, typo)},
		},
		{
			name: "jsonpath_bracket_single_quoted_member",
			sql:  `SELECT JSON_EXTRACT_SCALAR(attributes, "$['gen_ai.usge.input_tokens']") FROM t`,
			want: []semconvAttrRef{at(40, typo)},
		},
		{
			name: "jsonpath_bracket_padded_member",
			sql:  `SELECT JSON_EXTRACT_SCALAR(attributes, "$[ 'gen_ai.usge.input_tokens' ]") FROM t`,
			want: []semconvAttrRef{at(40, typo)},
		},
		{
			name: "jsonpath_bracket_escaped_member",
			sql:  `SELECT JSON_EXTRACT_SCALAR(attributes, "$[\"gen_ai.usge.input_tokens\"]") FROM t`,
			want: []semconvAttrRef{at(40, typo)},
		},
		{
			name: "jsonpath_bracket_member_with_array_index",
			sql:  `SELECT JSON_EXTRACT_SCALAR(attributes, "$['gen_ai.respnse.finish_reasons'][0]") FROM t`,
			want: []semconvAttrRef{at(40, "gen_ai.respnse.finish_reasons")},
		},
		{
			name: "jsonpath_double_quoted_sql_string",
			sql:  `SELECT JSON_VALUE(attributes, "$.gen_ai.usge.input_tokens") FROM t`,
			want: []semconvAttrRef{at(40, typo)},
		},
		{
			name: "jsonpath_double_quoted_sql_string_escaped_member",
			sql:  `SELECT JSON_VALUE(attributes, "$.\"gen_ai.usge.input_tokens\"") FROM t`,
			want: []semconvAttrRef{at(40, typo)},
		},
		{
			name: "jsonpath_triple_quoted_sql_string",
			sql:  `SELECT JSON_VALUE(attributes, """$.gen_ai.usge.input_tokens""") FROM t`,
			want: []semconvAttrRef{at(40, typo)},
		},
		{
			name: "jsonpath_raw_sql_string",
			sql:  `SELECT JSON_VALUE(attributes, r'$.gen_ai.usge.input_tokens') FROM t`,
			want: []semconvAttrRef{at(40, typo)},
		},
		{
			name: "jsonpath_multi_line_arguments",
			sql:  "SELECT JSON_VALUE(\n  attributes,\n  '$.gen_ai.usge.input_tokens'\n) FROM t",
			want: []semconvAttrRef{at(42, typo)},
		},
		{
			name: "jsonpath_multi_line_arguments_across_comment",
			sql:  "SELECT JSON_VALUE(\n  attributes,\n  -- '$.gen_ai.usge.output_tokens'\n  '$.gen_ai.usge.input_tokens'\n) FROM t",
			want: []semconvAttrRef{at(43, typo)},
		},
		{
			name: "jsonpath_filtered_attributes",
			sql:  `SELECT JSON_VALUE(ex.filtered_attributes, '$.gen_ai.usge.input_tokens') FROM UNNEST(exemplars) AS ex`,
			want: []semconvAttrRef{at(40, typo)},
		},
		{
			name: "subscript_filtered_attributes",
			sql:  `SELECT ex.filtered_attributes['gen_ai.usge.input_tokens'] FROM UNNEST(exemplars) AS ex`,
			want: []semconvAttrRef{at(40, typo)},
		},
		{
			name: "subscript_exemplar_filtered_attributes_view_column",
			sql:  `SELECT exemplar_filtered_attributes["gen_ai.usge.input_tokens"] FROM v`,
			want: []semconvAttrRef{at(40, typo)},
		},
		{
			name: "subscript_qualified_bag",
			sql:  `SELECT s.resource.attributes['servce.name'], l.scope_attributes["scpe.key"] FROM t`,
			want: []semconvAttrRef{at(40, "servce.name"), at(40, "scpe.key")},
		},
		{
			name: "subscript_multi_line",
			sql:  "SELECT LAX_INT64(attributes[\n  'gen_ai.usge.input_tokens'\n]) FROM t",
			want: []semconvAttrRef{at(41, typo)},
		},
		{
			name: "several_lookups_keep_their_own_lines",
			sql: "SELECT\n" +
				"  JSON_VALUE(attributes, '$.\"gen_ai.usge.input_tokens\"'),\n" +
				"  attributes['gen_ai.usge.output_tokens'],\n" +
				"\n" +
				"  JSON_VALUE(attributes, '$.\"gen_ai.usge.total_tokens\"'),\n" +
				"  attributes['gen_ai.usge.cached_tokens']\n" +
				"FROM t",
			want: []semconvAttrRef{
				at(41, typo),
				at(42, "gen_ai.usge.output_tokens"),
				at(44, "gen_ai.usge.total_tokens"),
				at(45, "gen_ai.usge.cached_tokens"),
			},
		},
		{
			name: "comment_only_lines_are_skipped",
			sql: "-- JSON_VALUE(attributes, '$.\"gen_ai.usge.input_tokens\"')\n" +
				"  # attributes['gen_ai.usge.input_tokens']\n" +
				"\t// JSON_EXTRACT_SCALAR(attributes, \"$['gen_ai.usge.input_tokens']\")\n" +
				"SELECT 1",
		},
		{
			name: "key_does_not_span_lines",
			sql: "SELECT " +
				"JSON_VALUE(attributes, '$.\"gen_ai.usge\n.input_tokens\"'), " +
				"JSON_EXTRACT_SCALAR(attributes, \"$['gen_ai.usge\n.input_tokens']\"), " +
				"JSON_VALUE(attributes, '''$.\"gen_ai.usge\n.input_tokens\"'''), " +
				"JSON_EXTRACT_SCALAR(attributes, \"\"\"$['gen_ai.usge\n.input_tokens']\"\"\"), " +
				"attributes['gen_ai.usge\n.input_tokens']",
		},
		{
			name: "subscript_on_other_identifiers",
			sql:  `SELECT labels['gen_ai.usge.input_tokens'], xattributes['gen_ai.usge.input_tokens'], attributes_count['gen_ai.usge.input_tokens'], ` + "`xattributes`" + `['gen_ai.usge.input_tokens'], ` + "`attributes_count`" + `['gen_ai.usge.input_tokens'] FROM t`,
		},
		{
			name: "jsonpath_array_index_is_not_a_key",
			sql:  `SELECT JSON_QUERY(attributes, '$[0]'), JSON_QUERY(body, '$[0]'), JSON_VALUE(attributes, '$') FROM t`,
		},
		{
			name: "escaped_sql_keys_are_decoded",
			sql: "SELECT\n" +
				`  attributes['messaging\u002esystem'],` + "\n" +
				`  attributes['messaging\x2esystem'],` + "\n" +
				`  attributes['messaging\056system'],` + "\n" +
				`  JSON_VALUE(attributes, '$."messaging\u002esystem"'),` + "\n" +
				`  JSON_VALUE(attributes, r'$."messaging\u002esystem"'),` + "\n" +
				`  JSON_VALUE(attributes, '$."messaging\\u002esystem"'),` + "\n" +
				`  JSON_EXTRACT_SCALAR(attributes, "$['messaging\u002esystem']"),` + "\n" +
				`  JSON_EXTRACT_SCALAR(attributes, r"$['messaging\u002esystem']")` + "\n" +
				"FROM t",
			want: []semconvAttrRef{
				at(41, "messaging.system"),
				at(42, "messaging.system"),
				at(43, "messaging.system"),
				at(44, "messaging.system"),
				at(45, `messaging\u002esystem`),
				at(46, `messaging\u002esystem`),
				at(47, "messaging.system"),
				at(48, `messaging\u002esystem`),
			},
		},
		{
			name: "raw_sql_string_escaped_quotes_and_jsonpath_active_quote",
			sql: "SELECT\n" +
				`  JSON_VALUE(attributes, r'$."foo\'bar"'),` + "\n" +
				`  JSON_EXTRACT_SCALAR(attributes, r"$['foo\"bar']"),` + "\n" +
				`  attributes[r'foo\'bar'],` + "\n" +
				`  JSON_VALUE(attributes, r'$."foo\"bar"'),` + "\n" +
				`  JSON_EXTRACT_SCALAR(attributes, r"$['foo\'bar']"),` + "\n" +
				`  JSON_VALUE(attributes, r'$."service\u002ename"')` + "\n" +
				"FROM t",
			want: []semconvAttrRef{
				at(41, `foo\'bar`),
				at(42, `foo\"bar`),
				at(43, `foo\'bar`),
				at(44, `foo"bar`),
				at(45, `foo'bar`),
				at(46, `service\u002ename`),
			},
		},
		{
			name: "raw_subscript_and_unknown_escapes_are_not_dropped",
			sql: "SELECT\n" +
				`  attributes[r'messaging\u002esystem'],` + "\n" +
				`  attributes['messaging\qsystem'],` + "\n" +
				`  JSON_VALUE(attributes, '$."messaging\qsystem"'),` + "\n" +
				`  JSON_EXTRACT_SCALAR(attributes, "$['messaging\qsystem']")` + "\n" +
				"FROM t",
			want: []semconvAttrRef{
				at(41, `messaging\u002esystem`),
				at(42, `messaging\qsystem`),
				at(43, `messaging\qsystem`),
				at(44, `messaging\qsystem`),
			},
		},
		{
			name: "body_and_non_attribute_jsonpaths_are_ignored",
			sql: "SELECT\n" +
				`  JSON_EXTRACT_SCALAR(body, "$['order.id']"),` + "\n" +
				`  JSON_VALUE(body, '$."order.id"'),` + "\n" +
				`  JSON_VALUE(body, '$.order.id'),` + "\n" +
				`  JSON_EXTRACT_SCALAR(payload, "$['order.id']"),` + "\n" +
				`  JSON_VALUE(attributes, '$."gen_ai.usge.input_tokens"')` + "\n" +
				"FROM t",
			want: []semconvAttrRef{at(45, typo)},
		},
		{
			name: "case_insensitive_and_backtick_quoted_bag_names_preserve_key_case",
			sql: "SELECT\n" +
				`  ex.FILTERED_ATTRIBUTES['messaging.System'],` + "\n" +
				"  `attributes`['gen_ai.usge.input_tokens'],\n" +
				"  `ex`.`FILTERED_ATTRIBUTES`['gen_ai.usge.output_tokens'],\n" +
				"  `s.resource.attributes`['servce.name'],\n" +
				"  JSON_VALUE(`ATTRIBUTES`, '$.\"Service.Name\"'),\n" +
				"  JSON_EXTRACT_SCALAR(`SCOPE_ATTRIBUTES`, \"$['Scope.Key']\")\n" +
				"FROM t",
			want: []semconvAttrRef{
				at(41, "messaging.System"),
				at(42, typo),
				at(43, "gen_ai.usge.output_tokens"),
				at(44, "servce.name"),
				at(45, "Service.Name"),
				at(46, "Scope.Key"),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			requireSemconvRefs(t, extractSQLAttributeRefs(file, tc.sql, baseLine), tc.want)
		})
	}
}

func TestSemConvGoSQLExtractorReportsSourceLines(t *testing.T) {
	const (
		file = "internal/schema/schema.go"
		typo = "gen_ai.usge.input_tokens"
	)

	tests := []struct {
		name string
		src  string
		want []semconvAttrRef
	}{
		{
			// The literal holds two "\n" escapes before the lookup but sits on
			// source line 3.
			name: "interpreted_literal_with_newline_escapes",
			src: "package schema\n\n" +
				`const q = "SELECT 1,\n  2,\n  JSON_VALUE(attributes, '$.\"gen_ai.usge.input_tokens\"')"` + "\n",
			want: []semconvAttrRef{{Key: typo, File: file, Line: 3}},
		},
		{
			name: "interpreted_literals_joined_across_lines",
			src: "package schema\n\n" +
				`const q = "SELECT 1,\n" +` + "\n" +
				`	"  2,\n  attributes['gen_ai.usge.input_tokens'],\n" +` + "\n" +
				`	"  3\n"` + "\n",
			want: []semconvAttrRef{{Key: typo, File: file, Line: 4}},
		},
		{
			name: "raw_literal_spanning_lines",
			src: "package schema\n\n" +
				"const q = `SELECT 1,\n  2,\n  JSON_VALUE(attributes, '$.\"gen_ai.usge.input_tokens\"')`\n",
			want: []semconvAttrRef{{Key: typo, File: file, Line: 5}},
		},
		{
			name: "raw_literal_multi_line_lookup",
			src: "package schema\n\n" +
				"const q = `SELECT JSON_VALUE(\n  attributes,\n  \"$.gen_ai.usge.input_tokens\"\n)`\n",
			want: []semconvAttrRef{{Key: typo, File: file, Line: 5}},
		},
		{
			name: "raw_literal_with_sql_escape",
			src: "package schema\n\n" +
				"const q = `SELECT attributes['messaging\\u002esystem']`\n",
			want: []semconvAttrRef{{Key: "messaging.system", File: file, Line: 3}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := extractGoSQLAttributeRefs(file, tc.src)
			if err != nil {
				t.Fatalf("extractGoSQLAttributeRefs: %v", err)
			}
			requireSemconvRefs(t, got, tc.want)
		})
	}
}

func TestSemConvTransformExtractorForms(t *testing.T) {
	const file = "internal/transform/rows.go"
	at := func(line int, key string) semconvAttrRef {
		return semconvAttrRef{Key: key, File: file, Line: line}
	}

	tests := []struct {
		name string
		src  string
		want []semconvAttrRef
	}{
		{
			name: "map_literal_keys",
			src: "package transform\n\n" +
				"var knownAttrs = map[string]struct{}{\n" +
				"\t\"servce.name\":    {},\n" +
				"\t\"gcp.unknwn.key\": {},\n" +
				"}\n",
			want: []semconvAttrRef{at(4, "servce.name"), at(5, "gcp.unknwn.key")},
		},
		{
			name: "map_literal_values_are_not_keys",
			src: "package transform\n\n" +
				"var columnAttrs = map[string]string{\"servce.name\": \"service_name\"}\n",
			want: []semconvAttrRef{at(3, "servce.name")},
		},
		{
			name: "filtered_attributes_get",
			src: "package transform\n\n" +
				"func f(ex exemplar) {\n" +
				"\t_, _ = ex.FilteredAttributes().Get(\"gcp.unknwn.key\")\n" +
				"}\n",
			want: []semconvAttrRef{at(4, "gcp.unknwn.key")},
		},
		{
			name: "short_declared_attributes_map_get",
			src: "package transform\n\n" +
				"func f(lr record) {\n" +
				"\tm := lr.Attributes()\n" +
				"\t_, _ = m.Get(\"gcp.unknwn.key\")\n" +
				"}\n",
			want: []semconvAttrRef{at(5, "gcp.unknwn.key")},
		},
		{
			name: "var_declared_filtered_attributes_map_get",
			src: "package transform\n\n" +
				"func f(ex exemplar) {\n" +
				"\tvar m = ex.FilteredAttributes()\n" +
				"\t_, _ = m.Get(\"gcp.unknwn.key\")\n" +
				"}\n",
			want: []semconvAttrRef{at(5, "gcp.unknwn.key")},
		},
		{
			name: "assigned_attributes_map_get",
			src: "package transform\n\n" +
				"func f(lr record) {\n" +
				"\tvar m attrMap\n" +
				"\tm = lr.Attributes()\n" +
				"\t_, _ = m.Get(\"gcp.unknwn.key\")\n" +
				"}\n",
			want: []semconvAttrRef{at(6, "gcp.unknwn.key")},
		},
		{
			name: "paired_declaration_binds_only_the_attributes_map",
			src: "package transform\n\n" +
				"func f(dp point) {\n" +
				"\tattrs, exemplars := dp.Attributes(), dp.Exemplars()\n" +
				"\t_, _ = attrs.Get(\"gcp.unknwn.key\")\n" +
				"\t_ = exemplars.Get(\"not.an.attribute\")\n" +
				"}\n",
			want: []semconvAttrRef{at(5, "gcp.unknwn.key")},
		},
		{
			name: "short_variable_declaration",
			src: "package transform\n\n" +
				"func f(m attrMap) string {\n" +
				"\tbadServiceAttr := \"servce.name\"\n" +
				"\treturn stringAttr(m, badServiceAttr)\n" +
				"}\n",
			want: []semconvAttrRef{at(4, "servce.name")},
		},
		{
			name: "short_variable_declaration_list",
			src: "package transform\n\n" +
				"func f(m attrMap) string {\n" +
				"\tfallbackAttrs := []string{\n" +
				"\t\t\"gcp.unknwn.key\",\n" +
				"\t\t\"log.recrd.uid\",\n" +
				"\t}\n" +
				"\treturn firstStringAttr(m, \"\", fallbackAttrs)\n" +
				"}\n",
			want: []semconvAttrRef{at(5, "gcp.unknwn.key"), at(6, "log.recrd.uid")},
		},
		{
			name: "plain_assignment",
			src: "package transform\n\n" +
				"var serviceAttr string\n\n" +
				"func init() {\n" +
				"\tserviceAttr = \"servce.name\"\n" +
				"}\n",
			want: []semconvAttrRef{at(6, "servce.name")},
		},
		{
			name: "get_on_other_receivers",
			src: "package transform\n\n" +
				"func f(h header, dp point) {\n" +
				"\t_ = h.Get(\"Content-Type\")\n" +
				"\t_ = dp.Exemplars().Get(\"not.an.attribute\")\n" +
				"}\n",
		},
		{
			name: "bound_name_does_not_leak_across_functions",
			src: "package transform\n\n" +
				"func f(lr record) {\n" +
				"\tm := lr.Attributes()\n" +
				"\t_ = m\n" +
				"}\n\n" +
				"func g(m header) {\n" +
				"\t_ = m.Get(\"Content-Type\")\n" +
				"}\n",
		},
		{
			name: "short_declaration_with_other_name",
			src: "package transform\n\n" +
				"func f() string {\n" +
				"\tname := \"servce.name\"\n" +
				"\treturn name\n" +
				"}\n",
		},
		{
			name: "compound_assignment_is_not_a_key",
			src: "package transform\n\n" +
				"func f(prefixAttr string) string {\n" +
				"\tprefixAttr += \".unknwn.suffix\"\n" +
				"\treturn prefixAttr\n" +
				"}\n",
		},
		{
			name: "shadowed_variable_in_nested_block_does_not_inherit_attr_map",
			src: "package transform\n\n" +
				"func f(lr record, cond bool) {\n" +
				"\tm := lr.Attributes()\n" +
				"\tif cond {\n" +
				"\t\tm := lr.Body().Map()\n" +
				"\t\t_ = m.Get(\"not.an.attribute\")\n" +
				"\t}\n" +
				"\t_, _ = m.Get(\"gcp.unknwn.key\")\n" +
				"}\n",
			want: []semconvAttrRef{at(9, "gcp.unknwn.key")},
		},
		{
			name: "outer_attr_map_used_inside_nested_block_remains_covered",
			src: "package transform\n\n" +
				"func f(lr record, cond bool) {\n" +
				"\tm := lr.Attributes()\n" +
				"\tif cond {\n" +
				"\t\t_, _ = m.Get(\"gcp.unknwn.key\")\n" +
				"\t}\n" +
				"}\n",
			want: []semconvAttrRef{at(6, "gcp.unknwn.key")},
		},
		{
			name: "sibling_blocks_do_not_leak_attr_map_status",
			src: "package transform\n\n" +
				"func f(lr record, c1, c2 bool) {\n" +
				"\tif c1 {\n" +
				"\t\tm := lr.Attributes()\n" +
				"\t\t_, _ = m.Get(\"gcp.unknwn.key\")\n" +
				"\t}\n" +
				"\tif c2 {\n" +
				"\t\tm := lr.Body().Map()\n" +
				"\t\t_ = m.Get(\"not.an.attribute\")\n" +
				"\t}\n" +
				"}\n",
			want: []semconvAttrRef{at(6, "gcp.unknwn.key")},
		},
		{
			name: "closure_parameter_shadows_outer_attr_map",
			src: "package transform\n\n" +
				"func f(lr record) {\n" +
				"\tm := lr.Attributes()\n" +
				"\t_ = m\n" +
				"\tfn := func(m bodyMap) {\n" +
				"\t\t_ = m.Get(\"not.an.attribute\")\n" +
				"\t}\n" +
				"\t_ = fn\n" +
				"\t_, _ = m.Get(\"gcp.unknwn.key\")\n" +
				"}\n",
			want: []semconvAttrRef{at(10, "gcp.unknwn.key")},
		},
		{
			name: "get_before_attr_map_assignment_and_after_non_attr_reassignment",
			src: "package transform\n\n" +
				"func f(lr record, m bodyMap) {\n" +
				"\t_ = m.Get(\"before.bind\")\n" +
				"\tm = lr.Attributes()\n" +
				"\t_, _ = m.Get(\"gcp.unknwn.key\")\n" +
				"\tm = lr.Body().Map()\n" +
				"\t_ = m.Get(\"after.rebind\")\n" +
				"}\n",
			want: []semconvAttrRef{at(6, "gcp.unknwn.key")},
		},
		{
			name: "if_init_and_range_shadowing_do_not_inherit_attr_map",
			src: "package transform\n\n" +
				"func f(lr record, bodies []bodyMap) {\n" +
				"\tm := lr.Attributes()\n" +
				"\tif m := lr.Body().Map(); m != nil {\n" +
				"\t\t_ = m.Get(\"if.init.shadow\")\n" +
				"\t}\n" +
				"\tfor _, m := range bodies {\n" +
				"\t\t_ = m.Get(\"range.shadow\")\n" +
				"\t}\n" +
				"\t_, _ = m.Get(\"gcp.unknwn.key\")\n" +
				"}\n",
			want: []semconvAttrRef{at(11, "gcp.unknwn.key")},
		},
		{
			name: "for_range_reassignment_preserves_outer_attr_map",
			src: "package transform\n\n" +
				"func f(lr record, bodies []bodyMap) {\n" +
				"\tm := lr.Attributes()\n" +
				"\tfor _, m = range bodies {\n" +
				"\t\t_ = m.Get(\"range.reassigned\")\n" +
				"\t}\n" +
				"\t_, _ = m.Get(\"gcp.unknwn.key\")\n" +
				"}\n",
			want: []semconvAttrRef{at(8, "gcp.unknwn.key")},
		},
		{
			name: "conditional_package_var_assignment_remains_covered",
			src: "package transform\n\n" +
				"var pkgVar any\n\n" +
				"func f(lr record, cond bool) {\n" +
				"\tif cond {\n" +
				"\t\tpkgVar = lr.Attributes()\n" +
				"\t}\n" +
				"\t_, _ = pkgVar.Get(\"gcp.unknwn.key\")\n" +
				"}\n",
			want: []semconvAttrRef{at(9, "gcp.unknwn.key")},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := extractTransformAttributeRefs(file, tc.src)
			if err != nil {
				t.Fatalf("extractTransformAttributeRefs: %v", err)
			}
			requireSemconvRefs(t, got, tc.want)
		})
	}
}
