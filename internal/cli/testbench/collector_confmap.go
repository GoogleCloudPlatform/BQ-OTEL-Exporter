// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
)

func ensureInlineYAMLSubmap(parent map[string]any, key, pathDesc string) (map[string]any, error) {
	raw, exists := parent[key]
	if !exists || raw == nil {
		created := make(map[string]any)
		parent[key] = created
		return created, nil
	}
	if existing, ok := raw.(map[string]any); ok {
		if existing == nil {
			created := make(map[string]any)
			parent[key] = created
			return created, nil
		}
		return existing, nil
	}
	return nil, fmt.Errorf("collector config %s must be an inline YAML map rather than a non-map or external reference (got %T)", pathDesc, raw)
}

func optionalInlineYAMLSubmap(parent map[string]any, key, pathDesc string) (map[string]any, error) {
	raw, exists := parent[key]
	if !exists || raw == nil {
		return nil, nil
	}
	existing, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("collector config %s must be an inline YAML map rather than a non-map or external reference (got %T)", pathDesc, raw)
	}
	return existing, nil
}

func parseYAMLNonNegativeInt(raw any) (int, error) {
	switch v := raw.(type) {
	case int:
		if v < 0 {
			return 0, fmt.Errorf("must be >= 0, got %d", v)
		}
		return v, nil
	case int64:
		if v < 0 || v > int64(math.MaxInt) {
			return 0, fmt.Errorf("must be in [0, %d], got %d", math.MaxInt, v)
		}
		return int(v), nil
	case uint64:
		if v > uint64(math.MaxInt) {
			return 0, fmt.Errorf("exceeds max int: %d", v)
		}
		return int(v), nil
	default:
		return 0, fmt.Errorf("expected integer, got %T", raw)
	}
}

func isValidEnvVarName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		c := name[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func collectorEnvLookup(maxProcs int) func(string) (string, bool) {
	return func(key string) (string, bool) {
		if maxProcs > 0 && (key == "GOMAXPROCS" || (runtime.GOOS == "windows" && strings.EqualFold(key, "GOMAXPROCS"))) {
			return strconv.Itoa(maxProcs), true
		}
		return os.LookupEnv(key)
	}
}

// hasUnescapedConfmapInterpolation reports whether s contains an unescaped
// confmap "${..." opening delimiter (an odd number of consecutive '$' before '{').
func hasUnescapedConfmapInterpolation(s string) bool {
	dollarRun := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '$':
			dollarRun++
		case '{':
			if dollarRun%2 == 1 {
				return true
			}
			dollarRun = 0
		default:
			dollarRun = 0
		}
	}
	return false
}

func resolveCollectorEnvStringWithLookup(raw string, lookupEnv func(string) (string, bool)) (string, error) {
	return resolveCollectorEnvStringWithOptions(raw, lookupEnv, false)
}

func resolveCollectorEnvStringWithOptions(raw string, lookupEnv func(string) (string, bool), redactValues bool) (string, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	return expandCollectorEnvSegment(raw, lookupEnv, redactValues, 0, nil)
}

func findMatchingConfmapCloseBrace(s string, contentStart int) int {
	depth := 1
	for i := contentStart; i < len(s); i++ {
		if s[i] == '$' && i+1 < len(s) {
			if s[i+1] == '$' {
				i++
				continue
			}
			if s[i+1] == '{' {
				depth++
				i++
				continue
			}
		}
		if s[i] == '}' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func expandCollectorEnvSegment(
	raw string,
	lookupEnv func(string) (string, bool),
	redactValues bool,
	depth int,
	activeVars []string,
) (string, error) {
	if depth > maxCollectorEnvExpansionDepth {
		if redactValues {
			return "", errors.New("too many recursive expansions")
		}
		return "", fmt.Errorf("too many recursive expansions in %q", raw)
	}
	if !strings.Contains(raw, "$") {
		return raw, nil
	}
	var out strings.Builder
	for i := 0; i < len(raw); {
		if raw[i] != '$' {
			out.WriteByte(raw[i])
			i++
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '$' {
			out.WriteByte('$')
			i += 2
			continue
		}
		if i+1 >= len(raw) || raw[i+1] != '{' {
			out.WriteByte('$')
			i++
			continue
		}
		closeIdx := findMatchingConfmapCloseBrace(raw, i+2)
		if closeIdx < 0 {
			if redactValues {
				return "", errors.New("unclosed ${...} reference")
			}
			return "", fmt.Errorf("unclosed ${...} reference in %q", raw)
		}
		expr := raw[i+2 : closeIdx]
		token := "${" + expr + "}"
		varName, defaultVal, hasDefault, parseErr := parseCollectorEnvExpr(expr, token, raw, redactValues)
		if parseErr != nil {
			return "", parseErr
		}
		if slices.Contains(activeVars, varName) {
			if redactValues {
				return "", errors.New("too many recursive expansions")
			}
			return "", fmt.Errorf("too many recursive expansions in %q (cycle at %q)", token, varName)
		}
		val, ok := lookupEnv(varName)
		if hasDefault && ok && strings.Contains(defaultVal, "${") {
			if _, err := expandCollectorEnvSegment(defaultVal, lookupEnv, redactValues, depth+1, activeVars); err != nil {
				return "", err
			}
		}
		if hasDefault && !ok {
			expandedDefault, err := expandCollectorEnvSegment(defaultVal, lookupEnv, redactValues, depth+1, activeVars)
			if err != nil {
				return "", err
			}
			out.WriteString(expandedDefault)
		} else if ok {
			nextActive := make([]string, len(activeVars)+1)
			copy(nextActive, activeVars)
			nextActive[len(activeVars)] = varName
			expandedVal, err := expandCollectorEnvSegment(val, lookupEnv, redactValues, depth+1, nextActive)
			if err != nil {
				return "", err
			}
			out.WriteString(expandedVal)
		}
		i = closeIdx + 1
	}
	return out.String(), nil
}

func parseCollectorEnvExpr(expr, token, raw string, redactValues bool) (varName, defaultVal string, hasDefault bool, err error) {
	if expr == "" {
		if redactValues {
			return "", "", false, errors.New("empty ${} reference")
		}
		return "", "", false, fmt.Errorf("empty ${} reference in %q", raw)
	}
	beforeDefault, defaultVal, hasDefault := strings.Cut(expr, ":-")
	if strings.Contains(beforeDefault, "${") {
		if redactValues {
			return "", "", false, errors.New("nested ${ reference is not supported")
		}
		return "", "", false, fmt.Errorf("nested ${ reference in %q is not supported", raw)
	}
	var hasEnvScheme bool
	if colonIdx := strings.IndexByte(beforeDefault, ':'); colonIdx >= 0 {
		scheme := beforeDefault[:colonIdx]
		rest := beforeDefault[colonIdx+1:]
		if scheme == "" {
			if redactValues {
				return "", "", false, errors.New("empty provider scheme in ${...} reference")
			}
			return "", "", false, fmt.Errorf("empty provider scheme in %q", token)
		}
		if scheme != "env" {
			if redactValues {
				return "", "", false, errors.New("unsupported collector config provider in ${...} reference (only env is supported)")
			}
			return "", "", false, fmt.Errorf("unsupported collector config provider %q in %q (only env is supported)", scheme, token)
		}
		hasEnvScheme = true
		varName = rest
	} else {
		varName = beforeDefault
	}
	if hasDefault && !hasEnvScheme {
		if redactValues {
			return "", "", false, errors.New("default syntax :- requires explicit env: scheme")
		}
		return "", "", false, fmt.Errorf("default syntax :- requires explicit env: scheme in %q", token)
	}
	if varName == "" {
		if redactValues {
			return "", "", false, errors.New("empty environment variable name")
		}
		return "", "", false, fmt.Errorf("empty environment variable name in %q", token)
	}
	if strings.ContainsRune(varName, ':') {
		if redactValues {
			return "", "", false, errors.New("invalid ':' in environment variable name")
		}
		return "", "", false, fmt.Errorf("invalid ':' in environment variable name %q in %q", varName, token)
	}
	if !isValidEnvVarName(varName) {
		if redactValues {
			return "", "", false, errors.New("invalid environment variable name")
		}
		return "", "", false, fmt.Errorf("invalid environment variable name %q in %q", varName, token)
	}
	return varName, defaultVal, hasDefault, nil
}

func escapeCollectorConfmapDollars(s string) string {
	if !strings.ContainsRune(s, '$') {
		return s
	}
	return strings.ReplaceAll(s, "$", "$$")
}

func validateRedactedValuePatternCombination(patterns []string, exporterPath string) error {
	if len(patterns) == 0 {
		return nil
	}
	parts := make([]string, 0, len(patterns))
	for _, p := range patterns {
		parts = append(parts, "(?:"+p+")")
	}
	if _, err := regexp.Compile(strings.Join(parts, "|")); err != nil {
		return fmt.Errorf("%s.redaction.blocked_value_patterns: patterns cannot be combined into a valid regular expression", exporterPath)
	}
	return nil
}

func describeYAMLValueKind(raw any) string {
	switch raw.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case int, int64, uint64, float64:
		return "number"
	case []any, []string:
		return "sequence"
	case map[string]any, map[any]any:
		return "map"
	default:
		return fmt.Sprintf("%T", raw)
	}
}

const (
	collectorInlineConfmapScheme = "tbinline"
	collectorEnvConfmapScheme    = "env"
)

type redactedConfmapError struct {
	msg string
}

func (e redactedConfmapError) Error() string {
	return e.msg
}

type inlineConfmapProvider struct {
	scheme string
	uri    string
	data   map[string]any
	used   bool
}

func (p *inlineConfmapProvider) Retrieve(_ context.Context, uri string, _ confmap.WatcherFunc) (*confmap.Retrieved, error) {
	if p.used || uri != p.uri {
		return nil, redactedConfmapError{msg: "unexpected inline configuration retrieval"}
	}
	p.used = true
	return confmap.NewRetrieved(p.data)
}

func (p *inlineConfmapProvider) Scheme() string {
	return p.scheme
}

func (*inlineConfmapProvider) Shutdown(context.Context) error {
	return nil
}

type lookupEnvConfmapProvider struct {
	lookupEnv func(string) (string, bool)
}

func (*lookupEnvConfmapProvider) Scheme() string {
	return collectorEnvConfmapScheme
}

func (*lookupEnvConfmapProvider) Shutdown(context.Context) error {
	return nil
}

func isBlankOrYAMLCommentLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	return trimmed == "" || strings.HasPrefix(trimmed, "#")
}

func isYAMLDocStartLine(line string) bool {
	return line == "---" || strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "---\t")
}

func isYAMLDocEndLine(line string) bool {
	if line == "..." {
		return true
	}
	if !strings.HasPrefix(line, "...") {
		return false
	}
	rest := line[3:]
	if rest[0] != ' ' && rest[0] != '\t' {
		return false
	}
	return isBlankOrYAMLCommentLine(rest)
}

func isYAMLDirectiveLine(line string) bool {
	return strings.HasPrefix(line, "%YAML ") ||
		strings.HasPrefix(line, "%YAML\t") ||
		strings.HasPrefix(line, "%TAG ") ||
		strings.HasPrefix(line, "%TAG\t")
}

type yamlLineWithOffset struct {
	startByte int
	text      string
}

func splitYAMLLinesWithOffsets(val string) []yamlLineWithOffset {
	var lines []yamlLineWithOffset
	lineStart := 0
	var cur strings.Builder
	for i := 0; i < len(val); {
		b := val[i]
		if b == '\r' {
			lines = append(lines, yamlLineWithOffset{startByte: lineStart, text: cur.String()})
			cur.Reset()
			i++
			if i < len(val) && val[i] == '\n' {
				i++
			}
			lineStart = i
			continue
		}
		if b == '\n' {
			lines = append(lines, yamlLineWithOffset{startByte: lineStart, text: cur.String()})
			cur.Reset()
			i++
			lineStart = i
			continue
		}
		// Unicode line breaks accepted by YAML 1.2: NEL (U+0085), LS (U+2028), PS (U+2029).
		if strings.HasPrefix(val[i:], "\u0085") {
			lines = append(lines, yamlLineWithOffset{startByte: lineStart, text: cur.String()})
			cur.Reset()
			i += len("\u0085")
			lineStart = i
			continue
		}
		if strings.HasPrefix(val[i:], "\u2028") || strings.HasPrefix(val[i:], "\u2029") {
			lines = append(lines, yamlLineWithOffset{startByte: lineStart, text: cur.String()})
			cur.Reset()
			i += len("\u2028")
			lineStart = i
			continue
		}
		cur.WriteByte(b)
		i++
	}
	lines = append(lines, yamlLineWithOffset{startByte: lineStart, text: cur.String()})
	return lines
}

func inspectEnvYAMLDocMarkersWithEndOffset(val string) (multiDoc bool, validDocEndTriviaOnly bool, docEndStartByte int, seenContentBeforeEnd bool) {
	lines := splitYAMLLinesWithOffsets(val)

	docStartCount := 0
	seenContent := false
	sawDocEnd := false
	docEndStartByte = -1
	for i, entry := range lines {
		line := entry.text
		// Strip optional UTF-8 BOM only at stream start or directly before a
		// YAML document boundary marker ("---" or "...").
		if i == 0 {
			line = strings.TrimPrefix(line, "\uFEFF")
		} else if trimmed, hasBOM := strings.CutPrefix(line, "\uFEFF"); hasBOM && (isYAMLDocStartLine(trimmed) || isYAMLDocEndLine(trimmed)) {
			line = trimmed
		}
		if sawDocEnd {
			// After explicit document end ("..."), allow leading horizontal
			// whitespace and repeated UTF-8 BOMs before a trailing comment or blank line.
			trimmed := strings.TrimLeft(line, " \t\uFEFF")
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				return true, false, -1, seenContent
			}
			continue
		}
		if isYAMLDocStartLine(line) {
			docStartCount++
			if docStartCount > 1 || seenContent {
				return true, false, -1, seenContent
			}
			if !isBlankOrYAMLCommentLine(strings.TrimPrefix(line, "---")) {
				seenContent = true
			}
			continue
		}
		if isYAMLDocEndLine(line) {
			sawDocEnd = true
			docEndStartByte = entry.startByte
			seenContentBeforeEnd = seenContent
			continue
		}
		if isBlankOrYAMLCommentLine(line) {
			continue
		}
		if docStartCount == 0 && !seenContent && isYAMLDirectiveLine(line) {
			continue
		}
		seenContent = true
	}
	return false, sawDocEnd, docEndStartByte, seenContentBeforeEnd
}

func inspectEnvYAMLDocMarkers(val string) (multiDoc bool, validDocEndTriviaOnly bool) {
	multiDoc, validDocEndTriviaOnly, _, _ = inspectEnvYAMLDocMarkersWithEndOffset(val)
	return multiDoc, validDocEndTriviaOnly
}

func hasMultiDocumentYAMLMarkers(val string) bool {
	multiDoc, _ := inspectEnvYAMLDocMarkers(val)
	return multiDoc
}

func validateSingleDocEnvYAML(val string) error {
	dec := yaml.NewDecoder(strings.NewReader(val))
	var firstDoc any
	err1 := dec.Decode(&firstDoc)
	if err1 == nil {
		var extraDoc any
		if err2 := dec.Decode(&extraDoc); !errors.Is(err2, io.EOF) {
			if err2 == nil {
				return redactedConfmapError{msg: "multi-document YAML in environment variable is not allowed"}
			}
			// Waive trailing decode errors only when a standalone explicit "..."
			// document-end marker actually closed the valid first document and is
			// followed exclusively by whitespace, BOMs, or YAML comments.
			multiDoc, validDocEndTriviaOnly, docEndStartByte, seenContentBeforeEnd := inspectEnvYAMLDocMarkersWithEndOffset(val)
			if multiDoc || !validDocEndTriviaOnly || docEndStartByte < 0 {
				return redactedConfmapError{msg: "multi-document YAML in environment variable is not allowed"}
			}
			decBefore := yaml.NewDecoder(strings.NewReader(val[:docEndStartByte]))
			var preDoc any
			preErr1 := decBefore.Decode(&preDoc)
			if errors.Is(preErr1, io.EOF) && !seenContentBeforeEnd {
				return nil
			}
			if preErr1 != nil {
				return redactedConfmapError{msg: "multi-document YAML in environment variable is not allowed"}
			}
			var preExtra any
			if preErr2 := decBefore.Decode(&preExtra); !errors.Is(preErr2, io.EOF) {
				return redactedConfmapError{msg: "multi-document YAML in environment variable is not allowed"}
			}
		}
		return nil
	}
	if !errors.Is(err1, io.EOF) && hasMultiDocumentYAMLMarkers(val) {
		return redactedConfmapError{msg: "multi-document YAML in environment variable is not allowed"}
	}
	return nil
}

func (p *lookupEnvConfmapProvider) Retrieve(ctx context.Context, uri string, _ confmap.WatcherFunc) (*confmap.Retrieved, error) {
	if !strings.HasPrefix(uri, collectorEnvConfmapScheme+":") {
		return nil, redactedConfmapError{msg: "unsupported collector config provider (only env is supported)"}
	}
	envVarName, defaultVal, hasDefault := strings.Cut(uri[len(collectorEnvConfmapScheme)+1:], ":-")
	if envVarName == "" {
		return nil, redactedConfmapError{msg: "empty environment variable name"}
	}
	if !isValidEnvVarName(envVarName) {
		return nil, redactedConfmapError{msg: "invalid environment variable name"}
	}
	val, exists := p.lookupEnv(envVarName)
	if !exists {
		if !hasDefault {
			return confmap.NewRetrievedFromYAML(nil)
		}
		if defaultVal == "" {
			return confmap.NewRetrieved("")
		}
		val = defaultVal
	}
	if err := validateSingleDocEnvYAML(val); err != nil {
		return nil, err
	}
	// Check the single-document prefix before any explicit "..." marker with
	// yaml.v3 so trailing tab/BOM trivia after "..." cannot hide colliding map
	// keys (such as {1: a, 1.0: b}) from preflight collision detection while
	// keeping structured-vs-string decoding aligned with envprovider@v1.73.0.
	docSlice := val
	if multiDoc, validDocEndTriviaOnly, docEndStartByte, _ := inspectEnvYAMLDocMarkersWithEndOffset(val); !multiDoc && validDocEndTriviaOnly && docEndStartByte >= 0 {
		docSlice = val[:docEndStartByte]
	}
	var envDoc any
	if decErr := yaml.NewDecoder(strings.NewReader(docSlice)).Decode(&envDoc); decErr == nil {
		if err := rejectCollidingYAMLMapKeys(envDoc, "environment variable YAML", false); err != nil {
			return nil, redactedConfmapError{msg: "ambiguous duplicate map keys in environment variable YAML"}
		}
	}
	ret, err := confmap.NewRetrievedFromYAML([]byte(val))
	if err != nil {
		return nil, redactedConfmapError{msg: "invalid environment variable YAML value"}
	}
	// Also inspect the value confmap (go.yaml.in/yaml/v4) actually decoded so
	// yaml/v4-specific scalar/merge-key collisions fail closed rather than
	// collapsing silently during map normalization.
	if raw, rawErr := ret.AsRaw(); rawErr == nil {
		if err := rejectCollidingYAMLMapKeys(raw, "environment variable YAML", false); err != nil {
			if ctx == nil {
				ctx = context.Background()
			}
			_ = ret.Close(ctx)
			return nil, redactedConfmapError{msg: "ambiguous duplicate map keys in environment variable YAML"}
		}
	}
	return ret, nil
}

const yamlDiagAnchoredPrefix = `^(?:yaml:[ \t]*)?(?:line[ \t]+(\d+):[ \t]*)?`

var (
	confmapDecodePatternIndexPattern    = regexp.MustCompile(`blocked_value_patterns\[(\d+)\]`)
	confmapURISchemeOpaquePattern       = regexp.MustCompile(`(?s:^([A-Za-z][A-Za-z0-9+.-]+):(.*)$)`)
	yamlErrorLinePrefixPattern          = regexp.MustCompile(`^(?:yaml:[ \t]*)?line[ \t]+(\d+):`)
	yamlInvalidMapKeyDiagPattern        = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `invalid map key:.*$`)
	yamlDuplicateMappingKeyDiagPattern  = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `mapping key "(?:[^"\\]|\\.)*" already defined at line[ \t]+(\d+)\s*$`)
	yamlBinaryInvalidBase64DiagPattern  = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `!!binary value contains invalid base64 data\s*$`)
	yamlMappingKeyAlreadyDefinedPattern = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `mapping key\b.*(?i:already defined)`)
	yamlCannotDecodeDiagPattern         = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `cannot decode\b`)
	yamlCannotUnmarshalDiagPattern      = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `cannot unmarshal\b`)
	yamlUnknownAnchorDiagPattern        = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `unknown anchor\b`)
	yamlAnchorCycleDiagPattern          = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `anchor\b.*\bcontains itself\b`)
)

// sanitizeCollectorYAMLDiagnostic sanitizes a single YAML parser diagnostic as a
// whole (without splitting on newlines) and rebuilds it strictly from fixed
// value-free reason strings plus validated line numbers, failing closed on any
// unrecognized diagnostic.
func sanitizeCollectorYAMLDiagnostic(diag string) string {
	linePrefix := ""
	if m := yamlErrorLinePrefixPattern.FindStringSubmatch(diag); len(m) == 2 {
		linePrefix = "line " + m[1] + ":"
	}
	withLinePrefix := func(reason string) string {
		if linePrefix != "" {
			return linePrefix + " " + reason
		}
		return reason
	}

	if yamlInvalidMapKeyDiagPattern.MatchString(diag) {
		return withLinePrefix("invalid mapping key")
	}
	if m := yamlDuplicateMappingKeyDiagPattern.FindStringSubmatch(diag); len(m) == 3 {
		reason := "mapping key already defined at line " + m[2]
		if m[1] != "" {
			return "line " + m[1] + ": " + reason
		}
		return reason
	}
	if yamlBinaryInvalidBase64DiagPattern.MatchString(diag) {
		return withLinePrefix("!!binary value contains invalid base64 data")
	}
	if yamlCannotDecodeDiagPattern.MatchString(diag) {
		return withLinePrefix("invalid YAML scalar value")
	}
	if yamlCannotUnmarshalDiagPattern.MatchString(diag) {
		return withLinePrefix("invalid YAML structure")
	}
	if yamlUnknownAnchorDiagPattern.MatchString(diag) {
		return withLinePrefix("unknown YAML anchor")
	}
	if yamlAnchorCycleDiagPattern.MatchString(diag) {
		return withLinePrefix("invalid YAML anchor reference")
	}
	if yamlMappingKeyAlreadyDefinedPattern.MatchString(diag) {
		return withLinePrefix("mapping key already defined")
	}
	return withLinePrefix("invalid YAML syntax")
}

func sanitizeCollectorYAMLParseError(err error) error {
	if err == nil {
		return nil
	}
	var typeErr *yaml.TypeError
	if errors.As(err, &typeErr) {
		sanitized := make([]string, len(typeErr.Errors))
		for i, diag := range typeErr.Errors {
			sanitized[i] = sanitizeCollectorYAMLDiagnostic(diag)
		}
		return &yaml.TypeError{Errors: sanitized}
	}
	return errors.New(sanitizeCollectorYAMLDiagnostic(err.Error()))
}

func sanitizeCollectorConfmapError(err error) error {
	if err == nil {
		return nil
	}
	var redErr redactedConfmapError
	if errors.As(err, &redErr) {
		return errors.New(redErr.msg)
	}
	msg := err.Error()
	if strings.Contains(msg, "too many recursive expansions") {
		return errors.New("too many recursive expansions")
	}
	if strings.Contains(msg, "is not supported") || strings.Contains(msg, "unsupported scheme on URI") {
		return errors.New("unsupported collector config provider (only env is supported)")
	}
	if strings.Contains(msg, "contains unsupported characters ('$')") {
		return errors.New("collector config reference contains unsupported '$' character")
	}
	if strings.Contains(msg, "does not have unambiguous string representation") {
		return errors.New("embedded collector config reference must resolve to a string")
	}
	if strings.Contains(msg, "cannot be used as a Conf") || strings.Contains(msg, "unsupported type=") {
		return errors.New("resolved collector config value has an unsupported type")
	}
	return errors.New("invalid collector config reference")
}

// preEscapeExpandedValue mirrors confmap's internal.ExpandedValue in
// go.opentelemetry.io/collector/confmap@v1.71.0 before Resolver.Resolve invokes
// escapeDollarSigns (resolver.go), preserving YAML-decoded scalar escapes (such
// as \u0024\u0024 -> $$) and cross-substitution $$ pairs so unclosed, unescaped
// ${ references can be detected without false positives on $$ escapes.
type preEscapeExpandedValue struct {
	value    any
	original string
}

// preEscapeConfmapExpander mirrors the scalar/container expansion passes of
// go.opentelemetry.io/collector/confmap@v1.71.0 (expand.go: expandValueRecursively,
// expandValue, findURI, findAndExpandURI, expandURI) up to the point right before
// resolver.go's escapeDollarSigns rewrites "$$" to "$".
type preEscapeConfmapExpander struct {
	ctx      context.Context
	provider *lookupEnvConfmapProvider
	closers  []confmap.CloseFunc
}

func (e *preEscapeConfmapExpander) closeAll() {
	for _, fn := range e.closers {
		if fn != nil {
			_ = fn(e.ctx)
		}
	}
	e.closers = nil
}

func (e *preEscapeConfmapExpander) findURI(input string) string {
	closeIndex := strings.Index(input, "}")
	if closeIndex < 0 {
		return ""
	}
	remaining := input[closeIndex+1:]
	openIndex := strings.LastIndex(input[:closeIndex+1], "${")
	if openIndex < 0 {
		if !strings.Contains(remaining, "}") {
			return ""
		}
		return e.findURI(remaining)
	}

	index := openIndex - 1
	count := 0
	for index >= 0 && input[index] == '$' {
		count++
		index--
	}
	if count%2 == 1 {
		if !strings.Contains(remaining, "}") {
			return ""
		}
		return e.findURI(remaining)
	}
	return input[openIndex : closeIndex+1]
}

func (e *preEscapeConfmapExpander) expandURI(input string) (*confmap.Retrieved, error) {
	uri := input[2 : len(input)-1]
	if !strings.Contains(uri, ":") {
		uri = collectorEnvConfmapScheme + ":" + uri
	}
	m := confmapURISchemeOpaquePattern.FindStringSubmatch(uri)
	if len(m) != 3 {
		return nil, redactedConfmapError{msg: "invalid collector config reference"}
	}
	scheme, opaque := m[1], m[2]
	if strings.Contains(opaque, "$") {
		return nil, redactedConfmapError{msg: "collector config reference contains unsupported '$' character"}
	}
	if scheme != collectorEnvConfmapScheme {
		return nil, redactedConfmapError{msg: "unsupported collector config provider (only env is supported)"}
	}
	ret, err := e.provider.Retrieve(e.ctx, uri, nil)
	if err != nil {
		return nil, err
	}
	e.closers = append(e.closers, ret.Close)
	return ret, nil
}

func (e *preEscapeConfmapExpander) findAndExpandURI(input string) (any, bool, error) {
	uri := e.findURI(input)
	if uri == "" {
		return input, false, nil
	}
	if uri == input {
		ret, err := e.expandURI(input)
		if err != nil {
			return input, false, err
		}
		val, err := ret.AsRaw()
		if err != nil {
			return input, false, err
		}
		if asStr, err2 := ret.AsString(); err2 == nil {
			return preEscapeExpandedValue{
				value:    val,
				original: asStr,
			}, true, nil
		}
		return val, true, nil
	}
	expanded, err := e.expandURI(uri)
	if err != nil {
		return input, false, err
	}
	repl, err := expanded.AsString()
	if err != nil {
		return input, false, redactedConfmapError{msg: "embedded collector config reference must resolve to a string"}
	}
	return strings.ReplaceAll(input, uri, repl), true, nil
}

func (e *preEscapeConfmapExpander) expandValue(value any) (any, bool, error) {
	switch v := value.(type) {
	case preEscapeExpandedValue:
		expanded, changed, err := e.expandValue(v.value)
		if err != nil {
			return nil, false, err
		}
		switch exp := expanded.(type) {
		case preEscapeExpandedValue, string:
			return exp, changed, nil
		}
		originalExpanded, originalChanged, err := e.expandValue(v.original)
		if err != nil {
			return expanded, changed, nil
		}
		if origStr, ok := originalExpanded.(string); ok {
			return preEscapeExpandedValue{
				value:    expanded,
				original: origStr,
			}, changed || originalChanged, nil
		}
		return expanded, changed, nil
	case string:
		if !strings.Contains(v, "${") || !strings.Contains(v, "}") {
			return value, false, nil
		}
		return e.findAndExpandURI(v)
	case []any:
		nslice := make([]any, 0, len(v))
		nchanged := false
		for _, elem := range v {
			val, changed, err := e.expandValue(elem)
			if err != nil {
				return nil, false, err
			}
			nslice = append(nslice, val)
			nchanged = nchanged || changed
		}
		return nslice, nchanged, nil
	case map[string]any:
		nmap := make(map[string]any, len(v))
		nchanged := false
		for _, mk := range slices.Sorted(maps.Keys(v)) {
			val, changed, err := e.expandValue(v[mk])
			if err != nil {
				return nil, false, err
			}
			nmap[mk] = val
			nchanged = nchanged || changed
		}
		return nmap, nchanged, nil
	case map[any]any:
		items, _ := sortedAnyYAMLMapEntries(v)
		nmap := make(map[string]any, len(items))
		nchanged := false
		for _, item := range items {
			val, changed, err := e.expandValue(item.val)
			if err != nil {
				return nil, false, err
			}
			nmap[item.strKey] = val
			nchanged = nchanged || changed
		}
		return nmap, nchanged, nil
	}
	return value, false, nil
}

func (e *preEscapeConfmapExpander) expandRecursively(value any) (any, error) {
	for range 1000 {
		val, changed, err := e.expandValue(value)
		if err != nil {
			return nil, err
		}
		if !changed {
			return val, nil
		}
		value = val
	}
	return nil, errors.New("too many recursive expansions")
}

func expandBlockedPatternsPreservingEscapedDollars(inlineRoot any, lookupEnv func(string) (string, bool)) (any, error) {
	expander := &preEscapeConfmapExpander{
		ctx:      context.Background(),
		provider: &lookupEnvConfmapProvider{lookupEnv: lookupEnv},
	}
	defer expander.closeAll()
	return expander.expandRecursively(inlineRoot)
}

// hasUnclosedUnescapedConfmapInterpolation reports whether an assembled
// pre-escapeDollarSigns scalar retains an unclosed, unescaped confmap "${"
// reference. Following confmap@v1.71.0 expand.go findURI semantics, bare
// literal "{" characters (for example regex classes like "[{]") do not participate
// in "${...}" nesting, whereas escaped "$${...}" placeholders inside an open
// interpolation track their paired "}" so balanced defaults remain accepted and
// truncated defaults remain rejected.
func hasUnclosedUnescapedConfmapInterpolation(s string) bool {
	openDepth := 0
	for i := 0; i < len(s); {
		if s[i] == '$' {
			start := i
			for i < len(s) && s[i] == '$' {
				i++
			}
			if i < len(s) && s[i] == '{' {
				if (i-start)%2 == 1 || openDepth > 0 {
					openDepth++
				}
				i++
			}
			continue
		}
		if s[i] == '}' && openDepth > 0 {
			openDepth--
		}
		i++
	}
	return openDepth > 0
}

func preEscapeContainerAsValue(v any) any {
	if exp, ok := v.(preEscapeExpandedValue); ok {
		return exp.value
	}
	return v
}

func preEscapeElementAsString(v any) (string, bool) {
	switch x := v.(type) {
	case preEscapeExpandedValue:
		return x.original, true
	case string:
		return x, true
	default:
		return "", false
	}
}

func resolveInlineConfmap(
	confKey string,
	inlineRoot any,
	lookupEnv func(string) (string, bool),
) (*confmap.Conf, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	rootURI := collectorInlineConfmapScheme + ":" + confKey
	rootFactory := confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
		return &inlineConfmapProvider{
			scheme: collectorInlineConfmapScheme,
			uri:    rootURI,
			data:   map[string]any{confKey: inlineRoot},
		}
	})
	envFactory := confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
		return &lookupEnvConfmapProvider{lookupEnv: lookupEnv}
	})

	resolver, err := confmap.NewResolver(confmap.ResolverSettings{
		URIs:              []string{rootURI},
		ProviderFactories: []confmap.ProviderFactory{rootFactory, envFactory},
		DefaultScheme:     collectorEnvConfmapScheme,
	})
	if err != nil {
		return nil, sanitizeCollectorConfmapError(err)
	}
	ctx := context.Background()
	defer func() {
		_ = resolver.Shutdown(ctx)
	}()

	resolvedConf, err := resolver.Resolve(ctx)
	if err != nil {
		if _, preErr := expandBlockedPatternsPreservingEscapedDollars(map[string]any{confKey: inlineRoot}, lookupEnv); preErr != nil {
			return nil, sanitizeCollectorConfmapError(preErr)
		}
		return nil, sanitizeCollectorConfmapError(err)
	}
	return resolvedConf, nil
}

func unwrapConfmapValueTracked(v any, pathDesc string, preserveStrings bool, nilPaths map[string]struct{}) any {
	switch tv := v.(type) {
	case nil, string, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64, time.Time, []string:
		return v
	case map[string]any:
		if tv == nil {
			return nil
		}
		out := make(map[string]any, len(tv))
		for _, k := range slices.Sorted(maps.Keys(tv)) {
			childPath := k
			if pathDesc != "" {
				childPath = pathDesc + "." + k
			}
			out[k] = unwrapConfmapValueTracked(tv[k], childPath, preserveStrings, nilPaths)
		}
		return out
	case map[any]any:
		if tv == nil {
			return nil
		}
		items, _ := sortedAnyYAMLMapEntries(tv)
		out := make(map[string]any, len(items))
		for _, item := range items {
			childPath := item.strKey
			if pathDesc != "" {
				childPath = pathDesc + "." + item.strKey
			}
			out[item.strKey] = unwrapConfmapValueTracked(item.val, childPath, preserveStrings, nilPaths)
		}
		return out
	case []any:
		if tv == nil {
			return nil
		}
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = unwrapConfmapValueTracked(elem, fmt.Sprintf("%s[%d]", pathDesc, i), preserveStrings, nilPaths)
		}
		return out
	default:
		// Public confmap.Conf.Get() stops unwrapping after the outer
		// internal.ExpandedValue when a whole-map env var itself contains nested
		// env expressions; decode through confmap to unwrap all nested levels
		// while preserving original strings on declared string fields.
		var rawHolder struct {
			V any `mapstructure:"v"`
		}
		if err := confmap.NewFromStringMap(map[string]any{"v": v}).Unmarshal(&rawHolder); err != nil {
			return v
		}
		if preserveStrings && preserveResolvedCollectorStringPath(pathDesc) {
			var strHolder struct {
				V string `mapstructure:"v"`
			}
			if strErr := confmap.NewFromStringMap(map[string]any{"v": v}).Unmarshal(&strHolder); strErr == nil {
				return strHolder.V
			}
		}
		res := unwrapConfmapValueTracked(rawHolder.V, pathDesc, preserveStrings, nilPaths)
		if res == nil && nilPaths != nil && pathDesc != "" {
			nilPaths[pathDesc] = struct{}{}
		}
		return res
	}
}

type collectorSQConfmapNullSizers struct {
	sizer      bool
	batchSizer bool
}

func (s collectorSQConfmapNullSizers) merge(other collectorSQConfmapNullSizers) collectorSQConfmapNullSizers {
	return collectorSQConfmapNullSizers{
		sizer:      s.sizer || other.sizer,
		batchSizer: s.batchSizer || other.batchSizer,
	}
}

func extractSQNullSizers(nilPaths map[string]struct{}, basePrefix string) collectorSQConfmapNullSizers {
	if len(nilPaths) == 0 {
		return collectorSQConfmapNullSizers{}
	}
	_, sizer := nilPaths[basePrefix+"sending_queue.sizer"]
	_, batchSizer := nilPaths[basePrefix+"sending_queue.batch.sizer"]
	return collectorSQConfmapNullSizers{
		sizer:      sizer,
		batchSizer: batchSizer,
	}
}

func rawSendingQueueBatchHasExplicitSizer(resolvedSQ any) bool {
	sqMap, ok := resolvedSQ.(map[string]any)
	if !ok || sqMap == nil {
		return false
	}
	batchMap, ok := sqMap["batch"].(map[string]any)
	if !ok || batchMap == nil {
		return false
	}
	_, exists := batchMap["sizer"]
	return exists
}

func applyConfmapNullSizersToQueue(
	qs *configoptional.Optional[exporterhelper.QueueBatchConfig],
	resolvedSQ any,
	sizers collectorSQConfmapNullSizers,
) {
	if qs == nil || (!sizers.sizer && !sizers.batchSizer) {
		return
	}
	q := qs.Get()
	if q == nil {
		return
	}
	if sizers.sizer {
		q.Sizer = exporterhelper.RequestSizerType{}
	}
	b := q.Batch.Get()
	if b == nil {
		return
	}
	if sizers.batchSizer {
		b.Sizer = exporterhelper.RequestSizerType{}
		return
	}
	if sizers.sizer && !rawSendingQueueBatchHasExplicitSizer(resolvedSQ) {
		b.Sizer = exporterhelper.RequestSizerType{}
	}
}

func interpolatedKeyTargetsStorage(k string, lookupEnv func(string) (string, bool)) bool {
	if !hasUnescapedConfmapInterpolation(k) {
		return false
	}
	resolvedConf, err := resolveInlineConfmap("key", k, lookupEnv)
	if err != nil || resolvedConf == nil {
		return true
	}
	resolvedVal := unwrapConfmapValueTracked(resolvedConf.Get("key"), "sending_queue_key", false, nil)
	if resolvedVal == nil {
		return true
	}
	return strings.TrimSpace(fmt.Sprint(resolvedVal)) == "storage"
}

func normalizeSendingQueueStorageWithConfmap(
	rawSQNode any,
	resolvedSQNode any,
	diagExporterID string,
	bodyFromEnv bool,
	lookupEnv func(string) (string, bool),
) (bool, error) {
	interpolated := bodyFromEnv
	if rawSQStr, isStr := rawSQNode.(string); isStr && hasUnescapedConfmapInterpolation(rawSQStr) {
		interpolated = true
	}
	hasInterpStorageKey := false
	rawSQMap, ok := rawSQNode.(map[string]any)
	if !ok || rawSQMap == nil {
		if rawSQAnyMap, isAny := rawSQNode.(map[any]any); isAny && rawSQAnyMap != nil {
			if normRaw, normErr := normalizeNestedMapsToStringKeys(rawSQAnyMap); normErr == nil {
				rawSQMap, _ = normRaw.(map[string]any)
			} else {
				for k := range rawSQAnyMap {
					if interpolatedKeyTargetsStorage(fmt.Sprint(k), lookupEnv) {
						hasInterpStorageKey = true
						break
					}
				}
			}
		}
	}
	if !hasInterpStorageKey && rawSQMap != nil {
		for k := range rawSQMap {
			if interpolatedKeyTargetsStorage(k, lookupEnv) {
				hasInterpStorageKey = true
				break
			}
		}
	}
	if hasInterpStorageKey {
		interpolated = true
	}
	var stVal any
	hasResolved := false
	if resolvedSQMap, isResMap := resolvedSQNode.(map[string]any); isResMap && resolvedSQMap != nil {
		if v, exists := resolvedSQMap["storage"]; exists {
			stVal = v
			hasResolved = true
		}
	}
	if rawSQMap != nil {
		rawStorage, hasStorage := rawSQMap["storage"]
		if !hasStorage && hasResolved {
			interpolated = true
		}
		if hasStorage {
			if origStID, isStr := rawStorage.(string); isStr && hasUnescapedConfmapInterpolation(origStID) {
				interpolated = true
				resolvedStorageConf, stErr := resolveInlineConfmap("storage", origStID, lookupEnv)
				if stErr != nil {
					return true, fmt.Errorf("resolving collector exporter %q sending_queue.storage: %w", diagExporterID, stErr)
				}
				if resolvedStorageConf != nil {
					stVal = unwrapConfmapValueTracked(
						resolvedStorageConf.Get("storage"),
						"exporters."+diagExporterID+".sending_queue.storage",
						false,
						nil,
					)
				} else {
					stVal = nil
				}
				normStVal, normErr := normalizeNestedMapsToStringKeys(stVal)
				if normErr != nil {
					return true, normErr
				}
				stVal = normStVal
				hasResolved = true
				if resolvedSQMap, ok := resolvedSQNode.(map[string]any); ok && resolvedSQMap != nil {
					resolvedSQMap["storage"] = stVal
				}
			} else if !hasResolved {
				stVal = rawStorage
				hasResolved = true
			}
		}
	} else if hasResolved {
		interpolated = true
	}
	if !hasResolved || stVal == nil {
		return interpolated, nil
	}
	stStr, isStr := stVal.(string)
	if !isStr {
		if interpolated {
			return true, fmt.Errorf("collector exporter %q sending_queue.storage must be a string extension ID, got %s", diagExporterID, describeYAMLValueKind(stVal))
		}
		return false, fmt.Errorf("collector exporter %q sending_queue.storage must be a string extension ID, got %T", diagExporterID, stVal)
	}
	if strings.TrimSpace(stStr) == "" {
		return interpolated, fmt.Errorf("collector exporter %q sending_queue.storage must not be empty", diagExporterID)
	}
	var stID component.ID
	if idErr := stID.UnmarshalText([]byte(stStr)); idErr != nil {
		if interpolated {
			return true, fmt.Errorf("collector exporter %q sending_queue.storage is not a valid extension ID", diagExporterID)
		}
		return false, fmt.Errorf("collector exporter %q sending_queue.storage %q is not a valid extension ID: %w", diagExporterID, stStr, idErr)
	}
	return interpolated, nil
}

func extractSanitizedConfmapExporter(resolvedConf *confmap.Conf, confKey, diagPath string) (*confmap.Conf, any, collectorSQConfmapNullSizers) {
	if resolvedConf == nil {
		return nil, nil, collectorSQConfmapNullSizers{}
	}
	rawVal := resolvedConf.Get(confKey)
	if rawVal == nil {
		return nil, nil, collectorSQConfmapNullSizers{}
	}
	nilPaths := make(map[string]struct{})
	plainVal := unwrapConfmapValueTracked(rawVal, diagPath, true, nilPaths)
	nullSizers := extractSQNullSizers(nilPaths, diagPath+".")
	subConf, subErr := resolvedConf.Sub(confKey)
	if subErr != nil {
		return nil, plainVal, nullSizers
	}
	return subConf, plainVal, nullSizers
}

func resolveCollectorScalarWithConfmap(raw string, lookupEnv func(string) (string, bool)) (string, error) {
	resolvedConf, err := resolveInlineConfmap("value", raw, lookupEnv)
	if err != nil {
		return "", err
	}
	container := resolvedConf.Get("value")
	resolvedStr, ok := container.(string)
	if !ok {
		return "", fmt.Errorf("expected string, got %s", describeYAMLValueKind(container))
	}
	if strings.Contains(resolvedStr, "${") {
		preExpanded, preErr := expandBlockedPatternsPreservingEscapedDollars(raw, lookupEnv)
		if preErr != nil {
			return "", sanitizeCollectorConfmapError(preErr)
		}
		preStr, preOK := preEscapeElementAsString(preExpanded)
		if !preOK || hasUnclosedUnescapedConfmapInterpolation(preStr) {
			return "", errors.New("unclosed ${...} reference")
		}
	}
	return resolvedStr, nil
}

func resolveCollectorStringSliceWithConfmap(raw string, lookupEnv func(string) (string, bool)) ([]string, error) {
	resolvedConf, err := resolveInlineConfmap("exporters", raw, lookupEnv)
	if err != nil {
		return nil, err
	}
	container := resolvedConf.Get("exporters")
	if container == nil {
		return nil, nil
	}
	if resolvedStr, isStr := container.(string); isStr {
		if strings.Contains(resolvedStr, "${") {
			preExpanded, preErr := expandBlockedPatternsPreservingEscapedDollars(raw, lookupEnv)
			if preErr != nil {
				return nil, sanitizeCollectorConfmapError(preErr)
			}
			preStr, preOK := preEscapeElementAsString(preExpanded)
			if !preOK || hasUnclosedUnescapedConfmapInterpolation(preStr) {
				return nil, errors.New("unclosed ${...} reference")
			}
		}
		return nil, errors.New("expected YAML sequence of strings, got string")
	}
	list, err := extractYAMLStringSlice(container)
	if err != nil {
		return nil, err
	}
	for _, elem := range list {
		if !strings.Contains(elem, "${") {
			continue
		}
		preExpanded, preErr := expandBlockedPatternsPreservingEscapedDollars(raw, lookupEnv)
		if preErr != nil {
			return nil, sanitizeCollectorConfmapError(preErr)
		}
		preSeq, isSeq := preEscapeContainerAsValue(preExpanded).([]any)
		if !isSeq || len(preSeq) != len(list) {
			return nil, errors.New("unclosed ${...} reference")
		}
		for i, resolvedElem := range list {
			if !strings.Contains(resolvedElem, "${") {
				continue
			}
			preStr, ok := preEscapeElementAsString(preSeq[i])
			if !ok || hasUnclosedUnescapedConfmapInterpolation(preStr) {
				return nil, errors.New("unclosed ${...} reference")
			}
		}
		break
	}
	return list, nil
}

func resolveBlockedPatternsWithConfmap(
	inlineRoot any,
	exporterPath string,
	lookupEnv func(string) (string, bool),
) (any, []any, []string, error) {
	resolvedConf, err := resolveInlineConfmap("blocked_value_patterns", inlineRoot, lookupEnv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: %w", exporterPath, err)
	}

	container := resolvedConf.Get("blocked_value_patterns")
	if container == nil {
		return nil, nil, nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings, got null", exporterPath)
	}
	rawSeq, isSeq := container.([]any)
	if !isSeq {
		return container, nil, nil, nil
	}
	if len(rawSeq) == 0 {
		return container, rawSeq, []string{}, nil
	}

	var decoded struct {
		Patterns []string `mapstructure:"blocked_value_patterns"`
	}
	if err := resolvedConf.Unmarshal(&decoded); err != nil {
		if m := confmapDecodePatternIndexPattern.FindStringSubmatch(err.Error()); len(m) == 2 {
			if idx, pErr := strconv.Atoi(m[1]); pErr == nil && idx >= 0 && idx < len(rawSeq) {
				return nil, nil, nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: expected string, got %s", exporterPath, idx, describeYAMLValueKind(rawSeq[idx]))
			}
		}
		for i, elem := range rawSeq {
			switch elem.(type) {
			case string, []any, map[string]any, map[any]any:
			default:
				return nil, nil, nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: expected string, got %s", exporterPath, i, describeYAMLValueKind(elem))
			}
		}
		for i, elem := range rawSeq {
			if _, ok := elem.(string); !ok {
				return nil, nil, nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: expected string, got %s", exporterPath, i, describeYAMLValueKind(elem))
			}
		}
		return nil, nil, nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings", exporterPath)
	}
	if len(decoded.Patterns) != len(rawSeq) {
		return nil, nil, nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings", exporterPath)
	}
	return container, rawSeq, decoded.Patterns, nil
}

func resolveAndValidateCollectorBlockedValuePatterns(rawPatterns any, exporterPath string, lookupEnv func(string) (string, bool)) ([]string, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	var inlineRoot any
	switch v := rawPatterns.(type) {
	case nil:
		return nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings, got null", exporterPath)
	case string:
		inlineRoot = v
	case []string:
		seq := make([]any, len(v))
		for i, s := range v {
			seq[i] = s
		}
		inlineRoot = seq
	case []any:
		for i, elem := range v {
			if _, ok := elem.(string); !ok {
				return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: expected string, got %s", exporterPath, i, describeYAMLValueKind(elem))
			}
		}
		inlineRoot = slices.Clone(v)
	default:
		return nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings, got %s", exporterPath, describeYAMLValueKind(rawPatterns))
	}

	container, rawSeq, decodedPatterns, err := resolveBlockedPatternsWithConfmap(inlineRoot, exporterPath, lookupEnv)
	if err != nil {
		return nil, err
	}

	if rawSeq == nil {
		if containerStr, ok := container.(string); ok && strings.Contains(containerStr, "${") {
			preExpanded, preErr := expandBlockedPatternsPreservingEscapedDollars(inlineRoot, lookupEnv)
			if preErr != nil {
				return nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: unclosed collector config reference", exporterPath)
			}
			if preStr, preOK := preEscapeElementAsString(preExpanded); preOK && hasUnclosedUnescapedConfmapInterpolation(preStr) {
				return nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: unclosed collector config reference", exporterPath)
			}
		}
		return nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings, got %s", exporterPath, describeYAMLValueKind(container))
	}
	if len(rawSeq) == 0 {
		return []string{}, nil
	}

	var preSeq []any
	var preErr error
	hasCheckedUnclosed := false
	for _, p := range decodedPatterns {
		if strings.Contains(p, "${") {
			var preExpanded any
			preExpanded, preErr = expandBlockedPatternsPreservingEscapedDollars(inlineRoot, lookupEnv)
			if preErr == nil {
				var isSeq bool
				preSeq, isSeq = preEscapeContainerAsValue(preExpanded).([]any)
				if !isSeq {
					preErr = errors.New("expected YAML sequence")
				}
			}
			hasCheckedUnclosed = true
			break
		}
	}

	patterns := make([]string, 0, len(decodedPatterns))
	for i, resolvedElem := range decodedPatterns {
		if rawSeq[i] == nil && strings.TrimSpace(resolvedElem) == "" {
			return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: expected string, got null", exporterPath, i)
		}
		if hasCheckedUnclosed && strings.Contains(resolvedElem, "${") {
			if preErr != nil || i >= len(preSeq) {
				return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: unclosed collector config reference", exporterPath, i)
			}
			if preStr, ok := preEscapeElementAsString(preSeq[i]); !ok || hasUnclosedUnescapedConfmapInterpolation(preStr) {
				return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: unclosed collector config reference", exporterPath, i)
			}
		}
		if strings.TrimSpace(resolvedElem) == "" {
			return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: pattern must not be empty", exporterPath, i)
		}
		re, compErr := regexp.Compile(resolvedElem)
		if compErr != nil {
			return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: invalid regular expression", exporterPath, i)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: pattern matches empty strings", exporterPath, i)
		}
		patterns = append(patterns, resolvedElem)
	}
	if err := validateRedactedValuePatternCombination(patterns, exporterPath); err != nil {
		return nil, err
	}
	return patterns, nil
}

func resolveCollectorYAMLBoolWithLookup(raw any, fieldPath string, lookupEnv func(string) (string, bool)) (bool, error) {
	return resolveCollectorYAMLBoolWithLookupWithOptions(raw, fieldPath, lookupEnv, false)
}

func resolveCollectorYAMLBoolWithLookupWithOptions(raw any, fieldPath string, lookupEnv func(string) (string, bool), forceRedact bool) (bool, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	if raw == nil {
		return false, nil
	}
	switch v := raw.(type) {
	case bool:
		return v, nil
	case string:
		hasInterpolated := forceRedact || hasUnescapedConfmapInterpolation(v)
		if isSingleStandaloneConfmapExpr(v) {
			resolvedVal, resErr := resolveCollectorEnvYAMLValueWithOptions(v, fieldPath, lookupEnv, hasInterpolated)
			if resErr != nil {
				return false, resErr
			}
			var boolDst struct {
				Enabled bool `mapstructure:"enabled"`
			}
			if uErr := confmap.NewFromStringMap(map[string]any{"enabled": resolvedVal}).Unmarshal(&boolDst); uErr != nil {
				if hasInterpolated {
					return false, fmt.Errorf("parsing %s boolean: %w", fieldPath, strconv.ErrSyntax)
				}
				return false, fmt.Errorf("parsing %s boolean %v: %w", fieldPath, resolvedVal, uErr)
			}
			return boolDst.Enabled, nil
		}
		resolved, err := resolveCollectorEnvStringWithOptions(v, lookupEnv, hasInterpolated)
		if err != nil {
			return false, fmt.Errorf("resolving %s: %w", fieldPath, err)
		}
		if strings.TrimSpace(resolved) != resolved {
			if hasInterpolated {
				return false, fmt.Errorf("parsing %s boolean: %w", fieldPath, strconv.ErrSyntax)
			}
			return false, fmt.Errorf("parsing %s boolean %q: %w", fieldPath, resolved, strconv.ErrSyntax)
		}
		if resolved == "" {
			if hasInterpolated {
				return false, fmt.Errorf("parsing %s boolean: %w", fieldPath, strconv.ErrSyntax)
			}
			return false, fmt.Errorf("parsing %s boolean %q: %w", fieldPath, resolved, strconv.ErrSyntax)
		}
		parsed, err := strconv.ParseBool(resolved)
		if err != nil {
			if hasInterpolated {
				return false, fmt.Errorf("parsing %s boolean: %w", fieldPath, strconv.ErrSyntax)
			}
			return false, fmt.Errorf("parsing %s boolean %q: %w", fieldPath, resolved, err)
		}
		return parsed, nil
	default:
		return false, fmt.Errorf("%s must be a boolean, got %T", fieldPath, raw)
	}
}

func preserveResolvedCollectorStringPath(pathDesc string) bool {
	for _, suffix := range []string{
		".table",
		".project",
		".dataset",
		".location",
		".partition_granularity",
		".kms_key_name",
		".max_staleness",
		".log_name_attribute",
		".insert_id_attribute",
		".search_index.analyzer",
		".credentials.file",
		".credentials.json",
		".credentials.impersonate_service_account",
		".credentials.quota_project",
		".credentials.universe_domain",
		".credentials.sts_audience",
		".endpoint.url",
		".endpoint.admin_url",
		".endpoint.storage_url",
		".endpoint.tls.ca_file",
		".endpoint.tls.ca_pem",
		".endpoint.tls.cert_file",
		".endpoint.tls.cert_pem",
		".endpoint.tls.key_file",
		".endpoint.tls.key_pem",
		".endpoint.tls.min_version",
		".endpoint.tls.max_version",
		".endpoint.tls.server_name_override",
		".endpoint.tls.tpm.path",
		".endpoint.tls.tpm.auth",
		".endpoint.tls.tpm.owner_auth",
		".user_agent",
		".write.compression",
		".redaction.mask_replacement",
		".redaction.hmac_key",
		".redaction.hmac_key_id",
		".offload.bucket",
		".offload.prefix",
		".offload.authorizer",
		".path",
		".format",
		".compression",
		".group_by.resource_attribute",
		".directory_permissions",
	} {
		if pathDesc == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(pathDesc, suffix) {
			return true
		}
	}
	for _, elemSub := range []string{
		".credentials.impersonate_delegates[",
		".endpoint.tls.cipher_suites[",
		".endpoint.tls.curve_preferences[",
		".clustering[",
		".search_index.columns[",
		".sending_queue.batch.partition.metadata_keys[",
		".redaction.blocked_keys[",
		".redaction.blocked_key_patterns[",
		".redaction.blocked_value_patterns[",
		".redaction.pseudonymize_keys[",
		".output_paths[",
	} {
		if idx := strings.Index(pathDesc, elemSub); idx >= 0 && strings.HasSuffix(pathDesc, "]") {
			return true
		}
	}
	return strings.Contains(pathDesc, ".labels.")
}

func appendResolvedYAMLChildPath(parentPath, key string) string {
	if parentPath == "" {
		return key
	}
	if hasUnescapedConfmapInterpolation(key) {
		return parentPath + ".*"
	}
	return parentPath + "." + key
}

func resolveCollectorEnvYAMLValueWithOptions(raw any, pathDesc string, lookupEnv func(string) (string, bool), redactValues bool) (any, error) {
	return resolveCollectorEnvYAMLValueTracked(raw, pathDesc, lookupEnv, redactValues, nil)
}

func resolveCollectorEnvYAMLValueTracked(raw any, pathDesc string, lookupEnv func(string) (string, bool), redactValues bool, nilPaths map[string]struct{}) (any, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	switch v := raw.(type) {
	case map[string]any:
		if v == nil {
			return nil, nil
		}
		cloned := make(map[string]any, len(v))
		for _, k := range slices.Sorted(maps.Keys(v)) {
			val := v[k]
			childPath := appendResolvedYAMLChildPath(pathDesc, k)
			resolvedVal, err := resolveCollectorEnvYAMLValueTracked(val, childPath, lookupEnv, redactValues, nilPaths)
			if err != nil {
				return nil, err
			}
			cloned[k] = resolvedVal
		}
		return cloned, nil
	case map[any]any:
		if v == nil {
			return nil, nil
		}
		if err := rejectCollidingYAMLMapKeys(v, pathDesc, false); err != nil {
			return nil, err
		}
		entries, err := sortedAnyYAMLMapEntries(v)
		if err != nil {
			return nil, err
		}
		cloned := make(map[any]any, len(v))
		for _, item := range entries {
			childPath := appendResolvedYAMLChildPath(pathDesc, item.strKey)
			resolvedVal, err := resolveCollectorEnvYAMLValueTracked(item.val, childPath, lookupEnv, redactValues, nilPaths)
			if err != nil {
				return nil, err
			}
			cloned[item.rawKey] = resolvedVal
		}
		return cloned, nil
	case []any:
		if v == nil {
			return nil, nil
		}
		cloned := make([]any, len(v))
		for idx, val := range v {
			childPath := fmt.Sprintf("%s[%d]", pathDesc, idx)
			resolvedVal, err := resolveCollectorEnvYAMLValueTracked(val, childPath, lookupEnv, redactValues, nilPaths)
			if err != nil {
				return nil, err
			}
			cloned[idx] = resolvedVal
		}
		return cloned, nil
	case string:
		if !strings.Contains(v, "$") {
			return v, nil
		}
		resolved, err := resolveCollectorEnvStringWithOptions(v, lookupEnv, redactValues)
		if err != nil {
			return nil, fmt.Errorf("resolving %s: %w", pathDesc, err)
		}
		if preserveResolvedCollectorStringPath(pathDesc) {
			return resolved, nil
		}
		if isSingleStandaloneConfmapExpr(v) {
			resolvedConf, confErr := resolveInlineConfmap("value", v, lookupEnv)
			if confErr == nil {
				var unwrapped any
				if resolvedConf != nil {
					unwrapped = unwrapConfmapValueTracked(resolvedConf.Get("value"), pathDesc, true, nilPaths)
				}
				switch unwrapped.(type) {
				case map[string]any, map[any]any, []any:
					if err := rejectCollidingYAMLMapKeys(unwrapped, pathDesc, false); err != nil {
						return nil, err
					}
				}
				if unwrapped == nil && nilPaths != nil && pathDesc != "" {
					nilPaths[pathDesc] = struct{}{}
				}
				return unwrapped, nil
			}
			if strings.Contains(confErr.Error(), "multi-document YAML") ||
				strings.Contains(confErr.Error(), "ambiguous duplicate map keys") {
				return nil, fmt.Errorf("resolving %s: %w", pathDesc, confErr)
			}
			// Fall back to yaml.Unmarshal only when confmap YAML retrieval fails
			// (such as integer-keyed YAML maps) so whitespace-padded scalars that
			// confmap accepts directly retain exact collector semantics.
			var parsed any
			if yamlErr := yaml.Unmarshal([]byte(resolved), &parsed); yamlErr == nil {
				if err := rejectCollidingYAMLMapKeys(parsed, pathDesc, false); err != nil {
					return nil, err
				}
				if parsed == nil && nilPaths != nil && pathDesc != "" {
					nilPaths[pathDesc] = struct{}{}
				}
				return parsed, nil
			}
			return nil, fmt.Errorf("resolving %s: %w", pathDesc, confErr)
		}
		return resolved, nil
	default:
		return raw, nil
	}
}

func decodeCollectorCredentialsMap(
	exporterID, exporterPath string,
	resolvedCredMap map[string]any,
	dst *bigqueryexporter.CredentialsConfig,
	forceRedactKeys bool,
) error {
	keys := make([]string, 0, len(resolvedCredMap))
	for k := range resolvedCredMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		val := resolvedCredMap[k]
		if val == nil {
			continue
		}
		switch k {
		case "file", "json", "impersonate_service_account", "quota_project", "universe_domain", "sts_audience":
			if _, ok := val.(string); !ok {
				return fmt.Errorf("decoding collector exporter %q credentials config: %s.credentials.%s must be a string, got %T", exporterID, exporterPath, k, val)
			}
		case "impersonate_delegates":
			if _, err := extractYAMLStringSlice(val); err != nil {
				return fmt.Errorf("decoding collector exporter %q credentials config: %s.credentials.%s: %w", exporterID, exporterPath, k, err)
			}
		default:
			if forceRedactKeys {
				return fmt.Errorf("decoding collector exporter %q credentials config: unsupported key in %s.credentials", exporterID, exporterPath)
			}
			return fmt.Errorf("decoding collector exporter %q credentials config: unsupported key %q in %s.credentials", exporterID, k, exporterPath)
		}
	}
	if err := confmap.NewFromStringMap(resolvedCredMap).Unmarshal(dst); err != nil {
		return fmt.Errorf("decoding collector exporter %q credentials config: invalid %s.credentials configuration", exporterID, exporterPath)
	}
	return nil
}

func extractRawLiteralStringMap(raw any) (map[string]any, bool) {
	switch m := raw.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, v := range m {
			ks, ok := k.(string)
			if !ok || hasUnescapedConfmapInterpolation(ks) {
				continue
			}
			out[ks] = v
		}
		return out, true
	default:
		return nil, false
	}
}

func rawCollectorSubmapForceRedact(rawParent map[string]any, key string, parentForceRedact bool) (map[string]any, bool) {
	if parentForceRedact || rawParent == nil {
		return nil, true
	}
	rawVal, exists := rawParent[key]
	if !exists || rawVal == nil {
		return nil, true
	}
	if rawStr, isStr := rawVal.(string); isStr && hasUnescapedConfmapInterpolation(rawStr) {
		return nil, true
	}
	rawSub, isMap := extractRawLiteralStringMap(rawVal)
	if !isMap {
		return nil, true
	}
	return rawSub, false
}

func shouldRedactUnknownCollectorMapKey(rawMap map[string]any, key string, forceRedact bool) bool {
	if forceRedact || rawMap == nil || hasUnescapedConfmapInterpolation(key) {
		return true
	}
	_, exists := rawMap[key]
	return !exists
}

func decodeCollectorEndpointMap(
	exporterID, exporterPath string,
	rawEPMap, resolvedEPMap map[string]any,
	dst *bigqueryexporter.EndpointConfig,
	forceRedactKeys bool,
) error {
	keys := make([]string, 0, len(resolvedEPMap))
	for k := range resolvedEPMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	normalizedEP := make(map[string]any, len(resolvedEPMap))
	for _, k := range keys {
		val := resolvedEPMap[k]
		if val == nil {
			normalizedEP[k] = nil
			continue
		}
		switch k {
		case "url", "admin_url", "storage_url":
			if _, ok := val.(string); !ok {
				return fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.%s must be a string, got %T", exporterID, exporterPath, k, val)
			}
			normalizedEP[k] = val
		case "insecure", "without_authentication":
			if _, ok := val.(bool); !ok {
				return fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.%s must be a boolean, got %T", exporterID, exporterPath, k, val)
			}
			normalizedEP[k] = val
		case "tls":
			rawTLSMap, tlsForceRedact := rawCollectorSubmapForceRedact(rawEPMap, "tls", forceRedactKeys)
			normTLS, err := validateCollectorEndpointTLSMap(exporterID, exporterPath, rawTLSMap, val, tlsForceRedact)
			if err != nil {
				return err
			}
			normalizedEP[k] = normTLS
		default:
			if shouldRedactUnknownCollectorMapKey(rawEPMap, k, forceRedactKeys) {
				return fmt.Errorf("decoding collector exporter %q endpoint config: unsupported key in %s.endpoint", exporterID, exporterPath)
			}
			return fmt.Errorf("decoding collector exporter %q endpoint config: unsupported key %q in %s.endpoint", exporterID, k, exporterPath)
		}
	}
	if err := confmap.NewFromStringMap(normalizedEP).Unmarshal(dst); err != nil {
		return fmt.Errorf("decoding collector exporter %q endpoint config: invalid %s.endpoint configuration", exporterID, exporterPath)
	}
	return nil
}

func validateCollectorEndpointTLSMap(
	exporterID, exporterPath string,
	rawTLSMap map[string]any,
	raw any,
	forceRedactKeys bool,
) (map[string]any, error) {
	normRaw, err := normalizeNestedMapsToStringKeys(raw)
	if err != nil {
		return nil, fmt.Errorf("decoding collector exporter %q endpoint config: invalid %s.endpoint.tls configuration", exporterID, exporterPath)
	}
	tlsMap, ok := normRaw.(map[string]any)
	if !ok || tlsMap == nil {
		return nil, fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.tls must be a map, got %T", exporterID, exporterPath, raw)
	}
	keys := make([]string, 0, len(tlsMap))
	for k := range tlsMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make(map[string]any, len(tlsMap))
	for _, k := range keys {
		val := tlsMap[k]
		if val == nil {
			out[k] = nil
			continue
		}
		switch k {
		case "insecure", "insecure_skip_verify", "include_insecure_cipher_suites", "include_system_ca_certs_pool":
			if _, ok := val.(bool); !ok {
				return nil, fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.tls.%s must be a boolean, got %T", exporterID, exporterPath, k, val)
			}
			out[k] = val
		case "ca_file", "ca_pem", "cert_file", "cert_pem", "key_file", "key_pem", "min_version", "max_version", "server_name_override":
			if _, ok := val.(string); !ok {
				return nil, fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.tls.%s must be a string, got %T", exporterID, exporterPath, k, val)
			}
			out[k] = val
		case "cipher_suites", "curve_preferences":
			if _, isStr := val.(string); isStr {
				out[k] = val
				continue
			}
			if _, err := extractYAMLStringSlice(val); err != nil {
				return nil, fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.tls.%s: %w", exporterID, exporterPath, k, err)
			}
			out[k] = val
		case "reload_interval":
			switch val.(type) {
			case string, int, int64, uint64, float64, time.Duration:
				out[k] = val
			default:
				return nil, fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.tls.%s must be a duration, got %T", exporterID, exporterPath, k, val)
			}
		case "tpm":
			rawTPMMap, tpmForceRedact := rawCollectorSubmapForceRedact(rawTLSMap, "tpm", forceRedactKeys)
			tpmMap, tpmErr := validateCollectorEndpointTLSTPMMap(exporterID, exporterPath, rawTPMMap, val, tpmForceRedact)
			if tpmErr != nil {
				return nil, tpmErr
			}
			out[k] = tpmMap
		default:
			if shouldRedactUnknownCollectorMapKey(rawTLSMap, k, forceRedactKeys) {
				return nil, fmt.Errorf("decoding collector exporter %q endpoint config: unsupported key in %s.endpoint.tls", exporterID, exporterPath)
			}
			return nil, fmt.Errorf("decoding collector exporter %q endpoint config: unsupported key %q in %s.endpoint.tls", exporterID, k, exporterPath)
		}
	}
	return out, nil
}

func validateCollectorEndpointTLSTPMMap(
	exporterID, exporterPath string,
	rawTPMMap map[string]any,
	raw any,
	forceRedactKeys bool,
) (map[string]any, error) {
	tpmMap, ok := raw.(map[string]any)
	if !ok || tpmMap == nil {
		return nil, fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.tls.tpm must be a map, got %T", exporterID, exporterPath, raw)
	}
	keys := make([]string, 0, len(tpmMap))
	for k := range tpmMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make(map[string]any, len(tpmMap))
	for _, k := range keys {
		val := tpmMap[k]
		if val == nil {
			out[k] = nil
			continue
		}
		switch k {
		case "enabled":
			if _, ok := val.(bool); !ok {
				return nil, fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.tls.tpm.%s must be a boolean, got %T", exporterID, exporterPath, k, val)
			}
			out[k] = val
		case "path", "auth", "owner_auth":
			if _, ok := val.(string); !ok {
				return nil, fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.tls.tpm.%s must be a string, got %T", exporterID, exporterPath, k, val)
			}
			out[k] = val
		default:
			if shouldRedactUnknownCollectorMapKey(rawTPMMap, k, forceRedactKeys) {
				return nil, fmt.Errorf("decoding collector exporter %q endpoint config: unsupported key in %s.endpoint.tls.tpm", exporterID, exporterPath)
			}
			return nil, fmt.Errorf("decoding collector exporter %q endpoint config: unsupported key %q in %s.endpoint.tls.tpm", exporterID, k, exporterPath)
		}
	}
	return out, nil
}

func extractYAMLStringSlice(raw any) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case []string:
		out := make([]string, len(v))
		copy(out, v)
		return out, nil
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("expected string item in YAML sequence, got %T", item)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected YAML sequence of strings, got %T", raw)
	}
}

func parseComponentID(raw string) (component.ID, bool) {
	var parsed component.ID
	if err := parsed.UnmarshalText([]byte(raw)); err != nil {
		return component.ID{}, false
	}
	return parsed, true
}

func canonicalComponentID(raw string) (string, bool) {
	parsed, ok := parseComponentID(raw)
	if !ok {
		return "", false
	}
	return parsed.String(), true
}

func sameComponentID(a, b string) bool {
	if a == b {
		return true
	}
	pa, okA := parseComponentID(a)
	pb, okB := parseComponentID(b)
	return okA && okB && pa == pb
}

func isBigQueryComponentID(id string) bool {
	parsed, ok := parseComponentID(id)
	return ok && parsed.Type().String() == "bigquery"
}

// exporterRequiresNonEmptyConfig reports whether id is excluded from the
// allowlist of exporter types known to have valid empty default configs when a
// non-canonical exporters: key misses conf.Sub(id.String()) during collector
// unmarshaling.
//
// Custom distribution allowlist contract:
//   - Canonical unused keys (e.g. "custom/a": {}) pass non-canonical validation
//     and are pruned before launching otelcol-bq.
//   - Non-canonical keys of unfamiliar types (e.g. "custom /a": {}, "kafka /a": {})
//     are rejected fail-closed.
//   - Non-canonical keys of explicitly allowlisted empty-default types ("debug /a": {},
//     "nop /a": {}) are permitted and pruned.
//
// Bundled stock exporters with strict field validation ("file", plus "debug" when
// canonical) are validated before pruning.
func exporterRequiresNonEmptyConfig(id component.ID) bool {
	switch id.Type().String() {
	case "debug", "nop":
		return false
	default:
		return true
	}
}

type debugTelemetryLevel int32

const (
	debugLevelNone debugTelemetryLevel = iota - 1
	debugLevelBasic
	debugLevelNormal
	debugLevelDetailed
)

func (l debugTelemetryLevel) String() string {
	switch l {
	case debugLevelNone:
		return "None"
	case debugLevelBasic:
		return "Basic"
	case debugLevelNormal:
		return "Normal"
	case debugLevelDetailed:
		return "Detailed"
	default:
		return ""
	}
}

func (l debugTelemetryLevel) MarshalText() ([]byte, error) {
	return []byte(l.String()), nil
}

func (l *debugTelemetryLevel) UnmarshalText(text []byte) error {
	if l == nil {
		return errors.New("cannot unmarshal to a nil *debugTelemetryLevel")
	}
	str := strings.ToLower(string(text))
	switch str {
	case "none":
		*l = debugLevelNone
		return nil
	case "basic":
		*l = debugLevelBasic
		return nil
	case "normal":
		*l = debugLevelNormal
		return nil
	case "detailed":
		*l = debugLevelDetailed
		return nil
	default:
		return fmt.Errorf("unknown metrics level %q", str)
	}
}

type debugExporterConfig struct {
	Verbosity          debugTelemetryLevel `mapstructure:"verbosity,omitempty"`
	SamplingInitial    int                 `mapstructure:"sampling_initial"`
	SamplingThereafter int                 `mapstructure:"sampling_thereafter"`
	UseInternalLogger  bool                `mapstructure:"use_internal_logger"`
	OutputPaths        []string            `mapstructure:"output_paths"`
	SendingQueue       any                 `mapstructure:"sending_queue"`
}

func (c *debugExporterConfig) Validate() error {
	if c.Verbosity != debugLevelBasic && c.Verbosity != debugLevelNormal && c.Verbosity != debugLevelDetailed {
		return fmt.Errorf("verbosity level %q is not supported", c.Verbosity.String())
	}
	if c.UseInternalLogger && c.OutputPaths != nil {
		return errors.New("output_paths is not supported when use_internal_logger is true")
	}
	if !c.UseInternalLogger && c.OutputPaths != nil && len(c.OutputPaths) == 0 {
		return errors.New("output_paths must not be empty when use_internal_logger is false")
	}
	return nil
}

type fileExporterRotationConfig struct {
	MaxMegabytes int  `mapstructure:"max_megabytes"`
	MaxDays      int  `mapstructure:"max_days"`
	MaxBackups   int  `mapstructure:"max_backups"`
	LocalTime    bool `mapstructure:"localtime"`
}

type fileExporterGroupByConfig struct {
	Enabled           bool   `mapstructure:"enabled"`
	ResourceAttribute string `mapstructure:"resource_attribute"`
	MaxOpenFiles      int    `mapstructure:"max_open_files"`
}

type fileExporterCompressionParams struct {
	Level int `mapstructure:"level"`
}

type fileExporterConfig struct {
	Path                 string                        `mapstructure:"path"`
	Append               bool                          `mapstructure:"append"`
	Rotation             *fileExporterRotationConfig   `mapstructure:"rotation"`
	FormatType           string                        `mapstructure:"format"`
	Encoding             *component.ID                 `mapstructure:"encoding"`
	Compression          string                        `mapstructure:"compression"`
	CompressionParams    fileExporterCompressionParams `mapstructure:"compression_params"`
	FlushInterval        time.Duration                 `mapstructure:"flush_interval"`
	GroupBy              *fileExporterGroupByConfig    `mapstructure:"group_by"`
	CreateDirectory      bool                          `mapstructure:"create_directory"`
	DirectoryPermissions string                        `mapstructure:"directory_permissions"`
}

func (c *fileExporterConfig) Validate() error {
	if c.Path == "" {
		return errors.New("path must be non-empty")
	}
	if c.Append && c.Rotation != nil {
		return errors.New("append and rotation enabled at the same time is not supported")
	}
	if c.Rotation != nil && (c.Rotation.MaxMegabytes < 0 || c.Rotation.MaxDays < 0 || c.Rotation.MaxBackups < 0) {
		return errors.New("rotation max_megabytes, max_days and max_backups must not be negative")
	}
	if c.FormatType != "json" && c.FormatType != "proto" {
		return errors.New("format type is not supported")
	}
	if c.Compression != "" && c.Compression != "zstd" {
		return errors.New("compression is not supported")
	}
	if c.FlushInterval < 0 {
		return errors.New("flush_interval must be larger than zero")
	}
	if c.GroupBy != nil && c.GroupBy.Enabled {
		if strings.Count(c.Path, "*") != 1 {
			return errors.New("path must contain exactly one * when group_by is enabled")
		}
		if strings.HasPrefix(c.Path, "*") {
			return errors.New("path must not start with * when group_by is enabled")
		}
		if c.GroupBy.ResourceAttribute == "" {
			return errors.New("resource_attribute must not be empty when group_by is enabled")
		}
		if c.GroupBy.MaxOpenFiles <= 0 {
			return errors.New("max_open_files must be positive when group_by is enabled")
		}
	}
	if c.CreateDirectory {
		if c.DirectoryPermissions != "" {
			permissions, err := strconv.ParseInt(c.DirectoryPermissions, 8, 32)
			if err != nil {
				return errors.New("directory_permissions value must be a valid octal representation")
			}
			if permissions&int64(os.ModePerm) != permissions {
				return errors.New("directory_permissions contain invalid bits for file access")
			}
		}
	} else if c.DirectoryPermissions != "" {
		return errors.New("directory_permissions requires create_directory to be true")
	}
	return nil
}

func validateBundledInactiveExporterConfig(
	expID component.ID,
	diagKey string,
	rawExp any,
	bodyFromEnv bool,
	envConf *confmap.Conf,
	envNullSizers collectorSQConfmapNullSizers,
	lookupEnv func(string) (string, bool),
) error {
	typ := expID.Type().String()
	if typ != "debug" && typ != "file" {
		return nil
	}
	var (
		resolvedMap  map[string]any
		rawForScrub  any
		decodeConf   *confmap.Conf
		sqNullSizers = envNullSizers
	)
	if bodyFromEnv {
		if rawExp == nil {
			resolvedMap = map[string]any{}
		} else {
			normAny, err := normalizeNestedMapsToStringKeys(rawExp)
			if err != nil {
				return err
			}
			m, ok := normAny.(map[string]any)
			if !ok {
				return fmt.Errorf("collector exporter %q must be a YAML map or null", diagKey)
			}
			resolvedMap = m
		}
		rawForScrub = map[string]any{}
		decodeConf = envConf
		if decodeConf == nil {
			decodeConf = confmap.NewFromStringMap(resolvedMap)
		}
	} else {
		rawNode := rawExp
		if rawNode == nil {
			rawNode = map[string]any{}
		}
		nilPaths := make(map[string]struct{})
		resolvedAny, err := resolveCollectorEnvYAMLValueTracked(rawNode, "exporters."+diagKey, lookupEnv, true, nilPaths)
		if err != nil {
			return err
		}
		sqNullSizers = sqNullSizers.merge(extractSQNullSizers(nilPaths, "exporters."+diagKey+"."))
		normAny, err := normalizeNestedMapsToStringKeys(resolvedAny)
		if err != nil {
			return err
		}
		m, ok := normAny.(map[string]any)
		if !ok {
			return fmt.Errorf("collector exporter %q must be a YAML map or null", diagKey)
		}
		resolvedMap = m
		rawForScrub = rawNode
		decodeConf = confmap.NewFromStringMap(resolvedMap)
	}

	if err := rejectExporterBodyDelimiterKeysWithOptions(resolvedMap, diagKey, "exporters."+diagKey, []string{"exporters", diagKey}, true); err != nil {
		return err
	}

	switch typ {
	case "debug":
		dbgCfg := debugExporterConfig{
			Verbosity:          debugLevelBasic,
			SamplingInitial:    2,
			SamplingThereafter: 1,
			UseInternalLogger:  true,
		}
		if err := decodeConf.Unmarshal(&dbgCfg); err != nil {
			return fmt.Errorf("decoding collector exporter %q config: %w", diagKey, scrubInterpolatedErrorWithScopeAndForceLookup(nil, rawForScrub, resolvedMap, err, bodyFromEnv, lookupEnv))
		}
		if sqVal, hasSQ := resolvedMap["sending_queue"]; hasSQ && sqVal != nil {
			var rawSQNode any
			if rawMap, ok := rawForScrub.(map[string]any); ok && rawMap != nil {
				rawSQNode = rawMap["sending_queue"]
			}
			if _, stErr := normalizeSendingQueueStorageWithConfmap(rawSQNode, sqVal, diagKey, bodyFromEnv, lookupEnv); stErr != nil {
				return stErr
			}
			bqCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
			if !ok {
				return errors.New("unexpected exporter config type")
			}
			if err := confmap.NewFromStringMap(map[string]any{"sending_queue": sqVal}).Unmarshal(bqCfg); err != nil {
				return fmt.Errorf("decoding collector exporter %q config: %w", diagKey, scrubInterpolatedErrorWithScopeAndForceLookup(nil, rawForScrub, resolvedMap, err, bodyFromEnv, lookupEnv))
			}
			applyConfmapNullSizersToQueue(&bqCfg.QueueSettings, sqVal, sqNullSizers)
			if q := bqCfg.QueueSettings.Get(); q != nil {
				if err := confmap.Validate(q); err != nil {
					return fmt.Errorf("validating collector exporter %q sending_queue: %w", diagKey, scrubInterpolatedErrorWithScopeAndForceLookup([]string{"sending_queue"}, rawForScrub, resolvedMap, err, bodyFromEnv, lookupEnv))
				}
			}
		}
		if err := dbgCfg.Validate(); err != nil {
			return fmt.Errorf("validating collector exporter %q config: %w", diagKey, err)
		}
	case "file":
		fileCfg := fileExporterConfig{
			FormatType:    "json",
			FlushInterval: time.Second,
		}
		if gbVal, hasGB := resolvedMap["group_by"]; hasGB && gbVal != nil {
			fileCfg.GroupBy = &fileExporterGroupByConfig{
				ResourceAttribute: "fileexporter.path_segment",
				MaxOpenFiles:      100,
			}
		}
		if err := decodeConf.Unmarshal(&fileCfg); err != nil {
			return fmt.Errorf("decoding collector exporter %q config: %w", diagKey, scrubInterpolatedErrorWithScopeAndForceLookup(nil, rawForScrub, resolvedMap, err, bodyFromEnv, lookupEnv))
		}
		if err := fileCfg.Validate(); err != nil {
			return fmt.Errorf("validating collector exporter %q config: %w", diagKey, err)
		}
	}
	return nil
}

func escapeConfmapDollarsInYAMLValue(v any) any {
	switch tv := v.(type) {
	case string:
		return escapeCollectorConfmapDollars(tv)
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = escapeConfmapDollarsInYAMLValue(elem)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = escapeConfmapDollarsInYAMLValue(val)
		}
		return out
	default:
		return v
	}
}

func isOTLPComponentID(id string) bool {
	return id == "otlp" || strings.HasPrefix(id, "otlp/")
}

func isHealthCheckComponentID(id string) bool {
	return id == "health_check" || strings.HasPrefix(id, "health_check/")
}

func isFileStorageComponentID(id string) bool {
	return id == "file_storage" || strings.HasPrefix(id, "file_storage/")
}

func sanitizeExtensionDirName(id string) string {
	if id == "" {
		return "_empty"
	}
	var b strings.Builder
	b.Grow(len(id) * 2)
	for i := 0; i < len(id); i++ {
		c := id[i]
		// Percent-encode uppercase ASCII as well so distinct extension IDs like
		// file_storage/A and file_storage/a never share a directory on
		// case-insensitive filesystems.
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else {
			_, _ = fmt.Fprintf(&b, "_%02x", c)
		}
	}
	return b.String()
}

type collectorWriteInterpMask struct {
	streamPoolSize      bool
	connectionPoolSize  bool
	maxInflightRequests bool
	maxRequestBytes     bool
	compression         bool
}

func inspectCollectorWriteInterpMaskWithForce(rawWrite map[string]any, forceAll bool) collectorWriteInterpMask {
	if forceAll {
		return collectorWriteInterpMask{
			streamPoolSize:      true,
			connectionPoolSize:  true,
			maxInflightRequests: true,
			maxRequestBytes:     true,
			compression:         true,
		}
	}
	return inspectCollectorWriteInterpMask(rawWrite)
}

func inspectCollectorWriteInterpMask(rawWrite map[string]any) collectorWriteInterpMask {
	var mask collectorWriteInterpMask
	if rawWrite == nil {
		return mask
	}
	hasEnvRef := func(key string) bool {
		s, ok := rawWrite[key].(string)
		return ok && hasUnescapedConfmapInterpolation(s)
	}
	mask.streamPoolSize = hasEnvRef("stream_pool_size")
	mask.connectionPoolSize = hasEnvRef("connection_pool_size")
	mask.maxInflightRequests = hasEnvRef("max_inflight_requests")
	mask.maxRequestBytes = hasEnvRef("max_request_bytes")
	mask.compression = hasEnvRef("compression")
	return mask
}

type interpolatedFieldRedaction struct {
	parts        []string
	fieldPath    string
	leafKey      string
	replacements []string
	isMapKey     bool
}

type invalidKeyACNode struct {
	termSegs int
	fail     *invalidKeyACNode
	dictFail *invalidKeyACNode
	children map[string]*invalidKeyACNode
}

type newlineInvalidKeyEntry struct {
	lines []string
}

type interpolatedInvalidKeyGroup struct {
	parts                []string
	keySet               map[string]struct{}
	multiAC              *invalidKeyACNode
	maxCommaSpan         int
	newlineEntries       []newlineInvalidKeyEntry
	bridgeNewlineEntries []newlineInvalidKeyEntry
	maxKeyNewlines       int
}

var bigQueryConfigTopLevelSections = map[string]struct{}{
	"auto_create":      {},
	"credentials":      {},
	"dataset":          {},
	"endpoint":         {},
	"kms_key_name":     {},
	"labels":           {},
	"limits":           {},
	"location":         {},
	"logs":             {},
	"metrics":          {},
	"offload":          {},
	"project":          {},
	"quarantine":       {},
	"redaction":        {},
	"retry_on_failure": {},
	"routing":          {},
	"sending_queue":    {},
	"timeout":          {},
	"traces":           {},
	"user_agent":       {},
	"write":            {},
}

func newPairAdder(pairs *[]string, seen map[string]struct{}) func(string, string) {
	return func(target, replacement string) {
		if target == "" {
			return
		}
		if _, dup := seen[target]; dup {
			return
		}
		seen[target] = struct{}{}
		*pairs = append(*pairs, target, replacement)
	}
}

func appendNumericErrorRedactions(formatted, rawTrimmed string, addPair func(string, string)) {
	for _, tok := range []string{formatted, rawTrimmed} {
		if tok == "" {
			continue
		}
		addPair("("+tok+")", "([REDACTED])")
		addPair("got "+tok, "got [REDACTED]")
		addPair("found "+tok, "found [REDACTED]")
		addPair("'"+tok+"'", "'[REDACTED]'")
	}
}

func appendFloatNumericRedactions(f float64, formatted, rawTrimmed string, addPair func(string, string)) {
	appendNumericErrorRedactions(formatted, rawTrimmed, addPair)
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return
	}
	trunc := math.Trunc(f)
	// float64(math.MaxInt64) rounds up to 2^63, which overflows int64 on conversion.
	const minInt64Float = -0x1p63
	const maxInt64FloatExclusive = 0x1p63
	if trunc >= minInt64Float && trunc < maxInt64FloatExclusive {
		appendNumericErrorRedactions(strconv.FormatInt(int64(trunc), 10), "", addPair)
	}
}

func appendFormattedScalarTokens(s string, addPair func(string, string)) {
	if s == "" {
		return
	}
	addPair(strconv.Quote(s), "[REDACTED]")
	addPair("'"+s+"'", "'[REDACTED]'")
	addPair("("+s+")", "([REDACTED])")
	addPair("got "+s, "got [REDACTED]")
	addPair("found "+s, "found [REDACTED]")
}

func appendResolvedScalarRedactions(resolvedNode any, addPair func(string, string)) {
	switch rv := resolvedNode.(type) {
	case nil:
		appendFormattedScalarTokens("<nil>", addPair)
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(rv)) {
			appendResolvedScalarRedactions(rv[k], addPair)
		}
	case map[any]any:
		items, _ := sortedAnyYAMLMapEntries(rv)
		for _, item := range items {
			appendResolvedScalarRedactions(item.val, addPair)
		}
	case []any:
		for _, elem := range rv {
			appendResolvedScalarRedactions(elem, addPair)
		}
	case []string:
		for _, elem := range rv {
			appendResolvedScalarRedactions(elem, addPair)
		}
	case string:
		addQuotedForms := func(tok string) {
			if tok == "" {
				return
			}
			addPair(strconv.Quote(tok), "[REDACTED]")
			addPair("'"+tok+"'", "'[REDACTED]'")
			if strings.ContainsAny(tok, "\r\n") {
				// Go's time.ParseDuration quotes strings with raw newlines/CRs rather
				// than backslash escapes, so register raw-quoted tokens for multiline scrubbing.
				addPair(`"`+tok+`"`, "[REDACTED]")
			}
		}
		addStringVariants := func(s string) {
			addQuotedForms(s)
			if trimmedTok := strings.TrimSpace(s); trimmedTok != "" && trimmedTok != s {
				addQuotedForms(trimmedTok)
			}
			if lowerTok := strings.ToLower(s); lowerTok != s {
				addQuotedForms(lowerTok)
				if trimmedLower := strings.TrimSpace(lowerTok); trimmedLower != "" && trimmedLower != lowerTok {
					addQuotedForms(trimmedLower)
				}
			}
		}
		addStringVariants(rv)
		if beforeSlash, afterSlash, hasSlash := strings.Cut(rv, "/"); hasSlash {
			// Register component.ID UnmarshalText type/name segments (e.g.
			// "'encoding' in \"route alpha\" id: invalid character(s) in name \"route alpha\"").
			addStringVariants(beforeSlash)
			addStringVariants(afterSlash)
		}
		trimmed := strings.TrimSpace(rv)
		if trimmed == "" {
			return
		}
		if d, err := time.ParseDuration(trimmed); err == nil {
			ds := d.String()
			addPair("("+ds+")", "([REDACTED])")
			addPair("got "+ds, "got [REDACTED]")
			addPair("found "+ds, "found [REDACTED]")
			appendNumericErrorRedactions(strconv.FormatInt(int64(d), 10), "", addPair)
		}
		if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
			appendNumericErrorRedactions(strconv.FormatInt(n, 10), trimmed, addPair)
		} else if u, err := strconv.ParseUint(trimmed, 10, 64); err == nil {
			appendNumericErrorRedactions(strconv.FormatUint(u, 10), trimmed, addPair)
		} else if f, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			appendFloatNumericRedactions(f, strconv.FormatFloat(f, 'g', -1, 64), trimmed, addPair)
		}
	case int, int32, int64, uint, uint32, uint64:
		appendNumericErrorRedactions(fmt.Sprint(rv), "", addPair)
	case float32:
		appendFloatNumericRedactions(float64(rv), fmt.Sprint(rv), "", addPair)
	case float64:
		appendFloatNumericRedactions(rv, fmt.Sprint(rv), "", addPair)
	case bool:
		addPair("("+strconv.FormatBool(rv)+")", "([REDACTED])")
	case time.Time:
		appendFormattedScalarTokens(rv.String(), addPair)
	default:
		appendFormattedScalarTokens(fmt.Sprint(rv), addPair)
	}
}

func normalizeSliceAny(v any) ([]any, bool) {
	switch s := v.(type) {
	case []any:
		return s, true
	case []string:
		out := make([]any, len(s))
		for i, item := range s {
			out[i] = item
		}
		return out, true
	default:
		return nil, false
	}
}

type yamlAnyKeyEntry struct {
	rawKey  any
	strKey  string
	typeStr string
	val     any
}

func sortedAnyYAMLMapEntries(m map[any]any) ([]yamlAnyKeyEntry, error) {
	items := make([]yamlAnyKeyEntry, 0, len(m))
	for k, val := range m {
		items = append(items, yamlAnyKeyEntry{
			rawKey:  k,
			strKey:  fmt.Sprint(k),
			typeStr: fmt.Sprintf("%T", k),
			val:     val,
		})
	}
	slices.SortFunc(items, func(a, b yamlAnyKeyEntry) int {
		if c := strings.Compare(a.strKey, b.strKey); c != 0 {
			return c
		}
		if c := strings.Compare(a.typeStr, b.typeStr); c != 0 {
			return c
		}
		return strings.Compare(fmt.Sprintf("%v", a.val), fmt.Sprintf("%v", b.val))
	})
	return items, nil
}

// rejectCollidingYAMLMapKeys walks v deterministically and fails closed if any
// map[any]any contains distinct keys whose string representations collide (for
// example int(1) and float64(1.0), or multiple NaN keys). Errors are value-free.
func rejectCollidingYAMLMapKeys(v any, pathDesc string, includeChildPaths bool) error {
	switch tv := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(tv)) {
			childPath := pathDesc
			if includeChildPaths && !hasUnescapedConfmapInterpolation(k) {
				if childPath == "" {
					childPath = k
				} else {
					childPath += "." + k
				}
			}
			if err := rejectCollidingYAMLMapKeys(tv[k], childPath, includeChildPaths); err != nil {
				return err
			}
		}
	case map[any]any:
		items, _ := sortedAnyYAMLMapEntries(tv)
		seen := make(map[string]struct{}, len(items))
		for _, item := range items {
			if _, dup := seen[item.strKey]; dup {
				if pathDesc != "" && pathDesc != "collector YAML config" {
					return fmt.Errorf("collector config at %s contains ambiguous duplicate map keys", pathDesc)
				}
				return errors.New("collector YAML config contains ambiguous duplicate map keys")
			}
			seen[item.strKey] = struct{}{}
		}
		for _, item := range items {
			childPath := pathDesc
			if includeChildPaths && !hasUnescapedConfmapInterpolation(item.strKey) {
				if childPath == "" {
					childPath = item.strKey
				} else {
					childPath += "." + item.strKey
				}
			}
			if err := rejectCollidingYAMLMapKeys(item.val, childPath, includeChildPaths); err != nil {
				return err
			}
		}
	case []any:
		for idx, elem := range tv {
			childPath := pathDesc
			if includeChildPaths {
				childPath = fmt.Sprintf("%s[%d]", pathDesc, idx)
			}
			if err := rejectCollidingYAMLMapKeys(elem, childPath, includeChildPaths); err != nil {
				return err
			}
		}
	}
	return nil
}

func normalizeMapStringAny(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, val := range m {
			strKey := fmt.Sprint(k)
			if _, dup := out[strKey]; dup {
				// Never silently collapse colliding non-string YAML keys.
				return nil, false
			}
			out[strKey] = val
		}
		return out, true
	default:
		return nil, false
	}
}

func containsInterpolation(node any) bool {
	if node == nil {
		return false
	}
	if s, ok := node.(string); ok {
		return hasUnescapedConfmapInterpolation(s)
	}
	if sl, ok := normalizeSliceAny(node); ok {
		return slices.ContainsFunc(sl, containsInterpolation)
	}
	switch mp := node.(type) {
	case map[string]any:
		for k, v := range mp {
			if hasUnescapedConfmapInterpolation(k) || containsInterpolation(v) {
				return true
			}
		}
	case map[any]any:
		for k, v := range mp {
			if hasUnescapedConfmapInterpolation(fmt.Sprint(k)) || containsInterpolation(v) {
				return true
			}
		}
	}
	return false
}

func addInterpolatedEntry(pathParts []string, entries *[]interpolatedFieldRedaction, isMapKey bool, collect func(func(string, string))) {
	var pairs []string
	if collect != nil {
		seen := make(map[string]struct{})
		collect(newPairAdder(&pairs, seen))
	}
	if len(pairs) == 0 {
		return
	}
	var parts []string
	var fieldPath, leafKey string
	if len(pathParts) > 0 {
		parts = slices.Clone(pathParts)
		fieldPath = strings.Join(parts, ".")
		leafKey = parts[len(parts)-1]
	}
	*entries = append(*entries, interpolatedFieldRedaction{
		parts:        parts,
		fieldPath:    fieldPath,
		leafKey:      leafKey,
		replacements: pairs,
		isMapKey:     isMapKey,
	})
}

func appendMapKeySegments(key string, dst []string) []string {
	dst = append(dst, key)
	if strings.Contains(key, "::") {
		for _, seg := range appendNonEmptyConfmapSegments(nil, key) {
			if seg != "" && seg != key {
				dst = append(dst, seg)
			}
		}
	}
	return dst
}

func appendMapKeyBracketEntry(pathParts []string, mapKey string, entries *[]interpolatedFieldRedaction) {
	if mapKey == "" {
		return
	}
	parentPath := strings.Join(pathParts, ".")
	childParts := append(slices.Clone(pathParts), mapKey)
	keyForms := appendMapKeySegments(mapKey, nil)
	addInterpolatedEntry(childParts, entries, true, func(addPair func(string, string)) {
		for _, ik := range keyForms {
			if parentPath != "" {
				addPair(parentPath+"["+ik+"]", parentPath+"[[REDACTED]]")
			}
			addPair("["+ik+"]", "[[REDACTED]]")
			addPair(strconv.Quote(ik), "[REDACTED]")
			addPair("'"+ik+"'", "'[REDACTED]'")
		}
	})
}

func buildInvalidKeyACFailLinks(root *invalidKeyACNode) {
	if root == nil || len(root.children) == 0 {
		return
	}
	queue := make([]*invalidKeyACNode, 0, len(root.children))
	for _, seg := range slices.Sorted(maps.Keys(root.children)) {
		child := root.children[seg]
		child.fail = root
		queue = append(queue, child)
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for _, seg := range slices.Sorted(maps.Keys(u.children)) {
			v := u.children[seg]
			f := u.fail
			for f != nil && f.children[seg] == nil {
				f = f.fail
			}
			if f == nil {
				v.fail = root
			} else {
				v.fail = f.children[seg]
			}
			if v.fail.termSegs > 0 {
				v.dictFail = v.fail
			} else {
				v.dictFail = v.fail.dictFail
			}
			queue = append(queue, v)
		}
	}
}

func appendInvalidKeyGroup(pathParts []string, keys []string, groups *[]interpolatedInvalidKeyGroup) {
	appendInvalidKeyGroupWithBridgeKeys(pathParts, keys, nil, groups)
}

func appendInvalidKeyGroupWithBridgeKeys(pathParts []string, keys, bridgeKeys []string, groups *[]interpolatedInvalidKeyGroup) {
	if len(keys) == 0 {
		return
	}
	keySet := make(map[string]struct{}, len(keys))
	var multiAC *invalidKeyACNode
	maxCommaSpan := 1
	var newlineKeys []string
	maxKeyNewlines := 0
	for _, k := range keys {
		if k == "" {
			continue
		}
		if _, dup := keySet[k]; dup {
			continue
		}
		keySet[k] = struct{}{}
		if strings.Contains(k, ", ") {
			segCount := strings.Count(k, ", ") + 1
			maxCommaSpan = max(maxCommaSpan, segCount)
			if multiAC == nil {
				multiAC = &invalidKeyACNode{}
			}
			node := multiAC
			for seg := range strings.SplitSeq(k, ", ") {
				if node.children == nil {
					node.children = make(map[string]*invalidKeyACNode)
				}
				child := node.children[seg]
				if child == nil {
					child = &invalidKeyACNode{}
					node.children[seg] = child
				}
				node = child
			}
			node.termSegs = segCount
		}
		if strings.ContainsRune(k, '\n') {
			newlineKeys = append(newlineKeys, k)
			maxKeyNewlines = max(maxKeyNewlines, strings.Count(k, "\n"))
		}
	}
	if len(keySet) == 0 {
		return
	}
	var bridgeNewlineKeys []string
	var bridgeSeen map[string]struct{}
	for _, bk := range bridgeKeys {
		if bk == "" || !strings.ContainsRune(bk, '\n') {
			continue
		}
		if _, isSecret := keySet[bk]; isSecret {
			continue
		}
		if bridgeSeen == nil {
			bridgeSeen = make(map[string]struct{})
		}
		if _, dup := bridgeSeen[bk]; dup {
			continue
		}
		bridgeSeen[bk] = struct{}{}
		bridgeNewlineKeys = append(bridgeNewlineKeys, bk)
		maxKeyNewlines = max(maxKeyNewlines, strings.Count(bk, "\n"))
	}
	buildInvalidKeyACFailLinks(multiAC)
	newlineEntries := make([]newlineInvalidKeyEntry, len(newlineKeys))
	for i, nk := range newlineKeys {
		newlineEntries[i] = newlineInvalidKeyEntry{lines: strings.Split(nk, "\n")}
	}
	bridgeNewlineEntries := make([]newlineInvalidKeyEntry, len(bridgeNewlineKeys))
	for i, bk := range bridgeNewlineKeys {
		bridgeNewlineEntries[i] = newlineInvalidKeyEntry{lines: strings.Split(bk, "\n")}
	}
	*groups = append(*groups, interpolatedInvalidKeyGroup{
		parts:                slices.Clone(pathParts),
		keySet:               keySet,
		multiAC:              multiAC,
		maxCommaSpan:         maxCommaSpan,
		newlineEntries:       newlineEntries,
		bridgeNewlineEntries: bridgeNewlineEntries,
		maxKeyNewlines:       maxKeyNewlines,
	})
}

func normalizeNestedMapsToStringKeys(v any) (any, error) {
	switch tv := v.(type) {
	case map[string]any:
		if tv == nil {
			return nil, nil
		}
		out := make(map[string]any, len(tv))
		for _, k := range slices.Sorted(maps.Keys(tv)) {
			normVal, err := normalizeNestedMapsToStringKeys(tv[k])
			if err != nil {
				return nil, err
			}
			out[k] = normVal
		}
		return out, nil
	case map[any]any:
		if tv == nil {
			return nil, nil
		}
		items, _ := sortedAnyYAMLMapEntries(tv)
		out := make(map[string]any, len(items))
		for _, item := range items {
			if _, dup := out[item.strKey]; dup {
				return nil, errors.New("collector config contains ambiguous duplicate map keys")
			}
			normVal, err := normalizeNestedMapsToStringKeys(item.val)
			if err != nil {
				return nil, err
			}
			out[item.strKey] = normVal
		}
		return out, nil
	case []any:
		if tv == nil {
			return nil, nil
		}
		out := make([]any, len(tv))
		for i, elem := range tv {
			normElem, err := normalizeNestedMapsToStringKeys(elem)
			if err != nil {
				return nil, err
			}
			out[i] = normElem
		}
		return out, nil
	default:
		return v, nil
	}
}

func collectOrderedYAMLMapBuckets(node any) (keys []string, buckets map[string][]any, ok bool) {
	switch m := node.(type) {
	case map[string]any:
		keys = slices.Sorted(maps.Keys(m))
		buckets = make(map[string][]any, len(m))
		for _, k := range keys {
			buckets[k] = []any{m[k]}
		}
		return keys, buckets, true
	case map[any]any:
		items, _ := sortedAnyYAMLMapEntries(m)
		buckets = make(map[string][]any, len(items))
		for _, item := range items {
			if _, exists := buckets[item.strKey]; !exists {
				keys = append(keys, item.strKey)
			}
			buckets[item.strKey] = append(buckets[item.strKey], item.val)
		}
		return keys, buckets, true
	default:
		return nil, nil, false
	}
}

func appendFormattedContainerRedactions(resolvedNode any, addPair func(string, string)) {
	if resolvedNode == nil {
		return
	}
	cands := []any{resolvedNode}
	if norm, err := normalizeNestedMapsToStringKeys(resolvedNode); err == nil {
		cands = append(cands, norm)
	}
	for _, cand := range cands {
		formatted := fmt.Sprint(cand)
		if formatted == "" {
			continue
		}
		addPair(strconv.Quote(formatted), "[REDACTED]")
		addPair("'"+formatted+"'", "'[REDACTED]'")
	}
}

func isCSVStringToSlicePath(pathParts []string) bool {
	if len(pathParts) == 0 {
		return false
	}
	if slices.Contains(pathParts[:len(pathParts)-1], "labels") {
		return false
	}
	leaf := pathParts[len(pathParts)-1]
	parent := ""
	if len(pathParts) >= 2 {
		parent = pathParts[len(pathParts)-2]
	}
	switch leaf {
	case "clustering":
		return parent == "traces" || parent == "logs" || parent == "metrics"
	case "columns":
		return parent == "search_index"
	case "impersonate_delegates":
		return parent == "credentials"
	case "cipher_suites", "curve_preferences":
		return parent == "tls"
	case "blocked_keys", "blocked_key_patterns", "blocked_value_patterns", "pseudonymize_keys":
		return parent == "redaction"
	case "metadata_keys":
		return parent == "partition"
	case "output_paths":
		return true
	default:
		return false
	}
}

func appendSliceStringElemRedactions(s string, addPair func(string, string)) {
	if s == "" {
		return
	}
	addQuotedForms := func(tok string) {
		if tok == "" {
			return
		}
		addPair(strconv.Quote(tok), "[REDACTED]")
		addPair("'"+tok+"'", "'[REDACTED]'")
		if strings.ContainsAny(tok, "\r\n") {
			addPair(`"`+tok+`"`, "[REDACTED]")
		}
	}
	addVariants := func(val string) {
		addQuotedForms(val)
		if trimmedTok := strings.TrimSpace(val); trimmedTok != "" && trimmedTok != val {
			addQuotedForms(trimmedTok)
		}
		if lowerTok := strings.ToLower(val); lowerTok != val {
			addQuotedForms(lowerTok)
			if trimmedLower := strings.TrimSpace(lowerTok); trimmedLower != "" && trimmedLower != lowerTok {
				addQuotedForms(trimmedLower)
			}
		}
	}
	addVariants(s)
	if beforeSlash, afterSlash, hasSlash := strings.Cut(s, "/"); hasSlash {
		addVariants(beforeSlash)
		addVariants(afterSlash)
	}
}

func parseConfmapTemplateParts(raw string) (lits, exprs []string, ok bool) {
	var curLit strings.Builder
	for i := 0; i < len(raw); {
		if raw[i] != '$' {
			curLit.WriteByte(raw[i])
			i++
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '$' {
			curLit.WriteByte('$')
			i += 2
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '{' {
			closeIdx := findMatchingConfmapCloseBrace(raw, i+2)
			if closeIdx < 0 {
				return nil, nil, false
			}
			lits = append(lits, curLit.String())
			curLit.Reset()
			exprs = append(exprs, raw[i:closeIdx+1])
			i = closeIdx + 1
			continue
		}
		curLit.WriteByte('$')
		i++
	}
	lits = append(lits, curLit.String())
	return lits, exprs, true
}

func computeEnvTaintedBytes(rawStr, resolvedStr string, forceAll bool, lookupEnv func(string) (string, bool)) []bool {
	tainted := make([]bool, len(resolvedStr))
	if len(tainted) == 0 {
		return tainted
	}
	fillRange := func(start, end int) {
		for i := max(0, start); i < min(len(tainted), end); i++ {
			tainted[i] = true
		}
	}
	if forceAll {
		fillRange(0, len(tainted))
		return tainted
	}
	lits, exprs, ok := parseConfmapTemplateParts(rawStr)
	if !ok || len(exprs) == 0 {
		if hasUnescapedConfmapInterpolation(rawStr) {
			fillRange(0, len(tainted))
		}
		return tainted
	}
	if lookupEnv != nil {
		pos := 0
		matched := strings.HasPrefix(resolvedStr, lits[0])
		if matched {
			pos = len(lits[0])
			for j, expr := range exprs {
				expVal, err := resolveCollectorEnvStringWithOptions(expr, lookupEnv, true)
				if err != nil || !strings.HasPrefix(resolvedStr[pos:], expVal) ||
					!strings.HasPrefix(resolvedStr[pos+len(expVal):], lits[j+1]) {
					matched = false
					break
				}
				fillRange(pos, pos+len(expVal))
				pos += len(expVal) + len(lits[j+1])
			}
		}
		if matched && pos == len(resolvedStr) {
			return tainted
		}
		clear(tainted)
	}
	if len(exprs) == 1 &&
		strings.HasPrefix(resolvedStr, lits[0]) &&
		strings.HasSuffix(resolvedStr, lits[1]) &&
		len(lits[0])+len(lits[1]) <= len(resolvedStr) {
		fillRange(len(lits[0]), len(resolvedStr)-len(lits[1]))
		return tainted
	}
	startBound := 0
	if strings.HasPrefix(resolvedStr, lits[0]) {
		startBound = len(lits[0])
	}
	endBound := len(resolvedStr)
	if lastLit := lits[len(lits)-1]; lastLit != "" && len(resolvedStr)-startBound >= len(lastLit) && strings.HasSuffix(resolvedStr, lastLit) {
		endBound = len(resolvedStr) - len(lastLit)
	}
	if len(exprs) >= 2 && startBound <= endBound {
		pos := startBound
		var midAnchors [][2]int
		anchorsOK := true
		for j := 1; j < len(lits)-1; j++ {
			mid := lits[j]
			if mid == "" {
				continue
			}
			idx := strings.Index(resolvedStr[pos:endBound], mid)
			if idx < 0 {
				anchorsOK = false
				break
			}
			absIdx := pos + idx
			// Require uniqueness in the remaining window so env content cannot spoof a literal anchor.
			if strings.Contains(resolvedStr[absIdx+1:endBound], mid) {
				anchorsOK = false
				break
			}
			midAnchors = append(midAnchors, [2]int{absIdx, absIdx + len(mid)})
			pos = absIdx + len(mid)
		}
		if anchorsOK {
			cur := startBound
			for _, a := range midAnchors {
				fillRange(cur, a[0])
				cur = a[1]
			}
			fillRange(cur, endBound)
			return tainted
		}
	}
	fillRange(startBound, endBound)
	return tainted
}

func maskTaintedStringRuns(resolvedStr string, tainted []bool) string {
	var b strings.Builder
	b.Grow(len(resolvedStr))
	for i := 0; i < len(resolvedStr); {
		if i < len(tainted) && tainted[i] {
			b.WriteString("[REDACTED]")
			for i < len(resolvedStr) && i < len(tainted) && tainted[i] {
				i++
			}
			continue
		}
		start := i
		for i < len(resolvedStr) && (i >= len(tainted) || !tainted[i]) {
			i++
		}
		b.WriteString(resolvedStr[start:i])
	}
	return b.String()
}

func splitCSVElementsWithEnvMask(rawStr, resolvedStr string, forceAll bool, lookupEnv func(string) (string, bool)) (cols []string, envMask []bool, envMaskedStr string) {
	tainted := computeEnvTaintedBytes(rawStr, resolvedStr, forceAll, lookupEnv)
	envMaskedStr = maskTaintedStringRuns(resolvedStr, tainted)
	pos := 0
	for {
		rel := strings.IndexByte(resolvedStr[pos:], ',')
		var end int
		if rel < 0 {
			end = len(resolvedStr)
		} else {
			end = pos + rel
		}
		cols = append(cols, resolvedStr[pos:end])
		isEnv := false
		for bi := pos; bi < end && bi < len(tainted); bi++ {
			if tainted[bi] {
				isEnv = true
				break
			}
		}
		envMask = append(envMask, isEnv)
		if rel < 0 {
			break
		}
		pos = end + 1
	}
	return cols, envMask, envMaskedStr
}

func appendCSVStringToSliceRedactions(raw string, addPair func(string, string)) {
	cols := strings.Split(raw, ",")
	envMask := make([]bool, len(cols))
	for i := range envMask {
		envMask[i] = true
	}
	appendCSVStringToSliceRedactionsMasked(cols, envMask, addPair)
}

func appendCSVStringToSliceRedactionsMasked(cols []string, envMask []bool, addPair func(string, string)) {
	if len(cols) == 0 {
		return
	}
	hasEnv := false
	allEnv := true
	for i := range cols {
		if i < len(envMask) && envMask[i] {
			hasEnv = true
		} else {
			allEnv = false
		}
	}
	if !hasEnv {
		return
	}
	fullBracketed := "[" + strings.Join(cols, " ") + "]"
	if allEnv {
		addPair("("+fullBracketed+")", "([REDACTED])")
		addPair(strconv.Quote(fullBracketed), "[REDACTED]")
		addPair("'"+fullBracketed+"'", "'[REDACTED]'")
		addPair(fullBracketed, "[REDACTED]")
	} else {
		maskedCols := make([]string, len(cols))
		for i, col := range cols {
			if i < len(envMask) && envMask[i] {
				maskedCols[i] = "[REDACTED]"
			} else {
				maskedCols[i] = col
			}
		}
		maskedBracketed := "[" + strings.Join(maskedCols, " ") + "]"
		addPair("("+fullBracketed+")", "("+maskedBracketed+")")
		addPair(strconv.Quote(fullBracketed), strconv.Quote(maskedBracketed))
		addPair("'"+fullBracketed+"'", "'"+maskedBracketed+"'")
		addPair(fullBracketed, maskedBracketed)
	}
	for i, col := range cols {
		if i >= len(envMask) || !envMask[i] || col == "" {
			continue
		}
		appendSliceStringElemRedactions(col, addPair)
		if trimmed := strings.TrimSpace(col); trimmed != "" && trimmed != col {
			appendSliceStringElemRedactions(trimmed, addPair)
		}
	}
}

func appendInterpolatedSliceEntries(rawSlice []any, resolvedNode any, pathParts []string, entries *[]interpolatedFieldRedaction, invalidGroups *[]interpolatedInvalidKeyGroup, forceAll bool, lookupEnv func(string) (string, bool)) {
	resSlice, hasResSlice := normalizeSliceAny(resolvedNode)
	if !hasResSlice {
		return
	}
	if len(resSlice) > 0 && (forceAll || slices.ContainsFunc(rawSlice, containsInterpolation)) {
		sliceVariants := [][]any{resSlice}
		if normAny, normErr := normalizeNestedMapsToStringKeys(resSlice); normErr == nil {
			if normSlice, ok := normalizeSliceAny(normAny); ok && normSlice != nil {
				sliceVariants = append(sliceVariants, normSlice)
			}
		}
		addInterpolatedEntry(pathParts, entries, false, func(addPair func(string, string)) {
			for _, variant := range sliceVariants {
				fullParts := make([]string, len(variant))
				for i, elem := range variant {
					fullParts[i] = fmt.Sprint(elem)
				}
				fullBracketed := "[" + strings.Join(fullParts, " ") + "]"
				if forceAll || rawSlice == nil || len(rawSlice) != len(variant) {
					addPair("("+fullBracketed+")", "([REDACTED])")
					addPair(strconv.Quote(fullBracketed), "[REDACTED]")
					addPair("'"+fullBracketed+"'", "'[REDACTED]'")
					addPair(fullBracketed, "[REDACTED]")
					continue
				}
				maskedParts := make([]string, len(variant))
				changed := false
				for i := range variant {
					if containsInterpolation(rawSlice[i]) {
						maskedParts[i] = "[REDACTED]"
						changed = true
					} else {
						maskedParts[i] = fullParts[i]
					}
				}
				if !changed {
					continue
				}
				maskedBracketed := "[" + strings.Join(maskedParts, " ") + "]"
				addPair("("+fullBracketed+")", "("+maskedBracketed+")")
				addPair(strconv.Quote(fullBracketed), strconv.Quote(maskedBracketed))
				addPair("'"+fullBracketed+"'", "'"+maskedBracketed+"'")
				addPair(fullBracketed, maskedBracketed)
			}
		})
	}
	if forceAll || rawSlice == nil {
		for _, resElem := range resSlice {
			appendInterpolatedErrorEntriesWithOptions(nil, resElem, pathParts, entries, invalidGroups, true, true, lookupEnv)
		}
		return
	}
	for i, rawElem := range rawSlice {
		var resElem any
		if i < len(resSlice) {
			resElem = resSlice[i]
		}
		appendInterpolatedErrorEntriesWithOptions(rawElem, resElem, pathParts, entries, invalidGroups, false, true, lookupEnv)
	}
}

func appendInterpolatedErrorEntriesWithOptions(rawNode, resolvedNode any, pathParts []string, entries *[]interpolatedFieldRedaction, invalidGroups *[]interpolatedInvalidKeyGroup, forceAll, fromSlice bool, lookupEnv func(string) (string, bool)) {
	if rawNode == nil && !forceAll {
		return
	}
	if rawKeys, rawBuckets, ok := collectOrderedYAMLMapBuckets(rawNode); ok {
		resKeys, resBuckets, isResMap := collectOrderedYAMLMapBuckets(resolvedNode)
		if len(pathParts) > 0 && isResMap && len(resBuckets) > 0 && (forceAll || containsInterpolation(rawNode)) {
			addInterpolatedEntry(pathParts, entries, false, func(addPair func(string, string)) {
				appendFormattedContainerRedactions(resolvedNode, addPair)
			})
		}
		rawHasInterpKey := false
		for _, k := range rawKeys {
			if hasUnescapedConfmapInterpolation(k) {
				rawHasInterpKey = true
				break
			}
		}
		var groupInvalidKeys []string
		var groupBridgeKeys []string
		matchedResKeys := make(map[string]struct{}, len(rawKeys))
		for _, k := range rawKeys {
			rawVals := rawBuckets[k]
			keyIsInterp := hasUnescapedConfmapInterpolation(k)
			childForceAll := forceAll || keyIsInterp
			isCollidingBucket := len(rawVals) > 1 || len(resBuckets[k]) > 1
			bucketHasInterp := childForceAll || slices.ContainsFunc(rawVals, containsInterpolation)
			resVals, found := resBuckets[k]
			if found {
				matchedResKeys[k] = struct{}{}
				if (childForceAll || (isCollidingBucket && bucketHasInterp)) && k != "" {
					groupInvalidKeys = appendMapKeySegments(k, groupInvalidKeys)
					appendMapKeyBracketEntry(pathParts, k, entries)
				} else if strings.ContainsRune(k, '\n') {
					groupBridgeKeys = appendMapKeySegments(k, groupBridgeKeys)
				}
			}
			childParts := append(slices.Clone(pathParts), k)
			// Never silently collapse colliding non-string keys: iterate every
			// raw/resolved value in the bucket and propagate bucket-level
			// interpolation across colliding entries so literal siblings never mask
			// interpolated siblings.
			if isCollidingBucket {
				if bucketHasInterp && len(pathParts) > 0 && len(resVals) > 0 {
					addInterpolatedEntry(pathParts, entries, false, func(addPair func(string, string)) {
						for _, resChild := range resVals {
							appendResolvedScalarRedactions(resChild, addPair)
						}
					})
				}
				for _, rv := range rawVals {
					for _, resChild := range resVals {
						appendInterpolatedErrorEntriesWithOptions(rv, resChild, childParts, entries, invalidGroups, bucketHasInterp, false, lookupEnv)
					}
					if len(resVals) == 0 {
						appendInterpolatedErrorEntriesWithOptions(rv, nil, childParts, entries, invalidGroups, bucketHasInterp, false, lookupEnv)
					}
				}
				continue
			}
			var resChild any
			if len(resVals) == 1 {
				resChild = resVals[0]
			}
			appendInterpolatedErrorEntriesWithOptions(rawVals[0], resChild, childParts, entries, invalidGroups, childForceAll, false, lookupEnv)
		}
		if isResMap && (forceAll || rawHasInterpKey) {
			for _, rk := range resKeys {
				if _, seen := matchedResKeys[rk]; seen {
					continue
				}
				if rk != "" {
					groupInvalidKeys = appendMapKeySegments(rk, groupInvalidKeys)
					appendMapKeyBracketEntry(pathParts, rk, entries)
				}
				childParts := append(slices.Clone(pathParts), rk)
				for _, resChild := range resBuckets[rk] {
					appendInterpolatedErrorEntriesWithOptions(nil, resChild, childParts, entries, invalidGroups, true, false, lookupEnv)
				}
			}
		}
		appendInvalidKeyGroupWithBridgeKeys(pathParts, groupInvalidKeys, groupBridgeKeys, invalidGroups)
		return
	}
	if rawSlice, ok := normalizeSliceAny(rawNode); ok {
		appendInterpolatedSliceEntries(rawSlice, resolvedNode, pathParts, entries, invalidGroups, forceAll, lookupEnv)
		return
	}
	var rawStrVal string
	if rawVal, ok := rawNode.(string); ok {
		rawStrVal = rawVal
		if !forceAll && !hasUnescapedConfmapInterpolation(rawVal) {
			return
		}
	} else if !forceAll {
		return
	}
	if _, resBuckets, isMap := collectOrderedYAMLMapBuckets(resolvedNode); isMap {
		if len(resBuckets) > 0 {
			addInterpolatedEntry(pathParts, entries, false, func(addPair func(string, string)) {
				appendFormattedContainerRedactions(resolvedNode, addPair)
			})
		}
		appendInterpolatedErrorEntriesWithOptions(map[string]any{}, resolvedNode, pathParts, entries, invalidGroups, true, false, lookupEnv)
		return
	}
	if _, isSlice := normalizeSliceAny(resolvedNode); isSlice {
		appendInterpolatedSliceEntries(nil, resolvedNode, pathParts, entries, invalidGroups, true, lookupEnv)
		return
	}
	addInterpolatedEntry(pathParts, entries, false, func(addPair func(string, string)) {
		if isCSVStringToSlicePath(pathParts) {
			if resStr, ok := resolvedNode.(string); ok {
				if !fromSlice && resStr != "" {
					cols, envMask, envMaskedStr := splitCSVElementsWithEnvMask(rawStrVal, resStr, forceAll, lookupEnv)
					if envMaskedStr != resStr {
						addPair(strconv.Quote(resStr), strconv.Quote(envMaskedStr))
						addPair("'"+resStr+"'", "'"+envMaskedStr+"'")
					}
					appendCSVStringToSliceRedactionsMasked(cols, envMask, addPair)
				} else if fromSlice {
					appendSliceStringElemRedactions(resStr, addPair)
				}
				return
			}
			if fromSlice && resolvedNode != nil {
				appendSliceStringElemRedactions(fmt.Sprint(resolvedNode), addPair)
				return
			}
		}
		appendResolvedScalarRedactions(resolvedNode, addPair)
	})
}

func isPathIdentOrDotByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' ||
		b == '.'
}

func containsExactPathToken(line, token string) bool {
	if token == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(line[start:], token)
		if idx < 0 {
			return false
		}
		absIdx := start + idx
		endIdx := absIdx + len(token)
		leftOK := absIdx == 0 || !isPathIdentOrDotByte(line[absIdx-1])
		rightOK := endIdx == len(line) || !isPathIdentOrDotByte(line[endIdx])
		if leftOK && rightOK {
			return true
		}
		start = absIdx + 1
	}
}

func cutExporterErrorPrefix(s string) (string, bool) {
	s = strings.TrimPrefix(s, "Error: ")
	rest, ok := strings.CutPrefix(s, "exporters::")
	if !ok {
		return s, false
	}
	idxDouble := strings.Index(rest, "::")
	idxColonSpace := strings.Index(rest, ": ")
	switch {
	case idxDouble >= 0 && (idxColonSpace < 0 || idxDouble < idxColonSpace):
		return rest[idxDouble+2:], true
	case idxColonSpace >= 0:
		return rest[idxColonSpace+2:], true
	default:
		return s, false
	}
}

func extractLeadingTopLevelPath(s string) []string {
	end := 0
	for end < len(s) && isPathIdentOrDotByte(s[end]) {
		end++
	}
	if end == 0 {
		return nil
	}
	if end < len(s) {
		switch s[end] {
		case ' ', ':', '[':
		default:
			return nil
		}
	}
	pathStr := strings.TrimSuffix(s[:end], ".")
	parts := strings.Split(pathStr, ".")
	if len(parts) == 0 {
		return nil
	}
	if _, ok := bigQueryConfigTopLevelSections[parts[0]]; !ok {
		return nil
	}
	if parts[0] == "sending_queue" {
		if _, afterColon, hasColon := strings.Cut(s[end:], ":"); hasColon {
			afterColon = strings.TrimSpace(afterColon)
			if sub, _, ok := strings.Cut(afterColon, ":"); ok && isSubScopeToken(sub) {
				return []string{"sending_queue", sub}
			}
		}
	}
	return parts
}

func isSubScopeToken(tok string) bool {
	if tok == "" {
		return false
	}
	for i := 0; i < len(tok); i++ {
		b := tok[i]
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '_' {
			return false
		}
	}
	return true
}

func isKnownDirectSectionChild(tok string) bool {
	switch tok {
	case "batch", "backpressure", "keepalive", "search_index":
		return true
	default:
		return false
	}
}

func updateErrorBlockAndLineScope(line string, initialScope, blockScope []string) ([]string, []string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return blockScope, blockScope
	}
	if rest, ok := cutExporterErrorPrefix(trimmed); ok {
		trimmed = strings.TrimSpace(rest)
	} else {
		trimmed = strings.TrimPrefix(trimmed, "Error: ")
	}
	if afterBullet, ok := strings.CutPrefix(trimmed, "*"); ok && (afterBullet == "" || afterBullet[0] == ' ' || afterBullet[0] == '\t') {
		trimmed = strings.TrimSpace(afterBullet)
	}
	base := slices.Clone(initialScope)

	if len(trimmed) > 0 && trimmed[0] == '\'' {
		if endQuote := strings.IndexByte(trimmed[1:], '\''); endQuote >= 0 {
			sec := trimmed[1 : 1+endQuote]
			after := trimmed[2+endQuote:]
			if sec == "" {
				return blockScope, blockScope
			}
			if sec == "exporters" {
				return base, base
			}
			isContainer := strings.Contains(after, "decoding failed due to the following error(s):")
			secParts := strings.Split(sec, ".")
			if _, isTop := bigQueryConfigTopLevelSections[secParts[0]]; isTop {
				var next []string
				if len(base) > 0 && len(secParts) >= len(base) && slices.Equal(secParts[:len(base)], base) {
					next = slices.Clone(secParts)
				} else {
					next = append(slices.Clone(base), secParts...)
				}
				if isContainer {
					return next, next
				}
				return base, next
			}
			parentScope := blockScope
			if isContainer && isKnownDirectSectionChild(secParts[0]) && len(parentScope) > 1 {
				parentScope = parentScope[:1]
			}
			next := append(slices.Clone(parentScope), secParts...)
			if isContainer {
				return next, next
			}
			return blockScope, next
		}
	}

	if topParts := extractLeadingTopLevelPath(trimmed); len(topParts) > 0 {
		afterTop := strings.TrimPrefix(trimmed, strings.Join(topParts, "."))
		if !strings.HasPrefix(afterTop, ":") || !strings.Contains(trimmed, "' value expected ") {
			// Keep section block scope for top-level Validate() lines so indented/following
			// sub-section lines (e.g. "batch: ..." after "sending_queue: ...") stay scoped.
			sectionDepth := 1
			if topParts[0] == "sending_queue" && len(topParts) >= 2 && topParts[1] == "batch" {
				sectionDepth = 2
			}
			var nextBlock, nextLine []string
			if len(base) > 0 && slices.Equal(topParts[:1], base[:1]) {
				nextBlock = slices.Clone(topParts[:sectionDepth])
				nextLine = slices.Clone(topParts)
			} else {
				nextBlock = append(slices.Clone(base), topParts[:sectionDepth]...)
				nextLine = append(slices.Clone(base), topParts...)
			}
			return nextBlock, nextLine
		}
	}

	if !strings.Contains(trimmed, "' value expected ") {
		if subKey, _, ok := strings.Cut(trimmed, ":"); ok && isSubScopeToken(subKey) {
			if len(blockScope) > 0 {
				next := append(slices.Clone(blockScope[:1]), subKey)
				return next, next
			}
		}
	}

	return blockScope, blockScope
}

func ancestorsMatchScope(ancestors []string, line string, lineScope []string) bool {
	if len(ancestors) >= 2 && containsExactPathToken(line, strings.Join(ancestors, ".")) {
		return true
	}
	for _, anc := range ancestors {
		if slices.Contains(lineScope, anc) || containsExactPathToken(line, anc) {
			continue
		}
		return false
	}
	return true
}

type lineTokenMatchSets struct {
	quotedUnq    map[string]struct{}
	brackets     map[string]struct{}
	singleQuotes map[string]struct{}
	exactRuns    map[string]struct{}
	ancestorsOK  map[string]bool
}

func ancestorsMatchScopeCached(ancestors []string, line string, lineScope []string, cache map[string]bool) bool {
	if len(ancestors) == 0 {
		return true
	}
	if cache != nil {
		key := strings.Join(ancestors, "\x00")
		if ok, hit := cache[key]; hit {
			return ok
		}
		ok := ancestorsMatchScope(ancestors, line, lineScope)
		cache[key] = ok
		return ok
	}
	return ancestorsMatchScope(ancestors, line, lineScope)
}

func entryMatchesLineWithSets(entry interpolatedFieldRedaction, line string, lineScope []string, sets *lineTokenMatchSets) bool {
	if len(entry.parts) == 0 {
		return true
	}
	var ancCache map[string]bool
	if sets != nil {
		ancCache = sets.ancestorsOK
		if _, ok := sets.exactRuns[entry.fieldPath]; ok {
			return true
		}
		if len(entry.parts) >= 2 && ancestorsMatchScopeCached(entry.parts[:len(entry.parts)-1], line, lineScope, ancCache) {
			if _, ok := sets.exactRuns[entry.leafKey]; ok {
				ancestors := entry.parts[:len(entry.parts)-1]
				if len(lineScope) > len(ancestors) &&
					slices.Equal(lineScope[:len(ancestors)], ancestors) &&
					isKnownDirectSectionChild(lineScope[len(ancestors)]) {
					return false
				}
				return true
			}
			if _, ok := sets.quotedUnq[entry.leafKey]; ok {
				return true
			}
			if _, ok := sets.brackets[entry.leafKey]; ok {
				return true
			}
			if entry.isMapKey {
				if _, ok := sets.singleQuotes[entry.leafKey]; ok {
					return true
				}
			}
		}
	}
	if containsExactPathToken(line, entry.fieldPath) {
		return true
	}
	if len(entry.parts) >= 2 && entry.leafKey == "columns" {
		parentPath := strings.Join(entry.parts[:len(entry.parts)-1], ".")
		if containsExactPathToken(line, parentPath) {
			return true
		}
		if containsExactPathToken(line, "search_index") && ancestorsMatchScopeCached(entry.parts[:len(entry.parts)-2], line, lineScope, ancCache) {
			return true
		}
	}
	if containsExactPathToken(line, entry.leafKey) && ancestorsMatchScopeCached(entry.parts[:len(entry.parts)-1], line, lineScope, ancCache) {
		ancestors := entry.parts[:len(entry.parts)-1]
		if len(lineScope) > len(ancestors) &&
			slices.Equal(lineScope[:len(ancestors)], ancestors) &&
			isKnownDirectSectionChild(lineScope[len(ancestors)]) {
			return false
		}
		return true
	}
	if len(entry.parts) >= 2 {
		parentAncestors := entry.parts[:len(entry.parts)-1]
		if ancestorsMatchScopeCached(parentAncestors, line, lineScope, ancCache) {
			keyFirstLine, _, _ := strings.Cut(entry.leafKey, "\n")
			if strings.Contains(line, strconv.Quote(entry.leafKey)) ||
				(keyFirstLine != "" && strings.Contains(line, "["+keyFirstLine)) ||
				(entry.isMapKey && keyFirstLine != "" && strings.Contains(line, "'"+keyFirstLine+"'")) {
				return true
			}
		}
	}
	return false
}

func isInvalidKeyLastLineBoundary(rest string) bool {
	return rest == "" || strings.HasPrefix(rest, ", ")
}

func invalidKeyLastLineMatches(line, lastPattern string) bool {
	return strings.HasPrefix(line, lastPattern) && isInvalidKeyLastLineBoundary(line[len(lastPattern):])
}

func isNewlineInvalidKeyBridging(lines []string, li, end int, groups []interpolatedInvalidKeyGroup) bool {
	if end+1 >= len(lines) {
		return false
	}
	nextLine := lines[end+1]
	matchesEntry := func(entry newlineInvalidKeyEntry) bool {
		nkLines := entry.lines
		L := len(nkLines)
		if L < 2 {
			return false
		}
		lastIdx := L - 1
		for m := range lastIdx {
			if m+1 == lastIdx {
				if !invalidKeyLastLineMatches(nextLine, nkLines[lastIdx]) {
					continue
				}
			} else if nextLine != nkLines[m+1] {
				continue
			}
			startIdx := end - m
			endIdx := startIdx + lastIdx
			if startIdx < li || endIdx >= len(lines) {
				continue
			}
			if !strings.HasSuffix(lines[startIdx], nkLines[0]) {
				continue
			}
			allInteriorMatch := true
			for k := 1; k < lastIdx; k++ {
				if lines[startIdx+k] != nkLines[k] {
					allInteriorMatch = false
					break
				}
			}
			if allInteriorMatch && (m+1 == lastIdx || invalidKeyLastLineMatches(lines[endIdx], nkLines[lastIdx])) {
				return true
			}
		}
		return false
	}
	for _, grp := range groups {
		for _, entry := range grp.newlineEntries {
			if matchesEntry(entry) {
				return true
			}
		}
		for _, entry := range grp.bridgeNewlineEntries {
			if matchesEntry(entry) {
				return true
			}
		}
	}
	return false
}

type invalidKeyBridgeMatch struct {
	groupIdx int
	endIdx   int
}

type invalidKeyLineIndex struct {
	baseOffset     int
	isBoundary     []bool
	singleStart    int
	singleMatches  []invalidKeyBridgeMatch
	matchesByStart [][]invalidKeyBridgeMatch
}

// buildInvalidKeyLineIndex precomputes confmap boundary flags and multiline
// invalid-key bridge spans across lines[baseOffset:] in a single O(N) pass so
// callers processing many headers avoid repeated full-tail scans. Groups with
// maxKeyNewlines <= 0 contribute no bridge spans; non-boundary continuations
// are still tracked via isBoundary.
func buildInvalidKeyLineIndex(lines []string, baseOffset int, groups []interpolatedInvalidKeyGroup) *invalidKeyLineIndex {
	if baseOffset < 0 || baseOffset+1 >= len(lines) {
		return nil
	}
	nLines := len(lines) - baseOffset
	isBoundary := make([]bool, nLines)
	nextNonBlankHeader := true
	for p := len(lines) - 1; p > baseOffset; p-- {
		if strings.TrimSpace(lines[p]) != "" {
			nextNonBlankHeader = isStrictConfmapErrorHeaderLine(lines[p])
		}
		isBoundary[p-baseOffset] = nextNonBlankHeader
	}

	hasNewlineGroup := false
	for _, grp := range groups {
		if grp.maxKeyNewlines > 0 {
			hasNewlineGroup = true
			break
		}
	}
	if !hasNewlineGroup {
		return &invalidKeyLineIndex{
			baseOffset: baseOffset,
			isBoundary: isBoundary,
		}
	}

	singleStart := -1
	var singleMatches []invalidKeyBridgeMatch
	var matchesByStart [][]invalidKeyBridgeMatch
	recordMatch := func(startIdx, groupIdx, endIdx int) {
		if matchesByStart == nil {
			if singleStart < 0 {
				singleStart = startIdx
			}
			if startIdx == singleStart {
				for i := range singleMatches {
					if singleMatches[i].groupIdx == groupIdx {
						if endIdx > singleMatches[i].endIdx {
							singleMatches[i].endIdx = endIdx
						}
						return
					}
				}
				singleMatches = append(singleMatches, invalidKeyBridgeMatch{
					groupIdx: groupIdx,
					endIdx:   endIdx,
				})
				return
			}
			matchesByStart = make([][]invalidKeyBridgeMatch, nLines)
			matchesByStart[singleStart-baseOffset] = singleMatches
			singleMatches = nil
		}
		rel := startIdx - baseOffset
		existing := matchesByStart[rel]
		for i := range existing {
			if existing[i].groupIdx == groupIdx {
				if endIdx > existing[i].endIdx {
					existing[i].endIdx = endIdx
				}
				return
			}
		}
		matchesByStart[rel] = append(existing, invalidKeyBridgeMatch{
			groupIdx: groupIdx,
			endIdx:   endIdx,
		})
	}

	type twoLineKeyItem struct {
		groupIdx int
		nk0      string
		nk1      string
	}
	var twoLineItems []twoLineKeyItem
	for gIdx, grp := range groups {
		if grp.maxKeyNewlines <= 0 {
			continue
		}
		for _, entry := range grp.newlineEntries {
			if len(entry.lines) == 2 {
				twoLineItems = append(twoLineItems, twoLineKeyItem{
					groupIdx: gIdx,
					nk0:      entry.lines[0],
					nk1:      entry.lines[1],
				})
			}
		}
		for _, entry := range grp.bridgeNewlineEntries {
			if len(entry.lines) == 2 {
				twoLineItems = append(twoLineItems, twoLineKeyItem{
					groupIdx: gIdx,
					nk0:      entry.lines[0],
					nk1:      entry.lines[1],
				})
			}
		}
	}

	if len(twoLineItems) <= 4 {
		for _, item := range twoLineItems {
			for s := baseOffset; s < len(lines)-1; s++ {
				if strings.HasSuffix(lines[s], item.nk0) && invalidKeyLastLineMatches(lines[s+1], item.nk1) {
					recordMatch(s, item.groupIdx, s+1)
				}
			}
		}
	} else {
		type keyByteTrieNode struct {
			ch          byte
			matchID     int32
			firstChild  int32
			nextSibling int32
		}
		type keyByteTrie struct {
			root    [256]int32
			nodes   []keyByteTrieNode
			nextID  int32
			idsByS  map[string]int32
			emptyID int32
		}
		newTrie := func(capHint int) keyByteTrie {
			t := keyByteTrie{
				nodes:   make([]keyByteTrieNode, 0, capHint),
				idsByS:  make(map[string]int32, capHint),
				emptyID: -1,
			}
			for i := range t.root {
				t.root[i] = -1
			}
			return t
		}
		insertTrie := func(t *keyByteTrie, s string, reverse bool) int32 {
			if id, ok := t.idsByS[s]; ok {
				return id
			}
			if s == "" {
				id := t.nextID
				t.nextID++
				t.emptyID = id
				t.idsByS[s] = id
				return id
			}
			var firstByte byte
			if reverse {
				firstByte = s[len(s)-1]
			} else {
				firstByte = s[0]
			}
			cur := t.root[firstByte]
			if cur < 0 {
				cur = int32(len(t.nodes))
				t.nodes = append(t.nodes, keyByteTrieNode{
					ch:          firstByte,
					matchID:     -1,
					firstChild:  -1,
					nextSibling: -1,
				})
				t.root[firstByte] = cur
			}
			for step := 1; step < len(s); step++ {
				var b byte
				if reverse {
					b = s[len(s)-1-step]
				} else {
					b = s[step]
				}
				child := t.nodes[cur].firstChild
				for child >= 0 && t.nodes[child].ch != b {
					child = t.nodes[child].nextSibling
				}
				if child < 0 {
					child = int32(len(t.nodes))
					t.nodes = append(t.nodes, keyByteTrieNode{
						ch:          b,
						matchID:     -1,
						firstChild:  -1,
						nextSibling: t.nodes[cur].firstChild,
					})
					t.nodes[cur].firstChild = child
				}
				cur = child
			}
			if t.nodes[cur].matchID < 0 {
				t.nodes[cur].matchID = t.nextID
				t.nextID++
			}
			id := t.nodes[cur].matchID
			t.idsByS[s] = id
			return id
		}

		revTrie := newTrie(len(twoLineItems))
		fwdTrie := newTrie(len(twoLineItems))
		pairGroups := make(map[uint64][]int, len(twoLineItems))
		for _, item := range twoLineItems {
			id0 := insertTrie(&revTrie, item.nk0, true)
			id1 := insertTrie(&fwdTrie, item.nk1, false)
			pk := (uint64(uint32(id0)) << 32) | uint64(uint32(id1))
			gs := pairGroups[pk]
			if !slices.Contains(gs, item.groupIdx) {
				pairGroups[pk] = append(gs, item.groupIdx)
			}
		}

		var matched0, matched1 []int32
		for s := baseOffset; s < len(lines)-1; s++ {
			line0 := lines[s]
			matched0 = matched0[:0]
			if revTrie.emptyID >= 0 {
				matched0 = append(matched0, revTrie.emptyID)
			}
			if len(line0) > 0 {
				if idx := revTrie.root[line0[len(line0)-1]]; idx >= 0 {
					pos := len(line0) - 1
					for idx >= 0 {
						if revTrie.nodes[idx].matchID >= 0 {
							matched0 = append(matched0, revTrie.nodes[idx].matchID)
						}
						if pos == 0 {
							break
						}
						pos--
						b := line0[pos]
						child := revTrie.nodes[idx].firstChild
						for child >= 0 && revTrie.nodes[child].ch != b {
							child = revTrie.nodes[child].nextSibling
						}
						idx = child
					}
				}
			}
			if len(matched0) == 0 {
				continue
			}

			line1 := lines[s+1]
			matched1 = matched1[:0]
			if fwdTrie.emptyID >= 0 && isInvalidKeyLastLineBoundary(line1) {
				matched1 = append(matched1, fwdTrie.emptyID)
			}
			if len(line1) > 0 {
				if idx := fwdTrie.root[line1[0]]; idx >= 0 {
					pos := 0
					for idx >= 0 {
						if fwdTrie.nodes[idx].matchID >= 0 && isInvalidKeyLastLineBoundary(line1[pos+1:]) {
							matched1 = append(matched1, fwdTrie.nodes[idx].matchID)
						}
						pos++
						if pos >= len(line1) {
							break
						}
						b := line1[pos]
						child := fwdTrie.nodes[idx].firstChild
						for child >= 0 && fwdTrie.nodes[child].ch != b {
							child = fwdTrie.nodes[child].nextSibling
						}
						idx = child
					}
				}
			}
			if len(matched1) == 0 {
				continue
			}
			for _, id0 := range matched0 {
				for _, id1 := range matched1 {
					pk := (uint64(uint32(id0)) << 32) | uint64(uint32(id1))
					for _, gIdx := range pairGroups[pk] {
						recordMatch(s, gIdx, s+1)
					}
				}
			}
		}
	}

	markEntry := func(groupIdx int, entry newlineInvalidKeyEntry) {
		nkLines := entry.lines
		L := len(nkLines)
		if L < 3 || L > nLines {
			return
		}
		lastIdx := L - 1
		interior := nkLines[1:lastIdx]
		M := len(interior)
		lps := make([]int, M)
		j := 0
		for i := 1; i < M; i++ {
			for j > 0 && interior[i] != interior[j] {
				j = lps[j-1]
			}
			if interior[i] == interior[j] {
				j++
			}
			lps[i] = j
		}
		j = 0
		for p := baseOffset + 1; p < len(lines)-1; p++ {
			line := lines[p]
			for j > 0 && line != interior[j] {
				j = lps[j-1]
			}
			if line == interior[j] {
				j++
			}
			if j == M {
				startIdx := p - M
				endIdx := p + 1
				if strings.HasSuffix(lines[startIdx], nkLines[0]) && invalidKeyLastLineMatches(lines[endIdx], nkLines[lastIdx]) {
					recordMatch(startIdx, groupIdx, endIdx)
				}
				j = lps[j-1]
			}
		}
	}

	for gIdx, grp := range groups {
		if grp.maxKeyNewlines <= 1 {
			continue
		}
		for _, entry := range grp.newlineEntries {
			markEntry(gIdx, entry)
		}
		for _, entry := range grp.bridgeNewlineEntries {
			markEntry(gIdx, entry)
		}
	}

	return &invalidKeyLineIndex{
		baseOffset:     baseOffset,
		isBoundary:     isBoundary,
		singleStart:    singleStart,
		singleMatches:  singleMatches,
		matchesByStart: matchesByStart,
	}
}

func (idx *invalidKeyLineIndex) matchesAt(pos int) []invalidKeyBridgeMatch {
	if idx == nil || pos < idx.baseOffset {
		return nil
	}
	if len(idx.matchesByStart) > 0 {
		rel := pos - idx.baseOffset
		if rel < len(idx.matchesByStart) {
			return idx.matchesByStart[rel]
		}
		return nil
	}
	if len(idx.singleMatches) > 0 && pos == idx.singleStart {
		return idx.singleMatches
	}
	return nil
}

func findInvalidKeySpanEndWithIndex(lines []string, li int, idx *invalidKeyLineIndex, allowedMask []uint64, allowedGen uint64) int {
	if idx == nil || li < idx.baseOffset || li+1 >= len(lines) {
		return li
	}
	bridgedUntil := li
	advanceBridges := func(pos int) {
		for _, m := range idx.matchesAt(pos) {
			if allowedMask == nil || allowedMask[m.groupIdx] == allowedGen {
				if m.endIdx > bridgedUntil {
					bridgedUntil = m.endIdx
				}
			}
		}
	}
	advanceBridges(li)
	end := li
	for end+1 < len(lines) {
		if idx.isBoundary[end+1-idx.baseOffset] && end >= bridgedUntil {
			break
		}
		end++
		advanceBridges(end)
	}
	return end
}

// findInvalidKeySpanEnd extends li across non-boundary continuation lines and
// newline-containing invalid keys in amortized O(N) time across lines[li:] via
// a backward non-blank boundary pass and KMP interior line matching.
func findInvalidKeySpanEnd(lines []string, li int, groups []interpolatedInvalidKeyGroup) int {
	idx := buildInvalidKeyLineIndex(lines, li, groups)
	return findInvalidKeySpanEndWithIndex(lines, li, idx, nil, 0)
}

type invalidKeySegOffset struct {
	start int
	end   int
}

// collectMultiCommaKeyMatchStarts records, for each segment index r, the earliest
// starting segment (1-indexed as startSeg+1, or 0 for none) of any registered
// multi-comma invalid key ending at r. Because every shorter suffix ending at r
// lies strictly inside that longest match, interval union avoids walking dictFail.
func collectMultiCommaKeyMatchStarts(listStr string, segOffsets []invalidKeySegOffset, groups []interpolatedInvalidKeyGroup) []int {
	var bestStartPlus1ByEnd []int
	for _, grp := range groups {
		root := grp.multiAC
		if root == nil {
			continue
		}
		node := root
		for segIdx, off := range segOffsets {
			seg := listStr[off.start:off.end]
			for node != root && node.children[seg] == nil {
				node = node.fail
			}
			if next := node.children[seg]; next != nil {
				node = next
			}
			best := node
			if best.termSegs == 0 {
				best = best.dictFail
			}
			if best != nil && best.termSegs > 0 {
				startPlus1 := (segIdx + 1 - best.termSegs) + 1
				if bestStartPlus1ByEnd == nil {
					bestStartPlus1ByEnd = make([]int, len(segOffsets))
				}
				if bestStartPlus1ByEnd[segIdx] == 0 || startPlus1 < bestStartPlus1ByEnd[segIdx] {
					bestStartPlus1ByEnd[segIdx] = startPlus1
				}
			}
		}
	}
	return bestStartPlus1ByEnd
}

func redactInvalidKeyListSpan(lines []string, li int, groups []interpolatedInvalidKeyGroup) (newLine string, consumedExtra int, matched bool) {
	return redactInvalidKeyListSpanWithIndex(lines, li, groups, nil, nil, 0)
}

func findInvalidKeySpanEndWithTail(
	firstLine string,
	prefixLines, lines []string,
	contStartIdx int,
	groups []interpolatedInvalidKeyGroup,
	idx *invalidKeyLineIndex,
	allowedMask []uint64,
	allowedGen uint64,
) int {
	linesOffset := 1 + len(prefixLines)
	totalLen := linesOffset + max(0, len(lines)-contStartIdx)
	if totalLen <= 1 {
		return 0
	}
	logicalLine := func(p int) string {
		if p == 0 {
			return firstLine
		}
		if p <= len(prefixLines) {
			return prefixLines[p-1]
		}
		return lines[contStartIdx+p-linesOffset]
	}
	isBoundaryAt := func(p int) bool {
		if p >= linesOffset {
			linePos := contStartIdx + (p - linesOffset)
			if idx != nil && linePos > idx.baseOffset {
				return idx.isBoundary[linePos-idx.baseOffset]
			}
			for m := linePos; m < len(lines); m++ {
				if strings.TrimSpace(lines[m]) != "" {
					return isStrictConfmapErrorHeaderLine(lines[m])
				}
			}
			return true
		}
		for m := p; m < linesOffset; m++ {
			if strings.TrimSpace(logicalLine(m)) != "" {
				return isStrictConfmapErrorHeaderLine(logicalLine(m))
			}
		}
		if contStartIdx < len(lines) {
			if idx != nil && contStartIdx > idx.baseOffset {
				return idx.isBoundary[contStartIdx-idx.baseOffset]
			}
			for m := contStartIdx; m < len(lines); m++ {
				if strings.TrimSpace(lines[m]) != "" {
					return isStrictConfmapErrorHeaderLine(lines[m])
				}
			}
		}
		return true
	}

	prefixMaxEnd := make([]int, linesOffset)
	checkEntry := func(entry newlineInvalidKeyEntry) {
		nkLines := entry.lines
		L := len(nkLines)
		if L < 2 {
			return
		}
		lastIdx := L - 1
		for startRel := 0; startRel < linesOffset && startRel+lastIdx < totalLen; startRel++ {
			if !strings.HasSuffix(logicalLine(startRel), nkLines[0]) {
				continue
			}
			allInterior := true
			for k := 1; k < lastIdx; k++ {
				if logicalLine(startRel+k) != nkLines[k] {
					allInterior = false
					break
				}
			}
			if allInterior && invalidKeyLastLineMatches(logicalLine(startRel+lastIdx), nkLines[lastIdx]) {
				if startRel+lastIdx > prefixMaxEnd[startRel] {
					prefixMaxEnd[startRel] = startRel + lastIdx
				}
			}
		}
	}
	for _, grp := range groups {
		if grp.maxKeyNewlines <= 0 {
			continue
		}
		for _, entry := range grp.newlineEntries {
			checkEntry(entry)
		}
		for _, entry := range grp.bridgeNewlineEntries {
			checkEntry(entry)
		}
	}

	bridgedUntil := 0
	advanceBridges := func(p int) {
		if p < linesOffset {
			if prefixMaxEnd[p] > bridgedUntil {
				bridgedUntil = prefixMaxEnd[p]
			}
			return
		}
		linePos := contStartIdx + (p - linesOffset)
		for _, m := range idx.matchesAt(linePos) {
			if allowedMask == nil || allowedMask[m.groupIdx] == allowedGen {
				tailEnd := linesOffset + (m.endIdx - contStartIdx)
				if tailEnd > bridgedUntil {
					bridgedUntil = tailEnd
				}
			}
		}
	}
	advanceBridges(0)
	endRel := 0
	for endRel+1 < totalLen {
		if isBoundaryAt(endRel+1) && endRel >= bridgedUntil {
			break
		}
		endRel++
		advanceBridges(endRel)
	}
	return endRel
}

func redactInvalidKeyListSpanWithIndex(
	lines []string,
	li int,
	groups []interpolatedInvalidKeyGroup,
	idx *invalidKeyLineIndex,
	allowedMask []uint64,
	allowedGen uint64,
) (newLine string, consumedExtra int, matched bool) {
	if li < 0 || li >= len(lines) || len(groups) == 0 {
		return "", 0, false
	}
	maxCommaSpan := 1
	maxNL := 0
	for _, grp := range groups {
		maxCommaSpan = max(maxCommaSpan, grp.maxCommaSpan)
		maxNL = max(maxNL, grp.maxKeyNewlines)
	}
	end := li
	if maxNL > 0 {
		if idx != nil {
			end = findInvalidKeySpanEndWithIndex(lines, li, idx, allowedMask, allowedGen)
		} else {
			end = findInvalidKeySpanEnd(lines, li, groups)
		}
	}
	spanLine := lines[li]
	if end > li {
		spanLine = strings.Join(lines[li:end+1], "\n")
	}
	return redactInvalidKeyListSpanFromSpan(spanLine, end-li, maxCommaSpan, groups)
}

func redactInvalidKeyListSpanWithTail(
	firstLine string,
	prefixLines, lines []string,
	contStartIdx int,
	groups []interpolatedInvalidKeyGroup,
	idx *invalidKeyLineIndex,
	allowedMask []uint64,
	allowedGen uint64,
) (newLine string, consumedExtra int, matched bool) {
	if len(groups) == 0 {
		return "", 0, false
	}
	maxCommaSpan := 1
	maxNL := 0
	for _, grp := range groups {
		maxCommaSpan = max(maxCommaSpan, grp.maxCommaSpan)
		maxNL = max(maxNL, grp.maxKeyNewlines)
	}
	endRel := 0
	if maxNL > 0 {
		endRel = findInvalidKeySpanEndWithTail(firstLine, prefixLines, lines, contStartIdx, groups, idx, allowedMask, allowedGen)
	}
	spanLine := firstLine
	if endRel > 0 {
		parts := make([]string, 0, endRel+1)
		parts = append(parts, firstLine)
		pConsumed := min(endRel, len(prefixLines))
		parts = append(parts, prefixLines[:pConsumed]...)
		if rem := endRel - pConsumed; rem > 0 {
			parts = append(parts, lines[contStartIdx:contStartIdx+rem]...)
		}
		spanLine = strings.Join(parts, "\n")
	}
	return redactInvalidKeyListSpanFromSpan(spanLine, endRel, maxCommaSpan, groups)
}

func redactInvalidKeyListSpanFromSpan(
	spanLine string,
	consumedExtra int,
	maxCommaSpan int,
	groups []interpolatedInvalidKeyGroup,
) (newLine string, extra int, matched bool) {
	invalidIdx := findUnquotedInvalidKeysMarker(spanLine)
	if invalidIdx < 0 {
		return "", 0, false
	}
	head := spanLine[:invalidIdx]
	tail := spanLine[invalidIdx+len(invalidKeysMarker):]
	lead := ""
	listStr := tail
	if afterSp, hasSp := strings.CutPrefix(tail, " "); hasSp {
		lead = " "
		listStr = afterSp
	}
	keyExists := func(cand string) bool {
		for _, grp := range groups {
			if _, hit := grp.keySet[cand]; hit {
				return true
			}
		}
		return false
	}

	var out strings.Builder
	changed := false
	lastCopied := 0
	if maxCommaSpan <= 1 {
		for pos, hasSeg := 0, true; hasSeg; {
			var segEnd, nextPos int
			var nextHasSeg bool
			if rel := strings.Index(listStr[pos:], ", "); rel < 0 {
				segEnd = len(listStr)
				nextHasSeg = false
			} else {
				segEnd = pos + rel
				nextPos = segEnd + 2
				nextHasSeg = true
			}
			if keyExists(listStr[pos:segEnd]) {
				if !changed {
					out.Grow(len(listStr))
					changed = true
				}
				out.WriteString(listStr[lastCopied:pos])
				out.WriteString("[REDACTED]")
				if nextHasSeg {
					out.WriteString(", ")
					lastCopied = nextPos
				} else {
					lastCopied = len(listStr)
				}
			}
			pos = nextPos
			hasSeg = nextHasSeg
		}
	} else {
		var segOffsets []invalidKeySegOffset
		for pos, hasSeg := 0, true; hasSeg; {
			if rel := strings.Index(listStr[pos:], ", "); rel < 0 {
				segOffsets = append(segOffsets, invalidKeySegOffset{start: pos, end: len(listStr)})
				hasSeg = false
			} else {
				segOffsets = append(segOffsets, invalidKeySegOffset{start: pos, end: pos + rel})
				pos = pos + rel + 2
			}
		}
		bestStartPlus1ByEnd := collectMultiCommaKeyMatchStarts(listStr, segOffsets, groups)
		type invalidKeySegInterval struct {
			start int
			end   int
		}
		var merged []invalidKeySegInterval
		for segIdx, off := range segOffsets {
			var startSeg int
			switch {
			case bestStartPlus1ByEnd != nil && bestStartPlus1ByEnd[segIdx] > 0:
				startSeg = bestStartPlus1ByEnd[segIdx] - 1
			case keyExists(listStr[off.start:off.end]):
				startSeg = segIdx
			default:
				continue
			}
			for len(merged) > 0 && startSeg <= merged[len(merged)-1].end {
				if merged[len(merged)-1].start < startSeg {
					startSeg = merged[len(merged)-1].start
				}
				merged = merged[:len(merged)-1]
			}
			merged = append(merged, invalidKeySegInterval{start: startSeg, end: segIdx})
		}
		if len(merged) > 0 {
			out.Grow(len(listStr))
			changed = true
			for _, iv := range merged {
				segStartByte := segOffsets[iv.start].start
				if segStartByte > lastCopied {
					out.WriteString(listStr[lastCopied:segStartByte])
				}
				out.WriteString("[REDACTED]")
				if iv.end+1 < len(segOffsets) {
					out.WriteString(", ")
					lastCopied = segOffsets[iv.end+1].start
				} else {
					lastCopied = len(listStr)
				}
			}
		}
	}
	if !changed {
		return "", 0, false
	}
	if lastCopied < len(listStr) {
		out.WriteString(listStr[lastCopied:])
	}
	return head + invalidKeysMarker + lead + out.String(), consumedExtra, true
}

func isStrictConfmapErrorHeaderLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	if rest, ok := cutExporterErrorPrefix(trimmed); ok {
		trimmed = strings.TrimSpace(rest)
	} else {
		trimmed = strings.TrimPrefix(trimmed, "Error: ")
	}
	if strings.HasPrefix(trimmed, "* ") ||
		strings.HasPrefix(trimmed, "error decoding '") ||
		strings.HasPrefix(trimmed, "error unmarshaling ") {
		return true
	}
	if len(trimmed) > 0 && trimmed[0] == '\'' {
		if endQuote := strings.IndexByte(trimmed[1:], '\''); endQuote >= 0 {
			sec := trimmed[1 : 1+endQuote]
			after := trimmed[2+endQuote:]
			if strings.HasPrefix(after, " ") || strings.HasPrefix(after, ": ") {
				return true
			}
			secParts := strings.Split(sec, ".")
			if sec == "" || sec == "exporters" || isKnownDirectSectionChild(secParts[0]) {
				if strings.Contains(after, "': got '") || strings.Contains(after, "decoding failed") || strings.Contains(after, "unexpected ") || strings.Contains(after, "has invalid keys:") {
					return true
				}
			}
			if _, isTop := bigQueryConfigTopLevelSections[secParts[0]]; isTop {
				if strings.Contains(after, "': got '") || strings.Contains(after, "decoding failed") || strings.Contains(after, "unexpected ") || strings.Contains(after, "has invalid keys:") {
					return true
				}
			}
		}
	}
	return false
}

func isConfmapSpanBoundaryAtTail(prefixLines, lines []string, contStartIdx, tailPos int) bool {
	tailLen := len(prefixLines) + max(0, len(lines)-contStartIdx)
	if tailPos < 0 || tailPos >= tailLen {
		return true
	}
	tailAt := func(p int) string {
		if p < len(prefixLines) {
			return prefixLines[p]
		}
		return lines[contStartIdx+p-len(prefixLines)]
	}
	if strings.TrimSpace(tailAt(tailPos)) == "" {
		for m := tailPos + 1; m < tailLen; m++ {
			cand := tailAt(m)
			if strings.TrimSpace(cand) == "" {
				continue
			}
			return isStrictConfmapErrorHeaderLine(cand)
		}
		return true
	}
	return isStrictConfmapErrorHeaderLine(tailAt(tailPos))
}

func redactConfmapGotExpectedLinesFrom(
	firstLine string,
	prefixLines, lines []string,
	contStartIdx int,
	leafKeys []string,
) (collapsed string, tailConsumed int, matched bool, ambiguous bool) {
	line := firstLine
	tailLen := len(prefixLines) + max(0, len(lines)-contStartIdx)
	tailAt := func(p int) string {
		if p < len(prefixLines) {
			return prefixLines[p]
		}
		return lines[contStartIdx+p-len(prefixLines)]
	}
	for _, leaf := range leafKeys {
		if leaf == "" {
			continue
		}
		needle := "for '" + leaf + "': got '"
		idx := strings.Index(line, needle)
		if idx < 0 {
			continue
		}
		valStart := idx + len(needle)
		hasBest := false
		bestEndTail := -1
		bestEndOffset := -1
		if endRel := strings.LastIndex(line[valStart:], "' value expected "); endRel >= 0 {
			hasBest = true
			bestEndOffset = valStart + endRel
		}
		for k := 0; k < tailLen; k++ {
			if hasBest && isConfmapSpanBoundaryAtTail(prefixLines, lines, contStartIdx, k) {
				break
			}
			if endRel := strings.LastIndex(tailAt(k), "' value expected "); endRel >= 0 {
				hasBest = true
				bestEndTail = k
				bestEndOffset = endRel
			}
		}
		if !hasBest {
			// Ambiguous or unclosed multiline "got '" boundary: fail closed rather
			// than leaving trailing lines unredacted.
			return line[:valStart] + "[REDACTED]'", tailLen, true, true
		}
		var suffix string
		if bestEndTail < 0 {
			suffix = line[bestEndOffset:]
		} else {
			suffix = tailAt(bestEndTail)[bestEndOffset:]
		}
		return line[:valStart] + "[REDACTED]" + suffix, bestEndTail + 1, true, false
	}
	return line, 0, false, false
}

func redactEarliestDurationClause(line string, searchFrom int) (out string, nextSearch int, matched bool, ambiguous bool) {
	const (
		unknownUnitPrefix         = `time: unknown unit "`
		unknownUnitRedactedPrefix = `time: unknown unit [REDACTED] in duration "`
		inDurationPrefix          = ` in duration "`
		inDurationRedactedPrefix  = ` in duration [REDACTED]`
		redactedUnknownClause     = `[REDACTED] in duration [REDACTED]`
	)
	bestIdx := -1
	bestKind := ""
	for _, cand := range []string{
		unknownUnitPrefix,
		unknownUnitRedactedPrefix,
		`time: invalid duration "`,
		`time: missing unit in duration "`,
	} {
		if rel := strings.Index(line[searchFrom:], cand); rel >= 0 {
			pos := searchFrom + rel
			if bestIdx < 0 || pos < bestIdx {
				bestIdx = pos
				bestKind = cand
			}
		}
	}
	if bestIdx < 0 {
		return line, len(line), false, false
	}
	valStart := bestIdx + len(bestKind)
	switch bestKind {
	case unknownUnitPrefix:
		unitEndRel := diagredact.FindClosingDoubleQuote(line[valStart:])
		if unitEndRel < 0 {
			return line[:valStart-1] + "[REDACTED]", len(line), true, true
		}
		afterUnit := line[valStart+unitEndRel+1:]
		if strings.HasPrefix(afterUnit, inDurationRedactedPrefix) {
			out = line[:valStart-1] + redactedUnknownClause + afterUnit[len(inDurationRedactedPrefix):]
			return out, valStart - 1 + len(redactedUnknownClause), true, false
		}
		if !strings.HasPrefix(afterUnit, inDurationPrefix) {
			return line[:valStart-1] + "[REDACTED]", len(line), true, true
		}
		origStart := valStart + unitEndRel + 1 + len(inDurationPrefix)
		origEndRel := diagredact.FindClosingDoubleQuote(line[origStart:])
		if origEndRel < 0 {
			return line[:valStart-1] + "[REDACTED]", len(line), true, true
		}
		out = line[:valStart-1] + redactedUnknownClause + line[origStart+origEndRel+1:]
		return out, valStart - 1 + len(redactedUnknownClause), true, false
	case unknownUnitRedactedPrefix:
		origEndRel := diagredact.FindClosingDoubleQuote(line[valStart:])
		if origEndRel < 0 {
			return line[:bestIdx+len("time: unknown unit ")] + redactedUnknownClause, len(line), true, true
		}
		out = line[:valStart-1] + "[REDACTED]" + line[valStart+origEndRel+1:]
		return out, valStart - 1 + len("[REDACTED]"), true, false
	default:
		endRel := diagredact.FindClosingDoubleQuote(line[valStart:])
		if endRel < 0 {
			// Go's time.quote never emits raw newlines, so an unclosed quote here means
			// upstream error truncation (e.g. mapstructure wrapTimeParseDurationError) or
			// an unexpected span; fail closed immediately instead of scanning sibling lines.
			return line[:valStart-1] + "[REDACTED]", len(line), true, true
		}
		out = line[:valStart-1] + "[REDACTED]" + line[valStart+endRel+1:]
		return out, valStart - 1 + len("[REDACTED]"), true, false
	}
}

func redactConfmapDurationLine(cur string) (collapsed string, matched bool, ambiguous bool) {
	anyMatched := false
	for searchFrom := 0; searchFrom < len(cur); {
		next, nextPos, hit, ambig := redactEarliestDurationClause(cur, searchFrom)
		if !hit {
			break
		}
		anyMatched = true
		cur = next
		if ambig {
			return cur, true, true
		}
		searchFrom = nextPos
	}
	return cur, anyMatched, false
}

func redactConfmapDurationLines(lines []string, startIdx int) (collapsed string, consumedExtra int, matched bool, ambiguous bool) {
	if startIdx < 0 || startIdx >= len(lines) {
		return "", 0, false, false
	}
	collapsed, matched, ambiguous = redactConfmapDurationLine(lines[startIdx])
	return collapsed, 0, matched, ambiguous
}

func scrubInterpolatedError(rawNode, resolvedNode any, err error) error {
	return scrubInterpolatedErrorWithScope(nil, rawNode, resolvedNode, err)
}

// scrubInterpolatedErrorWithScope redacts env-resolved operands inside err
// while scoping replacements to the matching config section and path.
// Validator diagnostics are expected to render user-controlled values quoted
// or in parentheses; validators formatting bare "%s" values for interpolated
// strings must handle suppression explicitly at the call site.
func scrubInterpolatedErrorWithScope(scopePrefix []string, rawNode, resolvedNode any, err error) error {
	return scrubInterpolatedErrorWithScopeAndForceLookup(scopePrefix, rawNode, resolvedNode, err, false, nil)
}

func scrubInterpolatedErrorWithScopeAndForce(scopePrefix []string, rawNode, resolvedNode any, err error, forceAll bool) error {
	return scrubInterpolatedErrorWithScopeAndForceLookup(scopePrefix, rawNode, resolvedNode, err, forceAll, nil)
}

func emitPathIdentAndDotTokensWithSets(s string, start int, exactRuns map[string]struct{}, visit func(string)) int {
	i := start
	for i < len(s) && isPathIdentOrDotByte(s[i]) {
		i++
	}
	run := strings.Trim(s[start:i], ".")
	if run != "" {
		visit(run)
		if exactRuns != nil {
			exactRuns[run] = struct{}{}
		}
		if strings.ContainsRune(run, '.') {
			for _, seg := range strings.Split(run, ".") {
				if seg != "" {
					visit(seg)
				}
			}
		}
	}
	return i
}

func visitQuotedTokenBodyWithSets(inner string, sets *lineTokenMatchSets, recordExactRuns bool, visit func(string)) {
	var exactRuns map[string]struct{}
	if sets != nil && recordExactRuns {
		exactRuns = sets.exactRuns
	}
	nextCloseBracket := -2
	for j := 0; j < len(inner); {
		if isPathIdentOrDotByte(inner[j]) {
			j = emitPathIdentAndDotTokensWithSets(inner, j, exactRuns, visit)
			continue
		}
		if inner[j] == '[' {
			if nextCloseBracket != -1 && nextCloseBracket <= j {
				if rel := strings.IndexByte(inner[j+1:], ']'); rel >= 0 {
					nextCloseBracket = j + 1 + rel
				} else {
					nextCloseBracket = -1
				}
			}
			if nextCloseBracket >= 0 {
				if endRel := nextCloseBracket - (j + 1); endRel > 0 {
					bracketed := inner[j+1 : j+1+endRel]
					visit(bracketed)
					if sets != nil && recordExactRuns {
						sets.brackets[bracketed] = struct{}{}
					}
					if trimmed := strings.TrimSpace(bracketed); trimmed != "" && trimmed != bracketed {
						visit(trimmed)
					}
					if strings.HasPrefix(bracketed, `"`) && strings.HasSuffix(bracketed, `"`) {
						if unq, err := strconv.Unquote(bracketed); err == nil && unq != "" {
							visit(unq)
						}
					}
					for k := 0; k < len(bracketed); {
						if isPathIdentOrDotByte(bracketed[k]) {
							k = emitPathIdentAndDotTokensWithSets(bracketed, k, exactRuns, visit)
							continue
						}
						k++
					}
					j += 1 + endRel + 1
					continue
				}
			}
		}
		j++
	}
}

const invalidKeysMarker = "has invalid keys:"

func findUnquotedInvalidKeysMarker(s string) int {
	if !strings.Contains(s, invalidKeysMarker) {
		return -1
	}
	nextCloseBracket := -2
	noMoreDoubleQuote := false
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], invalidKeysMarker) {
			return i
		}
		switch s[i] {
		case '"':
			if noMoreDoubleQuote {
				i++
				continue
			}
			if endRel := diagredact.FindClosingDoubleQuote(s[i+1:]); endRel >= 0 {
				i += 1 + endRel + 1
				continue
			}
			noMoreDoubleQuote = true
			i++
		case '[':
			if nextCloseBracket != -1 && nextCloseBracket <= i {
				if rel := strings.IndexByte(s[i+1:], ']'); rel >= 0 {
					nextCloseBracket = i + 1 + rel
				} else {
					nextCloseBracket = -1
				}
			}
			if nextCloseBracket >= 0 {
				i = nextCloseBracket + 1
				continue
			}
			i++
		case '\'', '`':
			q := s[i]
			j := i + 1
			innerNextClose := nextCloseBracket
			for j < len(s) {
				if s[j] == '[' {
					if innerNextClose != -1 && innerNextClose <= j {
						if rel := strings.IndexByte(s[j+1:], ']'); rel >= 0 {
							innerNextClose = j + 1 + rel
						} else {
							innerNextClose = -1
						}
					}
					if innerNextClose >= 0 {
						j = innerNextClose + 1
						continue
					}
				}
				if s[j] == q {
					break
				}
				j++
			}
			if j < len(s) && s[j] == q {
				nextCloseBracket = innerNextClose
				i = j + 1
				continue
			}
			i++
		default:
			i++
		}
	}
	return -1
}

func extractLineLookupTokens(s string, visit func(string)) {
	extractLineLookupTokensWithSets(s, nil, visit)
}

func extractLineLookupTokensWithSets(s string, sets *lineTokenMatchSets, visit func(string)) {
	var topExactRuns map[string]struct{}
	if sets != nil {
		topExactRuns = sets.exactRuns
	}
	nextCloseBracket := -2
	nextOpenBracket := -2
	noMoreDoubleQuote := false
	for i := 0; i < len(s); {
		if isPathIdentOrDotByte(s[i]) {
			i = emitPathIdentAndDotTokensWithSets(s, i, topExactRuns, visit)
			continue
		}
		switch s[i] {
		case '[':
			if nextCloseBracket != -1 && nextCloseBracket <= i {
				if rel := strings.IndexByte(s[i+1:], ']'); rel >= 0 {
					nextCloseBracket = i + 1 + rel
				} else {
					nextCloseBracket = -1
				}
			}
			if nextOpenBracket != -1 && nextOpenBracket <= i {
				if rel := strings.IndexByte(s[i+1:], '['); rel >= 0 {
					nextOpenBracket = i + 1 + rel
				} else {
					nextOpenBracket = -1
				}
			}
			if nextCloseBracket >= 0 {
				if endRel := nextCloseBracket - (i + 1); endRel > 0 {
					hasNestedOpen := nextOpenBracket > i && nextOpenBracket < nextCloseBracket
					// Skip hashing long nested unclosed '[' prefixes while always
					// emitting innermost brackets and normal bracketed keys in O(N).
					if !hasNestedOpen || endRel <= 128 {
						bracketed := s[i+1 : i+1+endRel]
						visit(bracketed)
						if sets != nil {
							sets.brackets[bracketed] = struct{}{}
						}
						if trimmed := strings.TrimSpace(bracketed); trimmed != "" && trimmed != bracketed {
							visit(trimmed)
						}
					}
				}
			}
			i++
		case '"':
			if noMoreDoubleQuote {
				i++
				continue
			}
			if endRel := diagredact.FindClosingDoubleQuote(s[i+1:]); endRel >= 0 {
				rawTok := s[i : i+1+endRel+1]
				inner := s[i+1 : i+1+endRel]
				if inner != "" {
					visit(inner)
					visitQuotedTokenBodyWithSets(inner, sets, true, visit)
					if strings.ContainsRune(inner, '\\') {
						if unq, err := strconv.Unquote(rawTok); err == nil && unq != "" && unq != inner {
							visit(unq)
							if sets != nil && strconv.Quote(unq) == rawTok {
								sets.quotedUnq[unq] = struct{}{}
							}
							visitQuotedTokenBodyWithSets(unq, sets, false, visit)
						}
					} else if sets != nil && strconv.Quote(inner) == rawTok {
						sets.quotedUnq[inner] = struct{}{}
					}
				}
				i += 1 + endRel + 1
				continue
			}
			noMoreDoubleQuote = true
			i++
		case '\'', '`':
			q := s[i]
			if endRel := strings.IndexByte(s[i+1:], q); endRel >= 0 {
				inner := s[i+1 : i+1+endRel]
				if inner != "" {
					visit(inner)
					if sets != nil && q == '\'' {
						sets.singleQuotes[inner] = struct{}{}
					}
					visitQuotedTokenBodyWithSets(inner, sets, true, visit)
				}
				i += 1 + endRel + 1
				continue
			}
			i++
		default:
			if s[i] != ' ' && s[i] != '\t' && s[i] != ':' && s[i] != ',' && s[i] != '(' && s[i] != ')' && s[i] != ']' {
				start := i
				for i < len(s) && !isPathIdentOrDotByte(s[i]) && s[i] != ' ' && s[i] != '\t' && s[i] != '\'' && s[i] != '"' && s[i] != '`' && s[i] != '[' && s[i] != ']' && s[i] != ',' && s[i] != ':' && s[i] != '(' && s[i] != ')' {
					i++
				}
				if i > start {
					visit(s[start:i])
				} else {
					i++
				}
				continue
			}
			i++
		}
	}
	if idx := findUnquotedInvalidKeysMarker(s); idx >= 0 {
		tail := strings.TrimPrefix(s[idx+len(invalidKeysMarker):], " ")
		if tail != "" {
			for part := range strings.SplitSeq(tail, ", ") {
				if part != "" {
					visit(part)
					if trimmed := strings.TrimSpace(part); trimmed != "" && trimmed != part {
						visit(trimmed)
					}
				}
			}
		}
	}
}

func scrubInterpolatedErrorWithScopeAndForceLookup(scopePrefix []string, rawNode, resolvedNode any, err error, forceAll bool, lookupEnv func(string) (string, bool)) error {
	if err == nil {
		return nil
	}
	var entries []interpolatedFieldRedaction
	var invalidGroups []interpolatedInvalidKeyGroup
	appendInterpolatedErrorEntriesWithOptions(rawNode, resolvedNode, scopePrefix, &entries, &invalidGroups, forceAll, false, lookupEnv)
	if len(entries) == 0 && len(invalidGroups) == 0 {
		return err
	}

	var (
		rootIndices     []int
		columnsIndices  []int
		fallbackIndices []int
	)
	byLeafKey := make(map[string][]int, len(entries))
	for i, e := range entries {
		switch {
		case len(e.parts) == 0:
			rootIndices = append(rootIndices, i)
		case len(e.parts) >= 2 && e.leafKey == "columns":
			columnsIndices = append(columnsIndices, i)
		case e.leafKey == "" ||
			strings.ContainsAny(e.leafKey, "\n'\"[],") ||
			!utf8.ValidString(e.leafKey) ||
			strings.TrimSpace(e.leafKey) == "":
			fallbackIndices = append(fallbackIndices, i)
		default:
			byLeafKey[e.leafKey] = append(byLeafKey[e.leafKey], i)
			if trimmedKey := strings.TrimSpace(e.leafKey); trimmedKey != "" && trimmedKey != e.leafKey {
				byLeafKey[trimmedKey] = append(byLeafKey[trimmedKey], i)
			}
		}
	}

	type replacementPair struct {
		target string
		repl   string
	}
	lines := strings.Split(err.Error(), "\n")
	blockScope := slices.Clone(scopePrefix)
	outLines := make([]string, 0, len(lines))
	changed := false
	var (
		keyLineIdx     *invalidKeyLineIndex
		groupMask      []uint64
		groupMaskGen   uint64
		matchingGroups []interpolatedInvalidKeyGroup
	)
	if len(invalidGroups) > 0 {
		groupMask = make([]uint64, len(invalidGroups))
	}
	var queuedLines []string
	for li := 0; len(queuedLines) > 0 || li < len(lines); {
		var (
			line        string
			fromQueue   bool
			curIdx      int
			nextContIdx int
		)
		if len(queuedLines) > 0 {
			fromQueue = true
			line = queuedLines[0]
			queuedLines = queuedLines[1:]
			nextContIdx = li
		} else {
			curIdx = li
			line = lines[li]
			nextContIdx = li + 1
		}
		var lineScope []string
		blockScope, lineScope = updateErrorBlockAndLineScope(line, scopePrefix, blockScope)

		origLine := line
		multiConsumed := false
		searchLine := line
		if invalidIdx := findUnquotedInvalidKeysMarker(line); invalidIdx >= 0 && strings.HasSuffix(strings.TrimSpace(line[:invalidIdx]), "'") {
			invalidHead := line[:invalidIdx]
			groupMaskGen++
			matchingGroups = matchingGroups[:0]
			anyGroupMaxNL := false
			for gi, grp := range invalidGroups {
				if ancestorsMatchScope(grp.parts, invalidHead, lineScope) {
					matchingGroups = append(matchingGroups, grp)
					groupMask[gi] = groupMaskGen
					if grp.maxKeyNewlines > 0 {
						anyGroupMaxNL = true
					}
				}
			}
			if anyGroupMaxNL && keyLineIdx == nil {
				keyLineIdx = buildInvalidKeyLineIndex(lines, 0, invalidGroups)
			}
			var (
				replacedSpan string
				extraLines   int
				hitInvalid   bool
			)
			if !fromQueue {
				replacedSpan, extraLines, hitInvalid = redactInvalidKeyListSpanWithIndex(lines, curIdx, matchingGroups, keyLineIdx, groupMask, groupMaskGen)
			} else {
				replacedSpan, extraLines, hitInvalid = redactInvalidKeyListSpanWithTail(line, queuedLines, lines, nextContIdx, matchingGroups, keyLineIdx, groupMask, groupMaskGen)
			}
			if hitInvalid {
				// Group matching already redacted the invalid-key span in O(K);
				// restrict token lookup to the header so thousands of keys never trigger O(K^2) scans.
				searchLine = invalidHead
				line = replacedSpan
				changed = true
				if extraLines > 0 {
					multiConsumed = true
					switch {
					case !fromQueue:
						nextContIdx = curIdx + 1 + extraLines
					case extraLines <= len(queuedLines):
						queuedLines = queuedLines[extraLines:]
					default:
						nextContIdx += extraLines - len(queuedLines)
						queuedLines = nil
					}
				}
			}
		}

		var sets *lineTokenMatchSets
		if searchLine == line && len(line) > 0 {
			sets = &lineTokenMatchSets{
				quotedUnq:    make(map[string]struct{}),
				brackets:     make(map[string]struct{}),
				singleQuotes: make(map[string]struct{}),
				exactRuns:    make(map[string]struct{}),
				ancestorsOK:  make(map[string]bool),
			}
		}
		candSet := make(map[int]struct{})
		var candIndices []int
		recordCandidate := func(idx int) {
			if _, dup := candSet[idx]; dup {
				return
			}
			candSet[idx] = struct{}{}
			candIndices = append(candIndices, idx)
		}
		for _, idx := range rootIndices {
			recordCandidate(idx)
		}
		for _, idx := range columnsIndices {
			recordCandidate(idx)
		}
		for _, idx := range fallbackIndices {
			recordCandidate(idx)
		}
		extractLineLookupTokensWithSets(searchLine, sets, func(tok string) {
			for _, idx := range byLeafKey[tok] {
				recordCandidate(idx)
			}
		})
		var matchedIndices []int
		for _, idx := range candIndices {
			if entryMatchesLineWithSets(entries[idx], line, lineScope, sets) {
				matchedIndices = append(matchedIndices, idx)
			}
		}
		slices.Sort(matchedIndices)

		seenTargets := make(map[string]struct{})
		seenLeaves := make(map[string]struct{})
		var matchedPairs []replacementPair
		var matchedLeafKeys []string
		for _, idx := range matchedIndices {
			entry := entries[idx]
			if entry.leafKey != "" {
				if _, dup := seenLeaves[entry.leafKey]; !dup {
					seenLeaves[entry.leafKey] = struct{}{}
					matchedLeafKeys = append(matchedLeafKeys, entry.leafKey)
				}
			}
			for i := 0; i < len(entry.replacements); i += 2 {
				tgt := entry.replacements[i]
				if _, dup := seenTargets[tgt]; dup {
					continue
				}
				seenTargets[tgt] = struct{}{}
				matchedPairs = append(matchedPairs, replacementPair{
					target: tgt,
					repl:   entry.replacements[i+1],
				})
			}
		}

		slices.SortFunc(matchedPairs, func(a, b replacementPair) int {
			if len(a.target) != len(b.target) {
				return cmp.Compare(len(b.target), len(a.target))
			}
			return strings.Compare(a.target, b.target)
		})
		var multilinePairs []replacementPair
		var singleLinePairs []replacementPair
		for _, p := range matchedPairs {
			if strings.Contains(p.target, "\n") {
				multilinePairs = append(multilinePairs, p)
			} else {
				singleLinePairs = append(singleLinePairs, p)
			}
		}

		// Run exact multiline and single-line replacements first so spoofed markers
		// inside a known interpolated value (such as "' value expected ",
		// "for '<leaf>': got '...' value expected ", or "time: unknown unit / invalid duration")
		// are consumed cleanly before structural span redactors run.
		availLines := len(queuedLines) + max(0, len(lines)-nextContIdx)
		if len(multilinePairs) > 0 && availLines > 0 {
			maxSpan := 0
			for _, p := range multilinePairs {
				firstLine, _, _ := strings.Cut(p.target, "\n")
				if strings.Contains(line, firstLine) {
					maxSpan = max(maxSpan, strings.Count(p.target, "\n"))
				}
			}
			if maxSpan > 0 {
				qUsed := min(len(queuedLines), maxSpan)
				lUsed := min(max(0, len(lines)-nextContIdx), maxSpan-qUsed)
				spanParts := make([]string, 0, 1+qUsed+lUsed)
				spanParts = append(spanParts, line)
				spanParts = append(spanParts, queuedLines[:qUsed]...)
				spanParts = append(spanParts, lines[nextContIdx:nextContIdx+lUsed]...)
				orderedMulti := make([]string, 0, len(multilinePairs)*2)
				for _, p := range multilinePairs {
					orderedMulti = append(orderedMulti, p.target, p.repl)
				}
				joinedSpan := strings.Join(spanParts, "\n")
				replacedSpan := strings.NewReplacer(orderedMulti...).Replace(joinedSpan)
				if replacedSpan != joinedSpan {
					changed = true
					multiConsumed = true
					replacedParts := strings.Split(replacedSpan, "\n")
					line = replacedParts[0]
					nextContIdx += lUsed
					if len(replacedParts) == 1 {
						queuedLines = queuedLines[qUsed:]
					} else {
						nextQ := make([]string, 0, len(replacedParts)-1+len(queuedLines)-qUsed)
						nextQ = append(nextQ, replacedParts[1:]...)
						nextQ = append(nextQ, queuedLines[qUsed:]...)
						queuedLines = nextQ
					}
				}
			}
		}

		if len(singleLinePairs) > 0 {
			ordered := make([]string, 0, len(singleLinePairs)*2)
			for _, p := range singleLinePairs {
				ordered = append(ordered, p.target, p.repl)
			}
			if replaced := strings.NewReplacer(ordered...).Replace(line); replaced != line {
				line = replaced
				changed = true
			}
		}

		// Collapse remaining confmap "got '...' value expected " and
		// "time: ... duration \"...\"" spans within genuine confmap error blocks.
		collapsed, tailConsumed, matchedGot, ambiguousGot := redactConfmapGotExpectedLinesFrom(line, queuedLines, lines, nextContIdx, matchedLeafKeys)
		if ambiguousGot {
			return errors.New("decoding collector config failed (redacted interpolated value)")
		}
		if matchedGot && tailConsumed > 0 {
			changed = true
			multiConsumed = true
			line = collapsed
			if tailConsumed <= len(queuedLines) {
				queuedLines = queuedLines[tailConsumed:]
			} else {
				nextContIdx += tailConsumed - len(queuedLines)
				queuedLines = nil
			}
		} else if matchedGot {
			line = collapsed
		}

		if len(matchedPairs) > 0 || len(matchedLeafKeys) > 0 {
			durCollapsed, durMatched, durAmbig := redactConfmapDurationLine(line)
			if durAmbig || (!durMatched && len(multilinePairs) > 0 && strings.HasSuffix(strings.TrimSpace(line), "time: invalid duration")) {
				return errors.New("decoding collector config failed (redacted interpolated value)")
			}
			if durMatched {
				line = durCollapsed
			}
		}

		if line != origLine || multiConsumed {
			changed = true
		}
		outLines = append(outLines, line)
		li = nextContIdx
	}
	if !changed {
		return err
	}
	return errors.New(strings.Join(outLines, "\n"))
}

func validateCollectorWriteLimits(w bigqueryexporter.WriteConfig, mask collectorWriteInterpMask) error {
	if w.StreamPoolSize < 1 || w.StreamPoolSize > 16 {
		if mask.streamPoolSize {
			return errors.New("effective write.stream_pool_size must be between 1 and 16")
		}
		return fmt.Errorf("effective write.stream_pool_size %d must be between 1 and 16", w.StreamPoolSize)
	}
	if w.ConnectionPoolSize < 1 || w.ConnectionPoolSize > 16 {
		if mask.connectionPoolSize {
			return errors.New("effective write.connection_pool_size must be between 1 and 16")
		}
		return fmt.Errorf("effective write.connection_pool_size %d must be between 1 and 16", w.ConnectionPoolSize)
	}
	if w.MaxInflightRequests < 1 || w.MaxInflightRequests > MaxBenchmarkInflightRequests {
		if mask.maxInflightRequests {
			return fmt.Errorf("effective write.max_inflight_requests must be between 1 and %d", MaxBenchmarkInflightRequests)
		}
		return fmt.Errorf("effective write.max_inflight_requests %d must be between 1 and %d", w.MaxInflightRequests, MaxBenchmarkInflightRequests)
	}
	if w.MaxRequestBytes <= 0 {
		if mask.maxRequestBytes {
			return errors.New("effective write.max_request_bytes must be > 0")
		}
		return fmt.Errorf("effective write.max_request_bytes %d must be > 0", w.MaxRequestBytes)
	}
	if w.Compression != "" && w.Compression != "gzip" {
		if mask.compression {
			return errors.New(`write.compression must be empty or "gzip"`)
		}
		return fmt.Errorf(`write.compression %q must be empty or "gzip"`, w.Compression)
	}
	return nil
}
