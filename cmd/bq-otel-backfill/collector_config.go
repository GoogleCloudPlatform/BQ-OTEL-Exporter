// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/collector/confmap"
	"go.yaml.in/yaml/v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

const (
	// maxCollectorConfigBytes bounds Collector YAML reads, supporting pipes
	// such as /dev/stdin while preventing unbounded memory allocation.
	maxCollectorConfigBytes = 4 << 20
	maxEnvExpansionBytes    = 4 << 20
	maxEnvExpansionRounds   = 16
	// maxExpandedYAMLNodes caps total YAML nodes visited while resolving
	// anchors and aliases so exponential alias bombs fail cleanly.
	maxExpandedYAMLNodes = 25_000
	maxEchoedSchemeBytes = 32
)

var (
	envVarNamePattern        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	providerReferencePattern = regexp.MustCompile(`(?s)^([A-Za-z][A-Za-z0-9+.-]+):(.*)$`)
	durationType             = reflect.TypeFor[time.Duration]()
)

// LoadedCollectorConfig holds the selected BigQuery exporter configuration
// decoded from an OpenTelemetry Collector YAML document.
type LoadedCollectorConfig struct {
	ExporterID string
	Exporter   *bigqueryexporter.Config
}

// LoadCollectorConfig reads an OpenTelemetry Collector YAML file (or pipe such
// as /dev/stdin) and decodes the selected bigquery exporter block via
// go.opentelemetry.io/collector/confmap into *bigqueryexporter.Config.
func LoadCollectorConfig(path, exporterID string) (*LoadedCollectorConfig, error) {
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, 0) {
		return nil, errors.New("invalid -config: path must not be blank or contain NUL bytes")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening -config %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat -config %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("reading -config %q: path is a directory", path)
	}
	return LoadCollectorConfigReader(f, path, exporterID)
}

// LoadCollectorConfigReader decodes the selected bigquery exporter block from
// an io.Reader carrying an OpenTelemetry Collector YAML document.
func LoadCollectorConfigReader(r io.Reader, sourceName, exporterID string) (*LoadedCollectorConfig, error) {
	if exporterID != "" {
		if err := validateBigQueryComponentID(exporterID); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(r, maxCollectorConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading -config %q: %w", sourceName, err)
	}
	if int64(len(data)) > maxCollectorConfigBytes {
		return nil, fmt.Errorf("reading -config %q: content exceeds maximum size of %d bytes", sourceName, maxCollectorConfigBytes)
	}

	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parsing -config %q: empty YAML document", sourceName)
		}
		return nil, fmt.Errorf("parsing -config %q: %s", sourceName, describeYAMLError(err))
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing -config %q: %s", sourceName, describeYAMLError(err))
	} else if err == nil {
		return nil, fmt.Errorf("parsing -config %q: expected a single YAML document", sourceName)
	}

	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("parsing -config %q: top-level YAML node must be a mapping", sourceName)
	}
	root := doc.Content[0]

	exportersNode, ok, err := findMappingValue(root, "exporters")
	if err != nil {
		return nil, fmt.Errorf("parsing -config %q: %w", sourceName, err)
	}
	if !ok || exportersNode.Kind == yaml.ScalarNode && exportersNode.Tag == "!!null" {
		return nil, fmt.Errorf("parsing -config %q: missing exporters section", sourceName)
	}
	if exportersNode.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("parsing -config %q: exporters must be a mapping", sourceName)
	}

	selectedID, selectedNode, err := selectBigQueryExporter(exportersNode, exporterID)
	if err != nil {
		return nil, fmt.Errorf("in -config %q: %w", sourceName, err)
	}

	rawMap := map[string]any{}
	if selectedNode != nil && (selectedNode.Kind != yaml.ScalarNode || selectedNode.Tag != "!!null") {
		if selectedNode.Kind == yaml.AliasNode {
			unwrapped, uerr := unwrapAlias(selectedNode)
			if uerr != nil {
				return nil, fmt.Errorf("in -config %q: %w", sourceName, uerr)
			}
			selectedNode = unwrapped
		}
		if selectedNode.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("in -config %q: exporters.%s must be a mapping", sourceName, selectedID)
		}
		budget := maxExpandedYAMLNodes
		expanded, err := decodeAndExpandNode(selectedNode, selectedID, map[*yaml.Node]struct{}{}, &budget)
		if err != nil {
			return nil, fmt.Errorf("in -config %q: %w", sourceName, err)
		}
		m, ok := expanded.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("in -config %q: exporters.%s must be a mapping", sourceName, selectedID)
		}
		rawMap = m
	}

	coerced, _ := coerceExpandedForType(rawMap, reflect.TypeFor[bigqueryexporter.Config]()).(map[string]any)
	expCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
	if !ok {
		return nil, errors.New("unexpected bigquery exporter default config type")
	}
	if err := confmap.NewFromStringMap(coerced).Unmarshal(expCfg); err != nil {
		return nil, fmt.Errorf("decoding exporters.%s in -config %q: %s", selectedID, sourceName, sanitizeConfmapError(err))
	}

	return &LoadedCollectorConfig{
		ExporterID: selectedID,
		Exporter:   expCfg,
	}, nil
}

func validateBigQueryComponentID(id string) error {
	if id == "bigquery" {
		return nil
	}
	rest, ok := strings.CutPrefix(id, "bigquery/")
	if !ok || rest == "" || strings.Contains(rest, "/") || strings.TrimSpace(rest) != rest || strings.ContainsAny(rest, " \t\r\n") {
		return fmt.Errorf("invalid -exporter %q: expected \"bigquery\" or \"bigquery/<name>\"", id)
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < 0x20 || rest[i] == 0x7f {
			return fmt.Errorf("invalid -exporter %q: component name must not contain control characters", id)
		}
	}
	return nil
}

func isBigQueryComponentID(id string) bool {
	return id == "bigquery" || strings.HasPrefix(id, "bigquery/")
}

func findMappingValue(m *yaml.Node, key string) (*yaml.Node, bool, error) {
	seen := map[string]struct{}{}
	var found *yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		kNode, vNode := m.Content[i], m.Content[i+1]
		if kNode.Kind != yaml.ScalarNode {
			continue
		}
		if _, dup := seen[kNode.Value]; dup {
			return nil, false, fmt.Errorf("duplicate YAML key %q at line %d", kNode.Value, kNode.Line)
		}
		seen[kNode.Value] = struct{}{}
		if kNode.Value == key {
			found = vNode
		}
	}
	return found, found != nil, nil
}

func selectBigQueryExporter(exportersNode *yaml.Node, exporterID string) (string, *yaml.Node, error) {
	seen := map[string]struct{}{}
	candidates := map[string]*yaml.Node{}
	var ids []string

	for i := 0; i+1 < len(exportersNode.Content); i += 2 {
		kNode, vNode := exportersNode.Content[i], exportersNode.Content[i+1]
		if kNode.Kind != yaml.ScalarNode {
			return "", nil, fmt.Errorf("non-scalar key in exporters at line %d", kNode.Line)
		}
		id := kNode.Value
		if _, dup := seen[id]; dup {
			return "", nil, fmt.Errorf("duplicate exporter key %q at line %d", id, kNode.Line)
		}
		seen[id] = struct{}{}
		if isBigQueryComponentID(id) {
			candidates[id] = vNode
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)

	if exporterID != "" {
		node, ok := candidates[exporterID]
		if !ok {
			if len(ids) == 0 {
				return "", nil, fmt.Errorf("exporter %q not found (no bigquery exporters configured)", exporterID)
			}
			return "", nil, fmt.Errorf("exporter %q not found (available bigquery exporters: %s)", exporterID, strings.Join(ids, ", "))
		}
		return exporterID, node, nil
	}

	switch len(ids) {
	case 0:
		return "", nil, errors.New("no bigquery exporter found under exporters")
	case 1:
		return ids[0], candidates[ids[0]], nil
	default:
		return "", nil, fmt.Errorf("multiple bigquery exporters found (%s); specify one with -exporter=<id>", strings.Join(ids, ", "))
	}
}

// expandedString marks a scalar string produced by expanding a ${...}
// environment reference so struct-guided coercion can parse bool/int/float
// targets while preserving literal strings and numeric strings for string
// targets.
type expandedString string

func unwrapAlias(node *yaml.Node) (*yaml.Node, error) {
	seen := map[*yaml.Node]struct{}{}
	cur := node
	for cur != nil && cur.Kind == yaml.AliasNode {
		if _, dup := seen[cur]; dup {
			return nil, errors.New("circular YAML alias reference")
		}
		seen[cur] = struct{}{}
		cur = cur.Alias
	}
	return cur, nil
}

func decodeAndExpandNode(node *yaml.Node, fieldPath string, activeAliases map[*yaml.Node]struct{}, nodeBudget *int) (any, error) {
	if node == nil {
		return nil, nil
	}
	if *nodeBudget <= 0 {
		return nil, fmt.Errorf("%s: YAML alias expansion exceeded maximum node limit (%d)", fieldPath, maxExpandedYAMLNodes)
	}
	*nodeBudget--

	if node.Kind == yaml.AliasNode {
		target := node.Alias
		if target == nil {
			return nil, fmt.Errorf("%s: unresolved YAML alias at line %d", fieldPath, node.Line)
		}
		if _, cyclic := activeAliases[target]; cyclic {
			return nil, fmt.Errorf("%s: circular YAML alias at line %d", fieldPath, node.Line)
		}
		activeAliases[target] = struct{}{}
		val, err := decodeAndExpandNode(target, fieldPath, activeAliases, nodeBudget)
		delete(activeAliases, target)
		return val, err
	}
	if node.Anchor != "" {
		if _, alreadyActive := activeAliases[node]; !alreadyActive {
			activeAliases[node] = struct{}{}
			defer delete(activeAliases, node)
		}
	}
	switch node.Kind {
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		seen := make(map[string]struct{}, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode, vNode := node.Content[i], node.Content[i+1]
			if kNode.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("%s: non-scalar mapping key at line %d", fieldPath, kNode.Line)
			}
			key := kNode.Value
			if _, dup := seen[key]; dup {
				return nil, fmt.Errorf("%s: duplicate key %q at line %d", fieldPath, key, kNode.Line)
			}
			seen[key] = struct{}{}
			val, err := decodeAndExpandNode(vNode, fieldPath+"."+key, activeAliases, nodeBudget)
			if err != nil {
				return nil, err
			}
			out[key] = val
		}
		return out, nil

	case yaml.SequenceNode:
		out := make([]any, 0, len(node.Content))
		for i, elem := range node.Content {
			val, err := decodeAndExpandNode(elem, fmt.Sprintf("%s[%d]", fieldPath, i), activeAliases, nodeBudget)
			if err != nil {
				return nil, err
			}
			out = append(out, val)
		}
		return out, nil

	case yaml.ScalarNode:
		var decoded any
		if err := node.Decode(&decoded); err != nil {
			return nil, fmt.Errorf("%s at line %d: %s", fieldPath, node.Line, describeYAMLError(err))
		}
		s, ok := decoded.(string)
		if !ok {
			return decoded, nil
		}
		expanded, wasEnvRef, err := expandCollectorString(s)
		if err != nil {
			return nil, fmt.Errorf("%s at line %d: %w", fieldPath, node.Line, err)
		}
		if wasEnvRef {
			return expandedString(expanded), nil
		}
		return expanded, nil

	default:
		return nil, fmt.Errorf("%s: unsupported YAML node kind at line %d", fieldPath, node.Line)
	}
}

type textSpan struct {
	text    string
	fromEnv bool
}

// expandCollectorString expands Collector ${env:NAME}, ${env:NAME:-default},
// ${NAME}, and $$ escapes. Environment values are preserved verbatim (their
// own $$ sequences and ${...} tokens are neither unescaped nor re-expanded).
// It reports whether any ${...} reference was expanded.
func expandCollectorString(input string) (string, bool, error) {
	if !strings.ContainsRune(input, '$') {
		return input, false, nil
	}

	// Track whether the entire input is a single unescaped ${...} expression
	// so struct-guided scalar coercion applies cleanly to typed fields.
	spans := []textSpan{{text: input, fromEnv: false}}
	anyExpanded := false

	for round := range maxEnvExpansionRounds {
		_ = round
		next, changed, err := expandOneRound(spans)
		if err != nil {
			return "", false, err
		}
		if !changed {
			var b strings.Builder
			for _, sp := range next {
				if sp.fromEnv {
					b.WriteString(sp.text)
				} else {
					b.WriteString(strings.ReplaceAll(sp.text, "$$", "$"))
				}
			}
			return b.String(), anyExpanded, nil
		}
		anyExpanded = true
		total := 0
		for _, sp := range next {
			total += len(sp.text)
		}
		if total > maxEnvExpansionBytes {
			return "", false, fmt.Errorf("environment variable expansion exceeded %d bytes", maxEnvExpansionBytes)
		}
		spans = next
	}
	return "", false, errors.New("environment variable expansion exceeded maximum nesting depth")
}

// expandOneRound expands the first innermost unescaped ${...} inside non-env
// spans. Template spans may be stitched around already-resolved env values
// when a nested reference like ${env:PREFIX_${env:SUFFIX}} resolves inner
// parts first.
func expandOneRound(spans []textSpan) ([]textSpan, bool, error) {
	// Flatten into a single view with a per-byte mask marking bytes that came
	// from env values so template $$ escapes and braces can be distinguished
	// from env-provided bytes.
	var buf strings.Builder
	var fromEnv []bool
	for _, sp := range spans {
		buf.WriteString(sp.text)
		for range len(sp.text) {
			fromEnv = append(fromEnv, sp.fromEnv)
		}
	}
	s := buf.String()

	openIdx, closeIdx, found := findInnermostReference(s, fromEnv)
	if !found {
		return spans, false, nil
	}

	expr := s[openIdx+2 : closeIdx]
	exprMask := fromEnv[openIdx+2 : closeIdx]
	val, valMask, err := resolveEnvReference(expr, exprMask)
	if err != nil {
		return nil, false, err
	}

	var out []textSpan
	out = appendMaskedSpans(out, s[:openIdx], fromEnv[:openIdx])
	out = appendMaskedSpans(out, val, valMask)
	out = appendMaskedSpans(out, s[closeIdx+1:], fromEnv[closeIdx+1:])
	return out, true, nil
}

func appendMaskedSpans(dst []textSpan, s string, mask []bool) []textSpan {
	if len(s) == 0 {
		return dst
	}
	start := 0
	for i := 1; i <= len(s); i++ {
		if i == len(s) || mask[i] != mask[start] {
			dst = append(dst, textSpan{text: s[start:i], fromEnv: mask[start]})
			start = i
		}
	}
	return dst
}

type openBrace struct {
	openIdx int
	escaped bool
}

// findInnermostReference scans s forward in O(n) time for the first unescaped
// template "${...}" reference whose opening "${" and closing "}" both come from
// the YAML template (never from an already-expanded env value). Escaped
// "$${...}" pairs are matched and popped cleanly so inner escaped references
// and env-injected "}" bytes never prematurely close an outer "${...}".
func findInnermostReference(s string, fromEnv []bool) (openIdx, closeIdx int, ok bool) {
	var stack []openBrace
	for i := 0; i < len(s); {
		if fromEnv[i] {
			i++
			continue
		}
		switch s[i] {
		case '$':
			j := i
			for j < len(s) && s[j] == '$' && !fromEnv[j] {
				j++
			}
			if j < len(s) && s[j] == '{' && !fromEnv[j] {
				dollars := j - i
				stack = append(stack, openBrace{
					openIdx: j - 1,
					escaped: dollars%2 == 0,
				})
				i = j + 1
				continue
			}
			i = j
		case '}':
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if !top.escaped {
					return top.openIdx, i, true
				}
			}
			i++
		default:
			i++
		}
	}
	return 0, 0, false
}

func resolveEnvReference(expr string, exprMask []bool) (string, []bool, error) {
	if expr == "" {
		return "", nil, errors.New("empty ${} reference")
	}

	// Match Collector confmap URI parsing: prepend "env:" only when the
	// reference contains no ":" (so ${NAME} works, while scheme-less
	// ${NAME:-default} is rejected just as in Collector confmap).
	uri := expr
	schemePrefixLen := 0
	if !strings.Contains(uri, ":") {
		uri = "env:" + uri
		schemePrefixLen = len("env:")
	}
	parts := providerReferencePattern.FindStringSubmatch(uri)
	if parts == nil {
		return "", nil, errors.New("malformed ${...} reference")
	}
	scheme, opaque := parts[1], parts[2]
	if scheme != "env" {
		if len(scheme) > maxEchoedSchemeBytes {
			return "", nil, errors.New("unsupported config provider (only ${env:...} is supported)")
		}
		return "", nil, fmt.Errorf("unsupported config provider %q (only ${env:...} is supported)", scheme)
	}

	opaqueOffset := len(scheme) + 1 - schemePrefixLen
	opaqueMask := exprMask[opaqueOffset:]

	name, defVal, hasDefault := strings.Cut(opaque, ":-")
	if !envVarNamePattern.MatchString(name) {
		return "", nil, errors.New("invalid environment variable name in ${...} reference")
	}
	// Match Collector confmap env provider semantics: default applies only when
	// the environment variable is unset; a set-but-empty value resolves to "".
	if val, ok := os.LookupEnv(name); ok {
		mask := make([]bool, len(val))
		for i := range mask {
			mask[i] = true
		}
		return val, mask, nil
	}
	if hasDefault {
		defOffset := len(name) + len(":-")
		return defVal, opaqueMask[defOffset:], nil
	}
	return "", nil, fmt.Errorf("environment variable %q is not set", name)
}

// coerceExpandedForType walks decoded YAML values alongside the target Go
// struct type so values produced by ${env:...} expansion decode cleanly into
// bool, int, and float fields under confmap's strict typing, while keeping
// string/configopaque.String fields (including numeric strings) as strings.
func coerceExpandedForType(val any, target reflect.Type) any {
	for target != nil && target.Kind() == reflect.Pointer {
		target = target.Elem()
	}
	switch v := val.(type) {
	case expandedString:
		s := string(v)
		if target == nil || target == durationType {
			return s
		}
		switch target.Kind() {
		case reflect.Bool:
			if b, err := strconv.ParseBool(strings.TrimSpace(s)); err == nil {
				return b
			}
		case reflect.Int64:
			if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
				return n
			}
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32:
			if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, target.Bits()); err == nil {
				return int(n)
			}
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, target.Bits()); err == nil {
				return n
			}
		case reflect.Float32, reflect.Float64:
			if f, err := strconv.ParseFloat(strings.TrimSpace(s), target.Bits()); err == nil {
				return f
			}
		}
		return s

	case map[string]any:
		fieldTypes := structFieldTypes(target)
		var elemType reflect.Type
		if target != nil && target.Kind() == reflect.Map {
			elemType = target.Elem()
		}
		out := make(map[string]any, len(v))
		for k, item := range v {
			ft := fieldTypes[k]
			if ft == nil {
				ft = elemType
			}
			out[k] = coerceExpandedForType(item, ft)
		}
		return out

	case []any:
		var elemType reflect.Type
		if target != nil && target.Kind() == reflect.Slice {
			elemType = target.Elem()
		}
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = coerceExpandedForType(item, elemType)
		}
		return out

	default:
		return val
	}
}

func structFieldTypes(t reflect.Type) map[string]reflect.Type {
	if t == nil || t.Kind() != reflect.Struct {
		return nil
	}
	out := make(map[string]reflect.Type, t.NumField())
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("mapstructure")
		if tag == "-" {
			continue
		}
		parts := strings.Split(tag, ",")
		if slices.Contains(parts[1:], "squash") {
			for k, ft := range structFieldTypes(f.Type) {
				out[k] = ft
			}
			continue
		}
		name := parts[0]
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
	return out
}

// describeYAMLError formats a yaml/v3 error without echoing raw YAML lines or
// scalar values that might contain credentials or secrets.
func describeYAMLError(err error) string {
	var typeErr *yaml.TypeError
	if errors.As(err, &typeErr) {
		return fmt.Sprintf("invalid YAML types (%d errors)", len(typeErr.Errors))
	}
	msg := err.Error()
	if lineIdx := strings.Index(msg, "line "); lineIdx >= 0 {
		rest := msg[lineIdx+len("line "):]
		end := 0
		for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		if end > 0 {
			return fmt.Sprintf("invalid YAML syntax near line %s", rest[:end])
		}
	}
	return "invalid YAML syntax"
}

// sanitizeConfmapError strips raw decoded values (", value: ...") and any
// multiline continuation lines that belong to those values from
// mapstructure/confmap errors so secret values such as credentials.json or
// multiline PEM keys are never echoed to stderr or logs.
func sanitizeConfmapError(err error) string {
	rawLines := strings.Split(err.Error(), "\n")
	out := make([]string, 0, len(rawLines))
	droppingValue := false
	for _, line := range rawLines {
		if droppingValue {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "* ") || strings.HasPrefix(trimmed, "decoding failed") {
				droppingValue = false
			} else {
				continue
			}
		}
		if idx := strings.Index(line, ", value:"); idx >= 0 {
			out = append(out, line[:idx])
			droppingValue = true
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}
