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
	"strings"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/confmap"
	"go.yaml.in/yaml/v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/backfill"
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

// LoadCollectorConfigOptions customizes Collector YAML loading.
type LoadCollectorConfigOptions struct {
	// OverriddenFlags names CLI flags explicitly set on the command line
	// (such as "project", "dataset", "traces-table", "credentials-file", or
	// "bigquery-endpoint"). YAML keys overridden by those flags are skipped
	// without expanding ${...} references or decoding their values.
	OverriddenFlags map[string]bool
	// DisableRedaction is true when the CLI explicitly disabled redaction
	// (such as -redact=false), causing all YAML redaction.* keys to be skipped
	// without expanding ${...} references or decoding their values.
	DisableRedaction bool
	// Signal selects the backfill signal ("traces", "logs", "metrics", or
	// "auto"/""). When set to a single signal, unselected signal sections in
	// YAML are skipped without expanding ${...} references.
	Signal string
}

// consumedFieldScope describes which keys of a bigquery exporter YAML mapping
// bq-otel-backfill actually consumes after accounting for CLI overrides.
// Only keys matching this scope have ${...} references expanded and decoded.
type consumedFieldScope struct {
	leaf     bool
	children map[string]consumedFieldScope
}

func signalSelected(signal, target string) bool {
	return signal == "" || signal == backfill.SignalAuto || signal == target ||
		(signal != backfill.SignalTraces && signal != backfill.SignalLogs && signal != backfill.SignalMetrics)
}

func cliRedactionEnabled(opts LoadCollectorConfigOptions) bool {
	if opts.DisableRedaction {
		return false
	}
	isSet := func(name string) bool { return opts.OverriddenFlags[name] }
	return isSet("redact") ||
		isSet("redact-keys") ||
		isSet("redact-disable-default-keys") ||
		isSet("redact-value-pattern") ||
		isSet("redact-mask-replacement") ||
		isSet("redact-log-body")
}

func backfillConsumedScope(opts LoadCollectorConfigOptions, yamlRedactionEnabled bool) consumedFieldScope {
	isSet := func(name string) bool { return opts.OverriddenFlags[name] }

	top := map[string]consumedFieldScope{}
	if !isSet("project") {
		top["project"] = consumedFieldScope{leaf: true}
	}
	if !isSet("dataset") {
		top["dataset"] = consumedFieldScope{leaf: true}
	}

	if signalSelected(opts.Signal, backfill.SignalTraces) && !isSet("traces-table") {
		top["traces"] = consumedFieldScope{
			children: map[string]consumedFieldScope{
				"table": {leaf: true},
			},
		}
	}

	if signalSelected(opts.Signal, backfill.SignalLogs) {
		logsChildren := map[string]consumedFieldScope{
			"synthesize_insert_id": {leaf: true},
		}
		if !isSet("logs-table") {
			logsChildren["table"] = consumedFieldScope{leaf: true}
		}
		if !isSet("log-name-attribute") {
			logsChildren["log_name_attribute"] = consumedFieldScope{leaf: true}
		}
		if !isSet("insert-id-attribute") {
			logsChildren["insert_id_attribute"] = consumedFieldScope{leaf: true}
		}
		top["logs"] = consumedFieldScope{children: logsChildren}
	}

	if signalSelected(opts.Signal, backfill.SignalMetrics) && !isSet("metrics-table") {
		top["metrics"] = consumedFieldScope{
			children: map[string]consumedFieldScope{
				"table": {leaf: true},
			},
		}
	}

	if !isSet("stream-pool-size") {
		top["write"] = consumedFieldScope{
			children: map[string]consumedFieldScope{
				"stream_pool_size": {leaf: true},
			},
		}
	}

	top["limits"] = consumedFieldScope{
		children: map[string]consumedFieldScope{
			"max_attribute_count":     {leaf: true},
			"max_event_count":         {leaf: true},
			"max_link_count":          {leaf: true},
			"max_nesting_depth":       {leaf: true},
			"max_collection_size":     {leaf: true},
			"max_attribute_key_bytes": {leaf: true},
			"max_value_bytes":         {leaf: true},
			"on_oversize":             {leaf: true},
		},
	}

	if !opts.DisableRedaction {
		cliEnabled := cliRedactionEnabled(opts)
		redactChildren := map[string]consumedFieldScope{}
		if !cliEnabled {
			redactChildren["enabled"] = consumedFieldScope{leaf: true}
		}
		if cliEnabled || yamlRedactionEnabled {
			if !isSet("redact-keys") {
				redactChildren["blocked_keys"] = consumedFieldScope{leaf: true}
			}
			if !isSet("redact-disable-default-keys") {
				redactChildren["disable_default_keys"] = consumedFieldScope{leaf: true}
			}
			if !isSet("redact-value-pattern") {
				redactChildren["blocked_value_patterns"] = consumedFieldScope{leaf: true}
			}
			if !isSet("redact-mask-replacement") {
				redactChildren["mask_replacement"] = consumedFieldScope{leaf: true}
			}
			if !isSet("redact-log-body") {
				redactChildren["redact_log_body"] = consumedFieldScope{leaf: true}
			}
			// No flag sets these, so they are read whenever redaction is on.
			redactChildren["hmac_key"] = consumedFieldScope{leaf: true}
			redactChildren["hmac_key_id"] = consumedFieldScope{leaf: true}
			redactChildren["pseudonymize_keys"] = consumedFieldScope{leaf: true}
			redactChildren["parse_json_strings"] = consumedFieldScope{leaf: true}
			redactChildren["max_json_parse_bytes"] = consumedFieldScope{leaf: true}
			redactChildren["max_json_parse_depth"] = consumedFieldScope{leaf: true}
		}
		if len(redactChildren) > 0 {
			top["redaction"] = consumedFieldScope{children: redactChildren}
		}
	}

	credsChildren := map[string]consumedFieldScope{
		"sts_audience": {leaf: true},
	}
	if !isSet("quota-project") {
		credsChildren["quota_project"] = consumedFieldScope{leaf: true}
	}
	if !isSet("universe-domain") {
		credsChildren["universe_domain"] = consumedFieldScope{leaf: true}
	}
	if !isSet("credentials-file") && !isSet("impersonate-service-account") {
		credsChildren["file"] = consumedFieldScope{leaf: true}
		credsChildren["json"] = consumedFieldScope{leaf: true}
		credsChildren["impersonate_service_account"] = consumedFieldScope{leaf: true}
		credsChildren["impersonate_delegates"] = consumedFieldScope{leaf: true}
	}
	top["credentials"] = consumedFieldScope{children: credsChildren}

	if !isSet("bigquery-endpoint") {
		top["endpoint"] = consumedFieldScope{
			children: map[string]consumedFieldScope{
				"url":                    {leaf: true},
				"insecure":               {leaf: true},
				"without_authentication": {leaf: true},
				"tls":                    {leaf: true},
			},
		}
	}

	return consumedFieldScope{children: top}
}

// LoadCollectorConfig reads an OpenTelemetry Collector YAML file (or pipe such
// as /dev/stdin) and decodes the consumed keys of the selected bigquery
// exporter block via go.opentelemetry.io/collector/confmap into
// *bigqueryexporter.Config.
func LoadCollectorConfig(path, exporterID string) (*LoadedCollectorConfig, error) {
	return LoadCollectorConfigWithOptions(path, exporterID, LoadCollectorConfigOptions{})
}

// LoadCollectorConfigWithOptions reads an OpenTelemetry Collector YAML file
// (or pipe such as /dev/stdin) and decodes only the keys of the selected
// bigquery exporter block consumed by bq-otel-backfill that are not overridden
// by opts.OverriddenFlags.
func LoadCollectorConfigWithOptions(path, exporterID string, opts LoadCollectorConfigOptions) (*LoadedCollectorConfig, error) {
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
	return LoadCollectorConfigReaderWithOptions(f, path, exporterID, opts)
}

// LoadCollectorConfigReader decodes the consumed keys of the selected bigquery
// exporter block from an io.Reader carrying an OpenTelemetry Collector YAML
// document.
func LoadCollectorConfigReader(r io.Reader, sourceName, exporterID string) (*LoadedCollectorConfig, error) {
	return LoadCollectorConfigReaderWithOptions(r, sourceName, exporterID, LoadCollectorConfigOptions{})
}

// LoadCollectorConfigReaderWithOptions decodes only the consumed, non-overridden
// keys of the selected bigquery exporter block from r.
func LoadCollectorConfigReaderWithOptions(r io.Reader, sourceName, exporterID string, opts LoadCollectorConfigOptions) (*LoadedCollectorConfig, error) {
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
	normExporterID := ""
	if exporterID != "" {
		normExporterID, _ = normalizeComponentID(exporterID)
	}
	affectsSelectedExporter := func(exporterSeg string) bool {
		normSeg, _ := normalizeComponentID(exporterSeg)
		if normSeg == "" {
			return true
		}
		if normExporterID != "" {
			return normSeg == normExporterID
		}
		return isBigQueryComponentID(normSeg)
	}
	if err := rejectConfmapDelimiterKeys(root, "top-level config", func(key string) bool {
		seg, rest, ok := strings.Cut(key, confmap.KeyDelimiter)
		if !ok || seg != "exporters" {
			return false
		}
		exporterSeg, _, _ := strings.Cut(rest, confmap.KeyDelimiter)
		return affectsSelectedExporter(exporterSeg)
	}); err != nil {
		return nil, fmt.Errorf("parsing -config %q: %w", sourceName, err)
	}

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
	if err := rejectConfmapDelimiterKeys(exportersNode, "exporters", func(key string) bool {
		exporterSeg, _, ok := strings.Cut(key, confmap.KeyDelimiter)
		if !ok {
			return false
		}
		return affectsSelectedExporter(exporterSeg)
	}); err != nil {
		return nil, fmt.Errorf("in -config %q: %w", sourceName, err)
	}

	selectedID, selectedNode, err := selectBigQueryExporter(exportersNode, exporterID)
	if err != nil {
		return nil, fmt.Errorf("in -config %q: %w", sourceName, err)
	}

	rootType := reflect.TypeFor[bigqueryexporter.Config]()
	var scope consumedFieldScope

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
		if !opts.OverriddenFlags["bigquery-endpoint"] {
			if err := checkRawEndpointTLS(selectedNode, selectedID); err != nil {
				return nil, fmt.Errorf("in -config %q: %w", sourceName, err)
			}
		}
		if err := checkRawRouting(selectedNode, selectedID); err != nil {
			return nil, fmt.Errorf("in -config %q: %w", sourceName, err)
		}
		yamlRedactEnabled, err := resolveYAMLRedactionEnabled(selectedNode, selectedID, opts)
		if err != nil {
			return nil, fmt.Errorf("in -config %q: %w", sourceName, err)
		}
		scope = backfillConsumedScope(opts, yamlRedactEnabled)
		budget := maxExpandedYAMLNodes
		expanded, err := decodeAndExpandScopedNode(selectedNode, rootType, scope, selectedID, map[*yaml.Node]struct{}{}, &budget, true)
		if err != nil {
			return nil, fmt.Errorf("in -config %q: %w", sourceName, err)
		}
		m, ok := expanded.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("in -config %q: exporters.%s must be a mapping", sourceName, selectedID)
		}
		rawMap = m
	} else {
		scope = backfillConsumedScope(opts, false)
	}

	coercedAny, err := coerceExpandedForTypeScoped(rawMap, rootType, scope, selectedID)
	if err != nil {
		return nil, fmt.Errorf("in -config %q: %w", sourceName, err)
	}
	coerced, _ := coercedAny.(map[string]any)
	expCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
	if !ok {
		return nil, errors.New("unexpected bigquery exporter default config type")
	}
	if err := confmap.NewFromStringMap(coerced).Unmarshal(expCfg); err != nil {
		return nil, fmt.Errorf("decoding exporters.%s in -config %q: %s", selectedID, sourceName, sanitizeConfmapError(err))
	}
	if !opts.OverriddenFlags["bigquery-endpoint"] && expCfg.Endpoint.HasTLSConfig() {
		return nil, fmt.Errorf("in -config %q: exporters.%s.endpoint.tls is set, which bq-otel-backfill does not support; pass -bigquery-endpoint to override the endpoint block", sourceName, selectedID)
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

func normalizeComponentID(raw string) (string, bool) {
	var cid component.ID
	if err := cid.UnmarshalText([]byte(raw)); err == nil {
		return cid.String(), true
	}
	return strings.TrimSpace(raw), false
}

func isBigQueryComponentID(id string) bool {
	norm, _ := normalizeComponentID(id)
	return norm == "bigquery" || strings.HasPrefix(norm, "bigquery/")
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
	budget := maxExpandedYAMLNodes
	entries, err := flattenMappingEntries(exportersNode, "exporters", map[*yaml.Node]struct{}{}, &budget)
	if err != nil {
		return "", nil, err
	}

	seen := map[string]struct{}{}
	candidates := map[string]*yaml.Node{}
	var ids []string

	for _, entry := range entries {
		kNode, vNode := entry.keyNode, entry.valNode
		id, _ := normalizeComponentID(kNode.Value)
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
		normTarget, _ := normalizeComponentID(exporterID)
		node, ok := candidates[normTarget]
		if !ok {
			if len(ids) == 0 {
				return "", nil, fmt.Errorf("exporter %q not found (no bigquery exporters configured)", exporterID)
			}
			return "", nil, fmt.Errorf("exporter %q not found (available bigquery exporters: %s)", exporterID, strings.Join(ids, ", "))
		}
		return normTarget, node, nil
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

// expandedString marks a scalar string produced by expanding a whole-value
// ${...} environment reference so struct-guided coercion can YAML-decode
// non-string targets (slices, maps, structs, booleans, numbers) matching
// Collector confmap while preserving raw strings verbatim for string and
// configopaque.String targets.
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

type mappingEntry struct {
	keyNode *yaml.Node
	valNode *yaml.Node
}

// flattenMappingEntries resolves explicit keys and YAML 1.1 merge keys
// (<<: *anchor / <<: [*a, *b]) in a MappingNode while rejecting duplicate
// explicit keys and bounding alias cycles/expansion. Explicit keys take
// precedence over merged keys, and earlier entries in a merge sequence take
// precedence over later ones.
func flattenMappingEntries(
	m *yaml.Node,
	fieldPath string,
	activeAliases map[*yaml.Node]struct{},
	nodeBudget *int,
) ([]mappingEntry, error) {
	explicitSeen := make(map[string]struct{}, len(m.Content)/2)
	entries := make([]mappingEntry, 0, len(m.Content)/2)
	var mergeNodes []*yaml.Node
	sawMerge := false

	for i := 0; i+1 < len(m.Content); i += 2 {
		kNode, vNode := m.Content[i], m.Content[i+1]
		if kNode.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("%s: non-scalar mapping key at line %d", fieldPath, kNode.Line)
		}
		if kNode.Tag != "" && kNode.Tag != "!!str" && kNode.Tag != "!!merge" {
			return nil, fmt.Errorf("%s: unsupported YAML key tag %q at line %d", fieldPath, kNode.Tag, kNode.Line)
		}
		if kNode.Tag == "!!merge" {
			if sawMerge {
				return nil, fmt.Errorf("%s: duplicate key %q at line %d", fieldPath, kNode.Value, kNode.Line)
			}
			sawMerge = true
			mergeNodes = append(mergeNodes, vNode)
			continue
		}
		key := kNode.Value
		if _, dup := explicitSeen[key]; dup {
			return nil, fmt.Errorf("%s: duplicate key %q at line %d", fieldPath, key, kNode.Line)
		}
		explicitSeen[key] = struct{}{}
		entries = append(entries, mappingEntry{keyNode: kNode, valNode: vNode})
	}

	if len(mergeNodes) == 0 {
		return entries, nil
	}

	mergedSeen := make(map[string]struct{}, len(explicitSeen))
	for k := range explicitSeen {
		mergedSeen[k] = struct{}{}
	}

	var mergeTarget func(n *yaml.Node, allowSeq bool) error
	mergeTarget = func(n *yaml.Node, allowSeq bool) error {
		if n == nil {
			return nil
		}
		if *nodeBudget <= 0 {
			return fmt.Errorf("%s: YAML alias expansion exceeded maximum node limit (%d)", fieldPath, maxExpandedYAMLNodes)
		}
		*nodeBudget--

		if n.Kind == yaml.AliasNode {
			targetNode := n.Alias
			if targetNode == nil {
				return fmt.Errorf("%s: unresolved YAML alias at line %d", fieldPath, n.Line)
			}
			if _, cyclic := activeAliases[targetNode]; cyclic {
				return fmt.Errorf("%s: circular YAML alias at line %d", fieldPath, n.Line)
			}
			activeAliases[targetNode] = struct{}{}
			err := mergeTarget(targetNode, allowSeq)
			delete(activeAliases, targetNode)
			return err
		}
		if n.Anchor != "" {
			if _, alreadyActive := activeAliases[n]; !alreadyActive {
				activeAliases[n] = struct{}{}
				defer delete(activeAliases, n)
			}
		}
		switch n.Kind {
		case yaml.MappingNode:
			subEntries, err := flattenMappingEntries(n, fieldPath, activeAliases, nodeBudget)
			if err != nil {
				return err
			}
			for _, e := range subEntries {
				if _, exists := mergedSeen[e.keyNode.Value]; exists {
					continue
				}
				mergedSeen[e.keyNode.Value] = struct{}{}
				entries = append(entries, e)
			}
			return nil
		case yaml.SequenceNode:
			if !allowSeq {
				return fmt.Errorf("%s: YAML merge key sequence elements must be mappings at line %d", fieldPath, n.Line)
			}
			for _, elem := range n.Content {
				if err := mergeTarget(elem, false); err != nil {
					return err
				}
			}
			return nil
		default:
			return fmt.Errorf("%s: YAML merge key requires a mapping or sequence of mappings at line %d", fieldPath, n.Line)
		}
	}

	for _, mn := range mergeNodes {
		if err := mergeTarget(mn, true); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

// resolveDelimitedField resolves a key (including confmap "::"-delimited flat
// paths such as "redaction::blocked_keys" or "sending_queue::queue_size")
// against the target Go struct type and consumedFieldScope.
func resolveDelimitedField(
	target reflect.Type,
	scope consumedFieldScope,
	key string,
) (consumed, known bool, leafType reflect.Type, leafScope consumedFieldScope) {
	segments := strings.Split(key, confmap.KeyDelimiter)
	curType := target
	curScope := scope
	for _, seg := range segments {
		if seg == "" {
			return false, false, nil, consumedFieldScope{}
		}
		for curType != nil && curType.Kind() == reflect.Pointer {
			curType = curType.Elem()
		}
		if curScope.leaf {
			if curType == nil {
				continue
			}
			switch curType.Kind() {
			case reflect.Struct:
				ft, ok := structFieldTypes(curType)[seg]
				if !ok {
					return false, false, nil, consumedFieldScope{}
				}
				curType = ft
			case reflect.Map:
				curType = curType.Elem()
			default:
				return false, false, nil, consumedFieldScope{}
			}
			continue
		}

		knownFields := structFieldTypes(curType)
		ft, isKnown := knownFields[seg]
		childScope, isConsumed := curScope.children[seg]
		if isConsumed {
			curType = ft
			curScope = childScope
			continue
		}
		if isKnown {
			return false, true, nil, consumedFieldScope{}
		}
		return false, false, nil, consumedFieldScope{}
	}
	return true, true, curType, curScope
}

// checkRawEndpointTLS inspects the raw YAML of the selected bigquery exporter
// block (including confmap "::"-delimited keys, YAML aliases, and merge keys)
// for any configured endpoint.tls setting BEFORE ${env:...} expansion. This
// ensures configs referencing unset pod-only environment variables or external
// providers inside endpoint.tls still fail closed with the clear
// unsupported-endpoint.tls error without dereferencing or echoing inline PEM
// secrets.
func checkRawEndpointTLS(selectedNode *yaml.Node, selectedID string) error {
	budget := maxExpandedYAMLNodes
	activeAliases := map[*yaml.Node]struct{}{}
	entries, err := flattenMappingEntries(selectedNode, selectedID, activeAliases, &budget)
	if err != nil {
		return err
	}
	tlsErr := func() error {
		return fmt.Errorf("exporters.%s.endpoint.tls is set, which bq-otel-backfill does not support; pass -bigquery-endpoint to override the endpoint block", selectedID)
	}
	delimTLS := "endpoint" + confmap.KeyDelimiter + "tls"
	delimTLSPrefix := delimTLS + confmap.KeyDelimiter
	subTLSPrefix := "tls" + confmap.KeyDelimiter

	checkTLSBlock := func(vNode *yaml.Node, fieldPath string) error {
		rawVal, err := decodeAndExpandScopedNode(vNode, nil, consumedFieldScope{leaf: true}, fieldPath, activeAliases, &budget, false)
		if err != nil {
			return err
		}
		if rawVal == nil {
			return nil
		}
		mapping, ok := rawVal.(map[string]any)
		if !ok || hasConfiguredTLSValue(mapping) {
			return tlsErr()
		}
		return nil
	}
	checkTLSLeaf := func(vNode *yaml.Node, fieldPath string) error {
		rawVal, err := decodeAndExpandScopedNode(vNode, nil, consumedFieldScope{leaf: true}, fieldPath, activeAliases, &budget, false)
		if err != nil {
			return err
		}
		if hasConfiguredTLSValue(rawVal) {
			return tlsErr()
		}
		return nil
	}

	for _, entry := range entries {
		key := entry.keyNode.Value
		switch {
		case key == delimTLS:
			if err := checkTLSBlock(entry.valNode, selectedID+".endpoint.tls"); err != nil {
				return err
			}
		case strings.HasPrefix(key, delimTLSPrefix):
			if err := checkTLSLeaf(entry.valNode, selectedID+"."+key); err != nil {
				return err
			}
		case key == "endpoint":
			valNode := entry.valNode
			if valNode != nil && valNode.Kind == yaml.AliasNode {
				unwrapped, uerr := unwrapAlias(valNode)
				if uerr != nil {
					return fmt.Errorf("%s.endpoint: %w", selectedID, uerr)
				}
				valNode = unwrapped
			}
			if valNode == nil || valNode.Kind != yaml.MappingNode {
				continue
			}
			subEntries, err := flattenMappingEntries(valNode, selectedID+".endpoint", activeAliases, &budget)
			if err != nil {
				return err
			}
			for _, sub := range subEntries {
				subKey := sub.keyNode.Value
				switch {
				case subKey == "tls":
					if err := checkTLSBlock(sub.valNode, selectedID+".endpoint.tls"); err != nil {
						return err
					}
				case strings.HasPrefix(subKey, subTLSPrefix):
					if err := checkTLSLeaf(sub.valNode, selectedID+".endpoint."+subKey); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// rejectConfmapDelimiterKeys fails closed when a YAML mapping at the root or
// exporters level contains any confmap "::" path delimiter key (directly or
// through YAML merge/alias keys). Those keys can inject routing, project, or
// TLS settings into the selected exporter in Collector confmap resolution while
// bypassing the selected-exporter block inspection performed by backfill.
func rejectConfmapDelimiterKeys(mappingNode *yaml.Node, scope string, shouldReject func(key string) bool) error {
	budget := maxExpandedYAMLNodes
	entries, err := flattenMappingEntries(mappingNode, scope, map[*yaml.Node]struct{}{}, &budget)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if shouldReject(entry.keyNode.Value) {
			return fmt.Errorf("%s contains unsupported confmap path delimiter %q at line %d; write nested YAML mappings instead", scope, confmap.KeyDelimiter, entry.keyNode.Line)
		}
	}
	return nil
}

// checkRawRouting inspects the raw YAML of the selected bigquery exporter block
// (including confmap "::"-delimited keys, YAML aliases, and merge keys) for
// configured dynamic routing BEFORE ${env:...} expansion so bq-otel-backfill
// fails closed rather than silently writing multi-tenant records into the
// single static destination table.
func checkRawRouting(selectedNode *yaml.Node, selectedID string) error {
	budget := maxExpandedYAMLNodes
	activeAliases := map[*yaml.Node]struct{}{}
	entries, err := flattenMappingEntries(selectedNode, selectedID, activeAliases, &budget)
	if err != nil {
		return err
	}
	routingErr := func() error {
		return fmt.Errorf("exporters.%s.routing is configured, which bq-otel-backfill does not support; remove routing from the Collector config or backfill each destination explicitly with -project/-dataset and signal table flags", selectedID)
	}
	delimFromAttr := "routing" + confmap.KeyDelimiter + "from_resource_attribute"
	delimAllowed := "routing" + confmap.KeyDelimiter + "allowed_destinations"
	delimMaxDest := "routing" + confmap.KeyDelimiter + "max_destinations"
	delimIdleTTL := "routing" + confmap.KeyDelimiter + "idle_ttl"

	hasNonEmptyAttr := func(v any) bool {
		switch val := v.(type) {
		case nil:
			return false
		case string:
			return strings.TrimSpace(val) != ""
		default:
			return true
		}
	}
	hasNonEmptyAllowed := func(v any) bool {
		switch val := v.(type) {
		case nil:
			return false
		case []any:
			return len(val) > 0
		case string:
			return strings.TrimSpace(val) != ""
		default:
			return true
		}
	}

	for _, entry := range entries {
		key := entry.keyNode.Value
		switch key {
		case delimFromAttr:
			rawVal, err := decodeAndExpandScopedNode(entry.valNode, nil, consumedFieldScope{leaf: true}, selectedID+"."+key, activeAliases, &budget, false)
			if err != nil {
				return err
			}
			if hasNonEmptyAttr(rawVal) {
				return routingErr()
			}
		case delimAllowed:
			rawVal, err := decodeAndExpandScopedNode(entry.valNode, nil, consumedFieldScope{leaf: true}, selectedID+"."+key, activeAliases, &budget, false)
			if err != nil {
				return err
			}
			if hasNonEmptyAllowed(rawVal) {
				return routingErr()
			}
		case delimMaxDest, delimIdleTTL:
			// Pool-tuning defaults are inactive when dynamic routing is disabled;
			// allow flat confmap-delimited keys to match nested routing: parity.
		case "routing":
			valNode := entry.valNode
			if valNode != nil && valNode.Kind == yaml.AliasNode {
				unwrapped, uerr := unwrapAlias(valNode)
				if uerr != nil {
					return fmt.Errorf("%s.routing: %w", selectedID, uerr)
				}
				valNode = unwrapped
			}
			if valNode == nil || (valNode.Kind == yaml.ScalarNode && valNode.Tag == "!!null") {
				continue
			}
			if valNode.Kind != yaml.MappingNode {
				return routingErr()
			}
			subEntries, err := flattenMappingEntries(valNode, selectedID+".routing", activeAliases, &budget)
			if err != nil {
				return err
			}
			for _, sub := range subEntries {
				subKey := sub.keyNode.Value
				switch subKey {
				case "from_resource_attribute":
					rawVal, err := decodeAndExpandScopedNode(sub.valNode, nil, consumedFieldScope{leaf: true}, selectedID+".routing.from_resource_attribute", activeAliases, &budget, false)
					if err != nil {
						return err
					}
					if hasNonEmptyAttr(rawVal) {
						return routingErr()
					}
				case "allowed_destinations":
					rawVal, err := decodeAndExpandScopedNode(sub.valNode, nil, consumedFieldScope{leaf: true}, selectedID+".routing.allowed_destinations", activeAliases, &budget, false)
					if err != nil {
						return err
					}
					if hasNonEmptyAllowed(rawVal) {
						return routingErr()
					}
				default:
					if strings.HasPrefix(subKey, "from_resource_attribute"+confmap.KeyDelimiter) ||
						strings.HasPrefix(subKey, "allowed_destinations"+confmap.KeyDelimiter) {
						return routingErr()
					}
				}
			}
		default:
			if strings.HasPrefix(key, "routing"+confmap.KeyDelimiter) {
				return routingErr()
			}
		}
	}
	return nil
}

// hasConfiguredTLSValue reports whether a raw YAML value under endpoint.tls
// specifies any non-zero / non-default TLS setting (without expanding ${...}).
func hasConfiguredTLSValue(v any) bool {
	switch val := v.(type) {
	case nil:
		return false
	case bool:
		return val
	case int:
		return val != 0
	case int64:
		return val != 0
	case uint64:
		return val != 0
	case float64:
		return val != 0
	case string:
		if val == "" {
			return false
		}
		if d, err := time.ParseDuration(val); err == nil && d == 0 {
			return false
		}
		return true
	case []any:
		return len(val) > 0
	case map[string]any:
		for _, child := range val {
			if hasConfiguredTLSValue(child) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// resolveYAMLRedactionEnabled evaluates only redaction.enabled (or
// redaction::enabled) before sibling redaction.* keys are expanded, so a YAML
// config with redaction.enabled: false (or omitted, defaulting to false) does
// not eagerly expand unused sibling redaction.* keys.
func resolveYAMLRedactionEnabled(selectedNode *yaml.Node, selectedID string, opts LoadCollectorConfigOptions) (bool, error) {
	if opts.DisableRedaction || cliRedactionEnabled(opts) {
		return false, nil
	}
	budget := maxExpandedYAMLNodes
	activeAliases := map[*yaml.Node]struct{}{}
	entries, err := flattenMappingEntries(selectedNode, selectedID, activeAliases, &budget)
	if err != nil {
		return false, err
	}
	anyEnabled := false
	delimEnabledKey := "redaction" + confmap.KeyDelimiter + "enabled"
	for _, entry := range entries {
		switch entry.keyNode.Value {
		case delimEnabledKey:
			on, err := evalRedactionEnabledNode(entry.valNode, selectedID+".redaction.enabled", activeAliases, &budget)
			if err != nil {
				return false, err
			}
			if on {
				anyEnabled = true
			}
		case "redaction":
			valNode := entry.valNode
			if valNode != nil && valNode.Kind == yaml.AliasNode {
				unwrapped, uerr := unwrapAlias(valNode)
				if uerr != nil {
					return false, fmt.Errorf("%s.redaction: %w", selectedID, uerr)
				}
				valNode = unwrapped
			}
			if valNode == nil || (valNode.Kind == yaml.ScalarNode && valNode.Tag == "!!null") {
				continue
			}
			if valNode.Kind != yaml.MappingNode {
				// Whole-block ${env:...} scalar or type-mismatched node: let
				// scoped decoding expand/decode the whole redaction node.
				return true, nil
			}
			subEntries, err := flattenMappingEntries(valNode, selectedID+".redaction", activeAliases, &budget)
			if err != nil {
				return false, err
			}
			for _, sub := range subEntries {
				if sub.keyNode.Value == "enabled" {
					on, err := evalRedactionEnabledNode(sub.valNode, selectedID+".redaction.enabled", activeAliases, &budget)
					if err != nil {
						return false, err
					}
					if on {
						anyEnabled = true
					}
				}
			}
		}
	}
	return anyEnabled, nil
}

func evalRedactionEnabledNode(
	node *yaml.Node,
	fieldPath string,
	activeAliases map[*yaml.Node]struct{},
	nodeBudget *int,
) (bool, error) {
	val, err := decodeAndExpandScopedNode(node, reflect.TypeFor[bool](), consumedFieldScope{leaf: true}, fieldPath, activeAliases, nodeBudget, true)
	if err != nil {
		return false, err
	}
	coerced, err := coerceExpandedForTypeScoped(val, reflect.TypeFor[bool](), consumedFieldScope{leaf: true}, fieldPath)
	if err != nil {
		return false, err
	}
	b, ok := coerced.(bool)
	return ok && b, nil
}

func decodeAndExpandScopedNode(
	node *yaml.Node,
	target reflect.Type,
	scope consumedFieldScope,
	fieldPath string,
	activeAliases map[*yaml.Node]struct{},
	nodeBudget *int,
	expandEnv bool,
) (any, error) {
	if node == nil {
		return nil, nil
	}
	if *nodeBudget <= 0 {
		return nil, fmt.Errorf("%s: YAML alias expansion exceeded maximum node limit (%d)", fieldPath, maxExpandedYAMLNodes)
	}
	*nodeBudget--

	if node.Kind == yaml.AliasNode {
		targetNode := node.Alias
		if targetNode == nil {
			return nil, fmt.Errorf("%s: unresolved YAML alias at line %d", fieldPath, node.Line)
		}
		if _, cyclic := activeAliases[targetNode]; cyclic {
			return nil, fmt.Errorf("%s: circular YAML alias at line %d", fieldPath, node.Line)
		}
		activeAliases[targetNode] = struct{}{}
		val, err := decodeAndExpandScopedNode(targetNode, target, scope, fieldPath, activeAliases, nodeBudget, expandEnv)
		delete(activeAliases, targetNode)
		return val, err
	}
	if node.Anchor != "" {
		if _, alreadyActive := activeAliases[node]; !alreadyActive {
			activeAliases[node] = struct{}{}
			defer delete(activeAliases, node)
		}
	}
	for target != nil && target.Kind() == reflect.Pointer {
		target = target.Elem()
	}
	switch node.Kind {
	case yaml.MappingNode:
		entries, err := flattenMappingEntries(node, fieldPath, activeAliases, nodeBudget)
		if err != nil {
			return nil, err
		}
		out := make(map[string]any, len(entries))
		for _, entry := range entries {
			key := entry.keyNode.Value
			vNode := entry.valNode
			if !scope.leaf {
				consumed, known, leafType, leafScope := resolveDelimitedField(target, scope, key)
				if !consumed {
					if known {
						// Known bigquery exporter field that is either unused
						// by bq-otel-backfill or overridden by an explicit CLI
						// flag: skip without expanding ${...} or decoding.
						continue
					}
					// Preserve unknown keys with a benign placeholder so
					// confmap.Unmarshal still rejects typos without expanding
					// ${...} references or echoing secret values.
					out[key] = ""
					continue
				}
				val, err := decodeAndExpandScopedNode(vNode, leafType, leafScope, fieldPath+"."+key, activeAliases, nodeBudget, expandEnv)
				if err != nil {
					return nil, err
				}
				out[key] = val
				continue
			}
			val, err := decodeAndExpandScopedNode(vNode, nil, scope, fieldPath+"."+key, activeAliases, nodeBudget, expandEnv)
			if err != nil {
				return nil, err
			}
			out[key] = val
		}
		return out, nil

	case yaml.SequenceNode:
		var elemType reflect.Type
		if target != nil && target.Kind() == reflect.Slice {
			elemType = target.Elem()
		}
		out := make([]any, 0, len(node.Content))
		for i, elem := range node.Content {
			val, err := decodeAndExpandScopedNode(elem, elemType, consumedFieldScope{leaf: true}, fmt.Sprintf("%s[%d]", fieldPath, i), activeAliases, nodeBudget, expandEnv && scope.leaf)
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
		if !ok || !expandEnv {
			return decoded, nil
		}
		expanded, wholeEnvRef, err := expandCollectorString(s)
		if err != nil {
			return nil, fmt.Errorf("%s at line %d: %w", fieldPath, node.Line, err)
		}
		if wholeEnvRef {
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
// It reports whether the entire input was a single unescaped ${...} expression.
func expandCollectorString(input string) (string, bool, error) {
	if !strings.ContainsRune(input, '$') {
		return input, false, nil
	}

	wholeRef := isWholeValueEnvReference(input)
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
			return b.String(), wholeRef && anyExpanded, nil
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

// isWholeValueEnvReference reports whether s is a single unescaped "${...}"
// expression spanning the entire string (with any balanced nested "${...}" or
// escaped "$${...}" pairs inside it).
func isWholeValueEnvReference(s string) bool {
	if len(s) < 3 || s[0] != '$' || s[1] != '{' {
		return false
	}
	var stack []openBrace
	for i := 0; i < len(s); {
		switch s[i] {
		case '$':
			j := i
			for j < len(s) && s[j] == '$' {
				j++
			}
			if j < len(s) && s[j] == '{' {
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
			if len(stack) == 0 {
				return false
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i == len(s)-1
			}
			i++
		default:
			i++
		}
	}
	return false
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
// struct type so whole-value ${env:...} expansions decode via YAML 1.2 for
// non-string targets (slices, maps, structs, booleans, numbers) matching
// Collector confmap.NewRetrievedFromYAML, while keeping string and
// configopaque.String targets (including numeric strings and JSON payloads)
// verbatim.
func coerceExpandedForType(val any, target reflect.Type, fieldPath string) (any, error) {
	return coerceExpandedForTypeScoped(val, target, consumedFieldScope{leaf: true}, fieldPath)
}

func coerceExpandedForTypeScoped(val any, target reflect.Type, scope consumedFieldScope, fieldPath string) (any, error) {
	for target != nil && target.Kind() == reflect.Pointer {
		target = target.Elem()
	}
	switch v := val.(type) {
	case expandedString:
		s := string(v)
		if target != nil && target.Kind() == reflect.String {
			return s, nil
		}
		decoded, err := decodeExpandedYAML(s, target, scope, fieldPath)
		if err != nil {
			return nil, err
		}
		if target != nil && target != durationType && target.Kind() == reflect.Int64 {
			if n, ok := decoded.(int); ok {
				return int64(n), nil
			}
		}
		return decoded, nil

	case map[string]any:
		fieldTypes := structFieldTypes(target)
		var elemType reflect.Type
		if target != nil && target.Kind() == reflect.Map {
			elemType = target.Elem()
		}
		out := make(map[string]any, len(v))
		for k, item := range v {
			var ft reflect.Type
			childScope := consumedFieldScope{leaf: true}
			if strings.Contains(k, confmap.KeyDelimiter) {
				if consumed, _, lt, ls := resolveDelimitedField(target, scope, k); consumed {
					ft = lt
					childScope = ls
				}
			} else {
				ft = fieldTypes[k]
				if ft == nil {
					ft = elemType
				}
				if !scope.leaf {
					if cs, ok := scope.children[k]; ok {
						childScope = cs
					}
				}
			}
			coerced, err := coerceExpandedForTypeScoped(item, ft, childScope, fieldPath+"."+k)
			if err != nil {
				return nil, err
			}
			out[k] = coerced
		}
		return out, nil

	case []any:
		var elemType reflect.Type
		if target != nil && target.Kind() == reflect.Slice {
			elemType = target.Elem()
		}
		out := make([]any, len(v))
		for i, item := range v {
			coerced, err := coerceExpandedForTypeScoped(item, elemType, consumedFieldScope{leaf: true}, fmt.Sprintf("%s[%d]", fieldPath, i))
			if err != nil {
				return nil, err
			}
			out[i] = coerced
		}
		return out, nil

	default:
		return val, nil
	}
}

func decodeExpandedYAML(s string, target reflect.Type, scope consumedFieldScope, fieldPath string) (any, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader([]byte(s)))
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, fmt.Errorf("%s: invalid YAML in expanded environment value: %s", fieldPath, describeYAMLError(err))
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: invalid YAML in expanded environment value: %s", fieldPath, describeYAMLError(err))
	} else if err == nil {
		return nil, fmt.Errorf("%s: expanded environment value must be a single YAML document", fieldPath)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, nil
	}
	budget := maxExpandedYAMLNodes
	return decodeAndExpandScopedNode(doc.Content[0], target, scope, fieldPath, map[*yaml.Node]struct{}{}, &budget, false)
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

// sanitizeConfmapError strips raw decoded values (", value: ...") and parser
// value echoes (such as time.ParseDuration or strconv.NumError payloads) from
// mapstructure/confmap errors so secret values such as credentials.json,
// multiline PEM keys, or multiline secrets containing "* " lines are never
// echoed to stderr or logs.
func sanitizeConfmapError(err error) string {
	leaves := collectLeafErrors(err)
	if len(leaves) == 0 {
		return "invalid exporter configuration"
	}
	sanitized := make([]string, 0, len(leaves))
	for _, leaf := range leaves {
		if msg := sanitizeSingleConfmapError(leaf); msg != "" {
			sanitized = append(sanitized, msg)
		}
	}
	if len(sanitized) == 0 {
		return "invalid exporter configuration"
	}
	if len(sanitized) == 1 {
		return sanitized[0]
	}
	return "decoding failed:\n" + strings.Join(sanitized, "\n")
}

func collectLeafErrors(err error) []error {
	if err == nil {
		return nil
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		var out []error
		for _, child := range multi.Unwrap() {
			out = append(out, collectLeafErrors(child)...)
		}
		return out
	}
	// Walk single-unwrap chains (e.g. mapstructure's "decoding failed due to
	// the following error(s):\n\n%w" wrapper) to reach an inner multi-error so
	// each sub-error is sanitized independently.
	for cur := errors.Unwrap(err); cur != nil; cur = errors.Unwrap(cur) {
		if multi, ok := cur.(interface{ Unwrap() []error }); ok {
			var out []error
			for _, child := range multi.Unwrap() {
				out = append(out, collectLeafErrors(child)...)
			}
			return out
		}
	}
	return []error{err}
}

func sanitizeSingleConfmapError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	// Truncate everything from ", value:" to end-of-string with zero
	// prefix-based resumption so multiline secrets containing "* " or
	// "decoding failed" lines can never bypass redaction.
	if idx := strings.Index(msg, ", value:"); idx >= 0 {
		msg = msg[:idx]
	}
	// Strip echoed duration strings from time.ParseDuration errors (including
	// mapstructure v2.5.0's wrapTimeParseDurationError, which only trims after
	// the last space and can otherwise echo multi-word or multiline secrets).
	for _, prefix := range []string{
		"time: invalid duration",
		"time: missing unit in duration",
		"time: unknown unit",
	} {
		if idx := strings.Index(msg, prefix); idx >= 0 {
			msg = msg[:idx+len(prefix)]
			break
		}
	}
	// Strip quoted values from any strconv.Parse* / strconv.NumError message.
	if idx := strings.Index(msg, ": parsing \""); idx >= 0 {
		msg = msg[:idx] + ": invalid syntax"
	}
	return strings.TrimSpace(msg)
}
