// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"bufio"
	"encoding"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/config/configretry"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"gopkg.in/yaml.v3"
)

// This file is the configuration-surface gate for the v1.0.0 GA configuration freeze.
//
// The live key set is read from the mapstructure tags of Config by reflection
// and its defaults from createDefaultConfig(). Three things must agree with
// it: the golden inventory below, the table in docs/config-inventory.md, and
// the deprecation registry in config_deprecation.go. A key that disappears
// from Config without a deprecatedConfigKeys entry fails here, as does a new
// key that is not inventoried, a documented default that drifted from the
// code, and a deprecation whose migration anchor is missing from
// docs/migration.md.

const (
	modulePath            = "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	configInventoryDoc    = "docs/config-inventory.md"
	migrationGuideDoc     = "docs/migration.md"
	stabilityStable       = "stable"
	stabilityExperimental = "experimental"
	// defaultUnset is how the inventory renders a nil map or slice default.
	defaultUnset = "unset"
	// defaultUpstream is how the inventory renders a block whose keys and
	// defaults are owned by an upstream Collector package.
	defaultUpstream = "see notes"
)

// configKeyInfo is one leaf key as reflected from Config.
type configKeyInfo struct {
	Path    string
	Type    string
	Default string
}

// configKeyGolden is the hand-maintained part of the inventory: the release
// that introduced the key and its stability class. Everything else about a
// key is read from the code.
type configKeyGolden struct {
	Since     string
	Stability string
}

// configInventoryGolden lists every key that has shipped in a tagged release.
// Add a line when a key is added. When a key is renamed or removed, keep its
// line and add a deprecatedConfigKeys entry; once the N+2 removal release has
// shipped, delete both together (keeping any mapstructure:"-" Go struct field
// retained for v1.x apidiff compatibility authorized in retiredGoFields until
// v2.0.0).
//
// Since values come from the tagged history of config.go (v0.0.1 was the first
// tagged release). Stability: "stable" keys keep their meaning and default
// within the v1.x line (never silently broken or removed; breaking Go struct
// removals wait for v2.0.0); "experimental" keys are tuning knobs or newly
// added opt-in options whose defaults, bounds, or output format may change in
// any release with a CHANGELOG entry. Both classes go through the deprecation
// mechanism when renamed or removed.
var configInventoryGolden = map[string]configKeyGolden{
	"timeout":          {Since: "v0.0.1", Stability: stabilityStable},
	"sending_queue":    {Since: "v0.0.1", Stability: stabilityStable},
	"retry_on_failure": {Since: "v0.0.1", Stability: stabilityStable},

	"project":      {Since: "v0.0.1", Stability: stabilityStable},
	"dataset":      {Since: "v0.0.1", Stability: stabilityStable},
	"location":     {Since: "v0.0.1", Stability: stabilityStable},
	"kms_key_name": {Since: "v0.0.1", Stability: stabilityStable},
	"labels":       {Since: "v0.0.1", Stability: stabilityStable},
	"user_agent":   {Since: "v0.4.0", Stability: stabilityStable},

	"traces.table":                     {Since: "v0.0.1", Stability: stabilityStable},
	"traces.partition_granularity":     {Since: "v0.2.0", Stability: stabilityStable},
	"traces.clustering":                {Since: "v0.2.0", Stability: stabilityStable},
	"traces.partition_expiration_days": {Since: "v0.0.1", Stability: stabilityStable},
	"traces.require_partition_filter":  {Since: "v0.0.1", Stability: stabilityStable},
	"traces.kms_key_name":              {Since: "v0.0.1", Stability: stabilityStable},
	"traces.labels":                    {Since: "v0.0.1", Stability: stabilityStable},
	"traces.max_staleness":             {Since: "v0.0.1", Stability: stabilityStable},
	"traces.search_index.columns":      {Since: "v0.2.0", Stability: stabilityStable},
	"traces.search_index.analyzer":     {Since: "v0.2.0", Stability: stabilityStable},

	"logs.table":                     {Since: "v0.0.1", Stability: stabilityStable},
	"logs.partition_granularity":     {Since: "v0.2.0", Stability: stabilityStable},
	"logs.clustering":                {Since: "v0.2.0", Stability: stabilityStable},
	"logs.partition_expiration_days": {Since: "v0.0.1", Stability: stabilityStable},
	"logs.require_partition_filter":  {Since: "v0.0.1", Stability: stabilityStable},
	"logs.kms_key_name":              {Since: "v0.0.1", Stability: stabilityStable},
	"logs.labels":                    {Since: "v0.0.1", Stability: stabilityStable},
	"logs.max_staleness":             {Since: "v0.0.1", Stability: stabilityStable},
	"logs.search_index.columns":      {Since: "v0.2.0", Stability: stabilityStable},
	"logs.search_index.analyzer":     {Since: "v0.2.0", Stability: stabilityStable},
	"logs.log_name_attribute":        {Since: "v0.0.1", Stability: stabilityStable},
	"logs.insert_id_attribute":       {Since: "v0.0.1", Stability: stabilityStable},
	"logs.synthesize_insert_id":      {Since: "v0.2.0", Stability: stabilityStable},

	"metrics.table":                     {Since: "v0.0.1", Stability: stabilityStable},
	"metrics.partition_granularity":     {Since: "v0.2.0", Stability: stabilityStable},
	"metrics.clustering":                {Since: "v0.2.0", Stability: stabilityStable},
	"metrics.partition_expiration_days": {Since: "v0.0.1", Stability: stabilityStable},
	"metrics.require_partition_filter":  {Since: "v0.0.1", Stability: stabilityStable},
	"metrics.kms_key_name":              {Since: "v0.0.1", Stability: stabilityStable},
	"metrics.labels":                    {Since: "v0.0.1", Stability: stabilityStable},
	"metrics.max_staleness":             {Since: "v0.0.1", Stability: stabilityStable},
	"metrics.search_index.columns":      {Since: "v0.2.0", Stability: stabilityStable},
	"metrics.search_index.analyzer":     {Since: "v0.2.0", Stability: stabilityStable},

	"credentials.file":                        {Since: "v0.0.1", Stability: stabilityStable},
	"credentials.json":                        {Since: "v0.0.1", Stability: stabilityStable},
	"credentials.impersonate_service_account": {Since: "v0.0.1", Stability: stabilityStable},
	"credentials.impersonate_delegates":       {Since: "v0.0.1", Stability: stabilityStable},
	"credentials.quota_project":               {Since: "v0.0.1", Stability: stabilityStable},
	"credentials.universe_domain":             {Since: "v0.0.1", Stability: stabilityStable},
	"credentials.sts_audience":                {Since: "v0.3.0", Stability: stabilityStable},

	"endpoint.url":                    {Since: "v0.0.1", Stability: stabilityStable},
	"endpoint.admin_url":              {Since: "v0.0.1", Stability: stabilityStable},
	"endpoint.storage_url":            {Since: "v0.3.0", Stability: stabilityStable},
	"endpoint.insecure":               {Since: "v0.0.1", Stability: stabilityStable},
	"endpoint.without_authentication": {Since: "v0.0.1", Stability: stabilityStable},
	"endpoint.tls":                    {Since: "v0.4.0", Stability: stabilityStable},

	"auto_create.dataset":                {Since: "v0.0.1", Stability: stabilityStable},
	"auto_create.tables":                 {Since: "v0.0.1", Stability: stabilityStable},
	"auto_create.companion_views":        {Since: "v0.0.1", Stability: stabilityStable},
	"auto_create.allow_unprunable_views": {Since: "v0.0.1", Stability: stabilityStable},
	"auto_create.search_indexes":         {Since: "v0.0.1", Stability: stabilityStable},
	"auto_create.companion_tvfs":         {Since: "v0.3.0", Stability: stabilityStable},

	"write.max_request_bytes":     {Since: "v0.0.1", Stability: stabilityStable},
	"write.max_row_bytes":         {Since: "v0.0.1", Stability: stabilityStable},
	"write.max_inflight_requests": {Since: "v0.0.1", Stability: stabilityStable},
	"write.max_inflight_bytes":    {Since: "v0.0.1", Stability: stabilityStable},
	"write.stream_pool_size":      {Since: "v0.0.1", Stability: stabilityStable},
	"write.enable_multiplexing":   {Since: "v0.0.1", Stability: stabilityStable},
	"write.connection_pool_size":  {Since: "v0.0.1", Stability: stabilityStable},
	"write.compression":           {Since: "v0.0.1", Stability: stabilityStable},

	"write.keepalive.time":                  {Since: "v0.0.1", Stability: stabilityStable},
	"write.keepalive.timeout":               {Since: "v0.0.1", Stability: stabilityStable},
	"write.keepalive.permit_without_stream": {Since: "v0.0.1", Stability: stabilityStable},

	"write.backpressure.enabled":               {Since: "v0.0.1", Stability: stabilityExperimental},
	"write.backpressure.min_request_bytes":     {Since: "v0.0.1", Stability: stabilityExperimental},
	"write.backpressure.min_inflight_requests": {Since: "v0.0.1", Stability: stabilityExperimental},
	"write.backpressure.decrease_factor":       {Since: "v0.0.1", Stability: stabilityExperimental},
	"write.backpressure.recovery_interval":     {Since: "v0.0.1", Stability: stabilityExperimental},
	"write.backpressure.latency_threshold":     {Since: "v0.0.1", Stability: stabilityExperimental},

	"limits.max_attribute_count":     {Since: "v0.0.1", Stability: stabilityStable},
	"limits.max_event_count":         {Since: "v0.0.1", Stability: stabilityStable},
	"limits.max_link_count":          {Since: "v0.0.1", Stability: stabilityStable},
	"limits.max_nesting_depth":       {Since: "v0.0.1", Stability: stabilityStable},
	"limits.max_collection_size":     {Since: "v0.0.1", Stability: stabilityStable},
	"limits.max_attribute_key_bytes": {Since: "v0.0.1", Stability: stabilityStable},
	"limits.max_value_bytes":         {Since: "v0.0.1", Stability: stabilityStable},
	"limits.on_oversize":             {Since: "v0.5.0", Stability: stabilityExperimental},

	"quarantine.enabled":                   {Since: "v0.0.1", Stability: stabilityStable},
	"quarantine.table":                     {Since: "v0.0.1", Stability: stabilityStable},
	"quarantine.partition_expiration_days": {Since: "v0.0.1", Stability: stabilityStable},
	"quarantine.require_partition_filter":  {Since: "v0.0.1", Stability: stabilityStable},
	"quarantine.kms_key_name":              {Since: "v0.0.1", Stability: stabilityStable},
	"quarantine.labels":                    {Since: "v0.0.1", Stability: stabilityStable},
	"quarantine.max_staleness":             {Since: "v0.0.1", Stability: stabilityStable},
	"quarantine.metadata_only":             {Since: "v0.0.1", Stability: stabilityStable},
	"quarantine.max_raw_payload_bytes":     {Since: "v0.0.1", Stability: stabilityStable},
	"quarantine.timeout":                   {Since: "v0.0.1", Stability: stabilityStable},

	"offload.enabled":          {Since: "v0.0.1", Stability: stabilityStable},
	"offload.bucket":           {Since: "v0.0.1", Stability: stabilityStable},
	"offload.prefix":           {Since: "v0.0.1", Stability: stabilityStable},
	"offload.authorizer":       {Since: "v0.0.1", Stability: stabilityStable},
	"offload.kms_key_name":     {Since: "v0.4.0", Stability: stabilityStable},
	"offload.min_bytes":        {Since: "v0.0.1", Stability: stabilityStable},
	"offload.max_object_bytes": {Since: "v0.0.1", Stability: stabilityStable},
	"offload.max_concurrency":  {Since: "v0.0.1", Stability: stabilityStable},
	"offload.cache_size":       {Since: "v0.0.1", Stability: stabilityStable},
	"offload.timeout":          {Since: "v0.0.1", Stability: stabilityStable},

	"redaction.enabled":                {Since: "v0.0.1", Stability: stabilityStable},
	"redaction.blocked_keys":           {Since: "v0.0.1", Stability: stabilityStable},
	"redaction.disable_default_keys":   {Since: "v0.0.1", Stability: stabilityStable},
	"redaction.blocked_value_patterns": {Since: "v0.0.1", Stability: stabilityStable},
	"redaction.mask_replacement":       {Since: "v0.0.1", Stability: stabilityStable},
	"redaction.redact_log_body":        {Since: "v0.0.1", Stability: stabilityStable},
	"redaction.hmac_key":               {Since: "v0.5.0", Stability: stabilityExperimental},
	"redaction.hmac_key_id":            {Since: "v0.5.0", Stability: stabilityExperimental},
	"redaction.pseudonymize_keys":      {Since: "v0.5.0", Stability: stabilityExperimental},
	"redaction.parse_json_strings":     {Since: "v0.5.0", Stability: stabilityExperimental},
	"redaction.max_json_parse_bytes":   {Since: "v0.5.0", Stability: stabilityExperimental},
	"redaction.max_json_parse_depth":   {Since: "v0.5.0", Stability: stabilityExperimental},

	"routing.from_resource_attribute": {Since: "v0.5.0", Stability: stabilityExperimental},
	"routing.allowed_destinations":    {Since: "v0.5.0", Stability: stabilityExperimental},
	"routing.max_destinations":        {Since: "v0.5.0", Stability: stabilityExperimental},
	"routing.idle_ttl":                {Since: "v0.5.0", Stability: stabilityExperimental},
}

// TestConfigInventoryGate is the gate CI runs: live keys, golden inventory,
// deprecation registry and both documents must agree.
func TestConfigInventoryGate(t *testing.T) {
	live := liveConfigKeys(t)
	liveByPath := indexConfigKeys(live)

	require.NoError(t, errors.Join(checkConfigInventory(liveByPath, configInventoryGolden, deprecatedConfigKeys, retiredGoFields)...))
	require.NoError(t, errors.Join(checkIgnoredExportedConfigFields(reflect.TypeFor[Config](), deprecatedConfigKeys, retiredGoFields)...))

	doc := parseConfigInventoryDoc(t, readRepoFile(t, configInventoryDoc))
	anchors := markdownAnchors(readRepoFile(t, migrationGuideDoc))
	require.NoError(t, errors.Join(checkConfigInventoryDoc(doc, liveByPath, configInventoryGolden, deprecatedConfigKeys, anchors)...))

	// The count sentence in the prose must match the live table it describes,
	// and every backticked config key in prose must exist on Config (or, inside
	// ## Deprecated keys, match a registered deprecatedConfigKeys OldPath).
	text := string(readRepoFile(t, configInventoryDoc))
	stable, experimental := countLiveStability(liveByPath, configInventoryGolden)
	require.NoError(t, checkConfigInventoryCounts(text, len(live), stable, experimental))
	require.NoError(t, errors.Join(checkDocumentedConfigKeys(liveByPath, deprecatedConfigKeys, retiredGoFields, reflect.TypeFor[Config](), configInventoryDoc, text)...))

	t.Run("rejects_stale_count_sentence", func(t *testing.T) {
		// The live figures still appear elsewhere in the mutated document;
		// only the count sentence may carry them.
		norm := strings.Join(strings.Fields(text), " ")
		stale := strings.Replace(norm,
			fmt.Sprintf("**%d keys**: %d stable and **%d experimental**", len(live), stable, experimental),
			fmt.Sprintf("**%d keys**: %d stable and **%d experimental**", len(live)-1, stable, experimental-1), 1)
		require.NotEqual(t, norm, stale)
		stale += fmt.Sprintf(" %d keys, %d stable, %d experimental", len(live), stable, experimental)
		assert.Error(t, checkConfigInventoryCounts(stale, len(live), stable, experimental))
	})
}

// checkConfigInventoryCounts requires the count sentence of
// docs/config-inventory.md to state the live totals, so a matching figure
// elsewhere in the document cannot stand in for a stale one.
func checkConfigInventoryCounts(doc string, total, stable, experimental int) error {
	want := fmt.Sprintf("**%d keys**: %d stable and **%d experimental**", total, stable, experimental)
	if !strings.Contains(strings.Join(strings.Fields(doc), " "), want) {
		return fmt.Errorf("%s must state the live key counts as %q", configInventoryDoc, want)
	}
	return nil
}

func countLiveStability(live map[string]configKeyInfo, golden map[string]configKeyGolden) (stable, experimental int) {
	for path := range live {
		if golden[path].Stability == stabilityExperimental {
			experimental++
		} else {
			stable++
		}
	}
	return stable, experimental
}

// TestConfigInventoryBetaStabilitySettled enforces the settled v1.0.0 GA
// configuration inventory policy: the 7 write.* transport, pooling, and
// keepalive keys are stable, exactly 17 keys remain experimental at v1.0.0
// (6 write.backpressure.* AIMD keys plus 11 v0.5.0 opt-in keys),
// docs/config-inventory.md records the v1.x stable guarantee and explicit AIMD
// rationale against metadata.yaml metrics, and no doc still labels the 7
// graduated keys as experimental.
func TestConfigInventoryBetaStabilitySettled(t *testing.T) {
	invText := string(readRepoFile(t, configInventoryDoc))
	metaYAML := string(readRepoFile(t, "metadata.yaml"))
	v1Tagged := hasTaggedV100Release(string(readRepoFile(t, "CHANGELOG.md")))
	require.NoError(t, errors.Join(checkSettledExperimentalPolicy(configInventoryGolden, invText, metaYAML, v1Tagged, deprecatedConfigKeys, retiredGoFields, reflect.TypeFor[Config]())...))

	docBodies := map[string]string{
		"README.md":               string(readRepoFile(t, "README.md")),
		"docs/troubleshooting.md": string(readRepoFile(t, "docs/troubleshooting.md")),
		"docs/upstream/contrib-alpha-and-releases.md": string(readRepoFile(t, "docs/upstream/contrib-alpha-and-releases.md")),
		"docs/upstream/contrib-pr-staging.md":         string(readRepoFile(t, "docs/upstream/contrib-pr-staging.md")),
	}
	for name, body := range docBodies {
		require.NoError(t, errors.Join(checkNoGraduatedExperimentalLabels(name, body)...))
	}

	t.Run("rejects_mutations", func(t *testing.T) {
		// Use hermetic pre-freeze golden, inventory, metadata, and struct fixtures
		// so tagging ## [1.0.0], graduating a settled experimental key to stable,
		// retiring a transport key or Go field at N+2, or promoting AIMD metric
		// stability in live repo files never breaks these mutation tests.
		type emptyConfig struct{}
		baseGolden := syntheticV100Golden()
		baseInv := syntheticSettledInventoryDoc()
		baseMeta := syntheticSettledMetadataYAML()
		emptyType := reflect.TypeFor[emptyConfig]()
		activeWriteType := syntheticActiveWriteConfigType()
		require.Empty(t, checkSettledExperimentalPolicy(baseGolden, baseInv, baseMeta, false, nil, nil, emptyType))
		require.Empty(t, checkSettledExperimentalPolicy(baseGolden, baseInv, baseMeta, true, nil, nil, emptyType))

		ungraduated := maps.Clone(baseGolden)
		ungraduated["write.compression"] = configKeyGolden{Since: "v0.0.1", Stability: stabilityExperimental}
		errs := checkSettledExperimentalPolicy(ungraduated, baseInv, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "write.compression")

		extraPreFreezeExperimental := maps.Clone(baseGolden)
		extraPreFreezeExperimental["write.max_row_bytes"] = configKeyGolden{Since: "v0.0.1", Stability: stabilityExperimental}
		errs = checkSettledExperimentalPolicy(extraPreFreezeExperimental, baseInv, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "write.max_row_bytes")

		extraV050Experimental := maps.Clone(baseGolden)
		extraV050Experimental["write.unlisted_v050_knob"] = configKeyGolden{Since: "v0.5.0", Stability: stabilityExperimental}
		errs = checkSettledExperimentalPolicy(extraV050Experimental, baseInv, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "write.unlisted_v050_knob")

		extraV100Experimental := maps.Clone(baseGolden)
		extraV100Experimental["write.unlisted_v100_knob"] = configKeyGolden{Since: "v1.0.0", Stability: stabilityExperimental}
		errs = checkSettledExperimentalPolicy(extraV100Experimental, baseInv, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "write.unlisted_v100_knob")

		// Before v1.0.0 is tagged, silently graduating one of the 17 settled
		// experimental keys or dropping a settled transport key must fail so
		// the GA freeze counts cannot drift.
		silentlyGraduatedRouting := maps.Clone(baseGolden)
		silentlyGraduatedRouting["routing.max_destinations"] = configKeyGolden{Since: "v0.5.0", Stability: stabilityStable}
		errs = checkSettledExperimentalPolicy(silentlyGraduatedRouting, baseInv, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "routing.max_destinations")

		retiredTransport := maps.Clone(baseGolden)
		delete(retiredTransport, "write.compression")
		errs = checkSettledExperimentalPolicy(retiredTransport, baseInv, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "write.compression")

		// Once v1.0.0 is tagged, graduating any (or all 17) settled experimental
		// keys to stable is permitted, while removing any frozen key without a
		// validated post-v1.0.0 deprecatedConfigKeys or retiredGoFields entry
		// fails closed.
		assert.Empty(t, checkSettledExperimentalPolicy(silentlyGraduatedRouting, baseInv, baseMeta, true, nil, nil, emptyType))
		allGraduated := maps.Clone(baseGolden)
		for _, k := range append(slices.Clone(settledAIMDExperimentalKeys), settledV050ExperimentalKeys...) {
			g := allGraduated[k]
			g.Stability = stabilityStable
			allGraduated[k] = g
		}
		assert.Empty(t, checkSettledExperimentalPolicy(allGraduated, baseInv, baseMeta, true, nil, nil, emptyType))

		type WriteConfig struct {
			Compression string `mapstructure:"-"`
		}
		type retiredTransportCfg struct {
			Write WriteConfig `mapstructure:"write"`
		}
		type retiredWriteBlockCfg struct {
			Write struct{} `mapstructure:"-"`
		}
		type RoutingConfig struct {
			IdleTTL string `mapstructure:"-"`
		}
		type retiredRoutingCfg struct {
			Routing RoutingConfig `mapstructure:"routing"`
		}
		retiredV050 := maps.Clone(baseGolden)
		delete(retiredV050, "routing.idle_ttl")
		atV100Rule := deprecatedConfigKey{OldPath: "write.compression", DeprecatedIn: "v1.0.0", RemovalEarliest: "v1.2.0", Anchor: "a"}
		invalidRetired := retiredGoField{YAMLKey: "write.compression", GoField: "WriteConfig.Compression", DeprecatedIn: "v1.1.0", RemovedIn: "v1.2.0"}
		fakeRetired := retiredGoField{YAMLKey: "write.compression", GoField: "NoSuchType.NoSuchField", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
		postV1TransportRule := deprecatedConfigKey{OldPath: "write.compression", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"}
		postV1TransportRetired := retiredGoField{YAMLKey: "write.compression", GoField: "WriteConfig.Compression", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
		postV1WriteBlockRetired := retiredGoField{YAMLKey: "write", GoField: "retiredWriteBlockCfg.Write", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
		for _, tc := range []struct {
			name     string
			golden   map[string]configKeyGolden
			dep      []deprecatedConfigKey
			ret      []retiredGoField
			root     reflect.Type
			wantSubs string
		}{
			{"unrecorded_transport", retiredTransport, nil, nil, emptyType, "without a validated"},
			{"unrecorded_v050", retiredV050, nil, nil, emptyType, "routing.idle_ttl"},
			{"at_v100_rule", retiredTransport, []deprecatedConfigKey{atV100Rule}, nil, emptyType, "without a validated"},
			{"invalid_retired", retiredTransport, nil, []retiredGoField{invalidRetired}, reflect.TypeFor[retiredTransportCfg](), "invalid retiredGoFields"},
			{"unmatched_fake_retired", retiredTransport, nil, []retiredGoField{fakeRetired}, emptyType, "does not match any reachable exported"},
			{"unmatched_active_field_retired", retiredTransport, nil, []retiredGoField{postV1TransportRetired}, activeWriteType, "does not match any reachable exported"},
		} {
			errs = checkSettledExperimentalPolicy(tc.golden, baseInv, baseMeta, true, tc.dep, tc.ret, tc.root)
			require.NotEmpty(t, errs, tc.name)
			assert.ErrorContains(t, errors.Join(errs...), tc.wantSubs, tc.name)
		}

		assert.Empty(t, checkSettledExperimentalPolicy(retiredTransport, baseInv, baseMeta, true, []deprecatedConfigKey{postV1TransportRule}, nil, emptyType))
		assert.Empty(t, checkSettledExperimentalPolicy(retiredTransport, baseInv, baseMeta, true, nil, []retiredGoField{postV1TransportRetired}, reflect.TypeFor[retiredTransportCfg]()))
		assert.Empty(t, checkSettledExperimentalPolicy(retiredTransport, baseInv, baseMeta, true, nil, []retiredGoField{postV1WriteBlockRetired}, reflect.TypeFor[retiredWriteBlockCfg]()))

		// Retiring a settled v0.5.0 experimental key post-v1.0.0 permits dropping
		// it from the experimental bullet without failing checkDocumentedConfigKeys.
		bulletDroppedRoutingIdle := mutateStabilityBullet(t, baseInv, stabilityExperimental, ", `routing.idle_ttl`", "")
		errs = checkSettledExperimentalPolicy(baseGolden, bulletDroppedRoutingIdle, baseMeta, true, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "routing.idle_ttl")
		postV1RoutingRule := deprecatedConfigKey{OldPath: "routing.idle_ttl", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "r"}
		postV1RoutingRetired := retiredGoField{YAMLKey: "routing.idle_ttl", GoField: "RoutingConfig.IdleTTL", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
		assert.Empty(t, checkSettledExperimentalPolicy(baseGolden, bulletDroppedRoutingIdle, baseMeta, true, []deprecatedConfigKey{postV1RoutingRule}, nil, emptyType))
		assert.Empty(t, checkSettledExperimentalPolicy(retiredV050, bulletDroppedRoutingIdle, baseMeta, true, nil, []retiredGoField{postV1RoutingRetired}, reflect.TypeFor[retiredRoutingCfg]()))

		errs = checkSettledExperimentalPolicy(extraPreFreezeExperimental, baseInv, baseMeta, true, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "write.max_row_bytes")
		errs = checkSettledExperimentalPolicy(extraV050Experimental, baseInv, baseMeta, true, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "write.unlisted_v050_knob")
		errs = checkSettledExperimentalPolicy(extraV100Experimental, baseInv, baseMeta, true, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "write.unlisted_v100_knob")
		errs = checkSettledExperimentalPolicy(ungraduated, baseInv, baseMeta, true, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "write.compression")

		futurePatchExperimental := maps.Clone(baseGolden)
		futurePatchExperimental["write.future_patch_knob"] = configKeyGolden{Since: "v1.0.1", Stability: stabilityExperimental}
		assert.Empty(t, checkSettledExperimentalPolicy(futurePatchExperimental, baseInv, baseMeta, false, nil, nil, emptyType))
		assert.Empty(t, checkSettledExperimentalPolicy(futurePatchExperimental, baseInv, baseMeta, true, nil, nil, emptyType))

		futureExperimental := maps.Clone(baseGolden)
		futureExperimental["write.future_tuning_knob"] = configKeyGolden{Since: "v1.1.0", Stability: stabilityExperimental}
		assert.Empty(t, checkSettledExperimentalPolicy(futureExperimental, baseInv, baseMeta, false, nil, nil, emptyType))
		assert.Empty(t, checkSettledExperimentalPolicy(futureExperimental, baseInv, baseMeta, true, nil, nil, emptyType))

		// Mutate only inside the "- `experimental`:" and "- `stable`:" bullets so
		// table rows and intro prose cannot mask missing rationale or migration clauses.
		bulletDroppedAIMD := mutateStabilityBullet(t, baseInv, stabilityExperimental, "AIMD", "adaptive")
		errs = checkSettledExperimentalPolicy(baseGolden, bulletDroppedAIMD, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "AIMD")

		bulletDroppedMigration := mutateStabilityBullet(t, baseInv, stabilityExperimental, "docs/migration.md", "CHANGELOG.md")
		errs = checkSettledExperimentalPolicy(baseGolden, bulletDroppedMigration, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "docs/migration.md")

		bulletDroppedNPlus2 := mutateStabilityBullet(t, baseInv, stabilityExperimental, "N+2", "N+1")
		errs = checkSettledExperimentalPolicy(baseGolden, bulletDroppedNPlus2, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "N+2")

		bulletDroppedRoutingKey := mutateStabilityBullet(t, baseInv, stabilityExperimental, "`routing.idle_ttl`", "`routing.removed`")
		errs = checkSettledExperimentalPolicy(baseGolden, bulletDroppedRoutingKey, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "routing.idle_ttl")

		bulletReintroducedOnlySix := mutateStabilityBullet(t, baseInv, stabilityExperimental, "17 keys remain `experimental` at `v1.0.0`", "only the six `write.backpressure.*` AIMD keys remain `experimental`")
		errs = checkSettledExperimentalPolicy(baseGolden, bulletReintroducedOnlySix, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "only the six")

		bulletWrongCount18 := mutateStabilityBullet(t, baseInv, stabilityExperimental, "Exactly 17 keys remain `experimental` at `v1.0.0`", "Exactly 18 keys remain `experimental` at `v1.0.0`")
		errs = checkSettledExperimentalPolicy(baseGolden, bulletWrongCount18, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "Exactly 17 keys remain `experimental` at `v1.0.0`")

		bulletCorruptedMetric := mutateStabilityBullet(t, baseInv, stabilityExperimental, "exporter_bigquery_backpressure_level", "exporter_bigquery_bogus_metric")
		errs = checkSettledExperimentalPolicy(baseGolden, bulletCorruptedMetric, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "exporter_bigquery_backpressure_level")

		stableRevertedToBeta := mutateStabilityBullet(t, baseInv, stabilityStable, "within the `v1.x` line", "within the beta line")
		errs = checkSettledExperimentalPolicy(baseGolden, stableRevertedToBeta, baseMeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "within the beta line")

		metaBeta := strings.Replace(baseMeta, "    exporter_bigquery_backpressure_level:\n      enabled: true\n      stability: development", "    exporter_bigquery_backpressure_level:\n      enabled: true\n      stability: beta", 1)
		require.NotEqual(t, baseMeta, metaBeta)
		errs = checkSettledExperimentalPolicy(baseGolden, baseInv, metaBeta, false, nil, nil, emptyType)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "exporter_bigquery_backpressure_level")

		staleReadme := "- `write.stream_pool_size` (`1..16`, default `1`, experimental)\n"
		errs = checkNoGraduatedExperimentalLabels("README.md", staleReadme)
		require.NotEmpty(t, errs)
		assert.ErrorContains(t, errors.Join(errs...), "write.stream_pool_size")
	})

	t.Run("hasTaggedV100Release_ignores_fences_comments_and_indentation", func(t *testing.T) {
		untaggedCases := []struct {
			name string
			doc  string
		}{
			{
				name: "indented_commented_fenced_and_pre",
				doc: strings.Join([]string{
					"# Changelog",
					"  ## [1.0.0] - 2027-01-15",
					"<!-- ## [1.0.0] - 2027-01-15 -->",
					"<!-- c -->## [1.0.0] - 2027-01-15",
					"<!--",
					"## [1.0.0] - 2027-01-15",
					"-->## [1.0.0] - 2027-01-15",
					"```markdown",
					"## [1.0.0] - 2027-01-15",
					"```",
					"~~~",
					"## [1.0.0] - 2027-01-15",
					"~~~",
					"<pre>",
					"## [1.0.0] - 2027-01-15",
					"</pre>",
				}, "\n"),
			},
			{
				name: "form_feed_whitespace",
				doc:  "# Changelog\n##\f[1.0.0] - 2027-01-15\n",
			},
			{
				name: "cr_inside_heading",
				doc:  "## [1.0.0]\r - 2027-01-15\n",
			},
			{
				name: "prerelease_rc_tag",
				doc:  "# Changelog\n## [1.0.0-rc.1] - 2027-01-15\n",
			},
			{
				name: "mismatched_tilde_does_not_close_backtick_fence",
				doc:  "# Changelog\n```markdown\n~~~\n## [1.0.0] - 2027-01-15\n```\n",
			},
			{
				name: "kelvin_and_ohm_unicode_inside_pre_block",
				doc:  "# Changelog\n\u212aa<PRE>\n## [1.0.0] - 2027-01-15\n\u2126</PRE>\n",
			},
			{
				name: "three_space_indented_html_comment_masks_heading",
				doc:  "# Changelog\n   <!--\n## [1.0.0] - 2027-01-15\n   -->\n",
			},
		}
		for _, tc := range untaggedCases {
			assert.False(t, hasTaggedV100Release(tc.doc), tc.name)
		}

		taggedCases := []struct {
			name string
			doc  string
		}{
			{
				name: "after_closed_comments_fences_and_pre",
				doc:  untaggedCases[0].doc + "\n## [1.0.0] - 2027-01-15\n",
			},
			{
				name: "lone_cr_eol",
				doc:  "# Changelog\r## [1.0.0] - 2027-01-15\r",
			},
			{
				name: "inline_code_span_html_comment_does_not_blind_parser",
				doc:  "# Changelog\n## [Unreleased]\n- Fixed `<!--` parser edge case.\n\n## [1.0.0] - 2027-01-15\n",
			},
			{
				name: "fence_marker_inside_html_comment_does_not_open_fence",
				doc:  "# Changelog\n<!--\n```\n-->\n## [1.0.0] - 2027-01-15\n",
			},
			{
				name: "inline_triple_backtick_code_span_does_not_open_fence",
				doc:  "# Changelog\n```code```\n## [1.0.0] - 2027-01-15\n",
			},
			{
				name: "four_space_indented_fence_does_not_open_fence",
				doc:  "# Changelog\n    ```yaml\n## [1.0.0] - 2027-01-15\n",
			},
			{
				name: "tab_indented_fence_does_not_open_fence",
				doc:  "# Changelog\n\t```yaml\n## [1.0.0] - 2027-01-15\n",
			},
			{
				name: "space_tab_indented_fence_does_not_open_fence",
				doc:  "# Changelog\n \t```yaml\n## [1.0.0] - 2027-01-15\n",
			},
			{
				name: "three_spaces_tab_indented_fence_does_not_open_fence",
				doc:  "# Changelog\n   \t```yaml\n## [1.0.0] - 2027-01-15\n",
			},
			{
				name: "kelvin_and_ohm_unicode_closed_pre_block",
				doc:  "# Changelog\n\u212aa<PRE>\nignored\n\u2126</PRE>\n## [1.0.0] - 2027-01-15\n",
			},
			{
				name: "kelvin_unicode_before_heading",
				doc:  "# Changelog\n\u212aa\n## [1.0.0] - 2027-01-15\n",
			},
			{"four_space_indented_pre_does_not_mask_heading", "# Changelog\n    <pre>\n## [1.0.0] - 2027-01-15\n"},
			{"four_space_indented_html_comment_does_not_mask_heading", "# Changelog\n    <!--\n## [1.0.0] - 2027-01-15\n"},
			{"tab_indented_html_comment_does_not_mask_heading", "# Changelog\n\t<!--\n## [1.0.0] - 2027-01-15\n"},
			{"space_tab_indented_pre_does_not_mask_heading", "# Changelog\n \t<pre>\n## [1.0.0] - 2027-01-15\n"},
			{"indented_closing_html_comment_and_pre", "# Changelog\n<!--\n    -->\n<pre>\n    </pre>\n## [1.0.0] - 2027-01-15\n"},
		}
		for _, tc := range taggedCases {
			assert.True(t, hasTaggedV100Release(tc.doc), tc.name)
		}
	})

	t.Run("countLiveStability_ignores_retired_golden_keys", func(t *testing.T) {
		live, golden, _, _ := syntheticInventoryFixture()
		stable, experimental := countLiveStability(live, golden)
		require.Equal(t, len(live), stable+experimental)
		require.Equal(t, len(settledAIMDExperimentalKeys)+len(settledV050ExperimentalKeys), experimental)

		goldenWithRetired := maps.Clone(golden)
		goldenWithRetired["write.retired_experimental"] = configKeyGolden{Since: "v0.0.1", Stability: stabilityExperimental}
		goldenWithRetired["write.retired_stable"] = configKeyGolden{Since: "v0.0.1", Stability: stabilityStable}
		gotStable, gotExperimental := countLiveStability(live, goldenWithRetired)
		assert.Equal(t, stable, gotStable)
		assert.Equal(t, experimental, gotExperimental)

		// The golden stability of a live key still moves the counts.
		require.Contains(t, live, "write.max_row_bytes")
		require.Equal(t, stabilityStable, golden["write.max_row_bytes"].Stability)
		flipped := maps.Clone(golden)
		flipped["write.max_row_bytes"] = configKeyGolden{Since: "v0.0.1", Stability: stabilityExperimental}
		gotStable, gotExperimental = countLiveStability(live, flipped)
		assert.Equal(t, stable-1, gotStable)
		assert.Equal(t, experimental+1, gotExperimental)

		// Graduating all 17 experimental keys leaves zero experimental keys.
		allGraduated := maps.Clone(golden)
		for k, g := range allGraduated {
			g.Stability = stabilityStable
			allGraduated[k] = g
		}
		gotStable, gotExperimental = countLiveStability(live, allGraduated)
		assert.Equal(t, len(live), gotStable)
		assert.Equal(t, 0, gotExperimental)
	})
}

var graduatedTransportKeys = []string{
	"write.stream_pool_size",
	"write.enable_multiplexing",
	"write.connection_pool_size",
	"write.compression",
	"write.keepalive.time",
	"write.keepalive.timeout",
	"write.keepalive.permit_without_stream",
}

var graduatedTransportExperimentalLabelRe = regexp.MustCompile(
	"(?i)`?(?:write\\.(?:stream_pool_size|enable_multiplexing|connection_pool_size|compression|keepalive\\.(?:time|timeout|permit_without_stream)))`?\\s*\\([^)]*\\bexperimental\\b",
)

func checkNoGraduatedExperimentalLabels(docName, content string) []error {
	var errs []error
	for idx, line := range strings.Split(normalizeEOL(content), "\n") {
		if m := graduatedTransportExperimentalLabelRe.FindString(line); m != "" {
			errs = append(errs, fmt.Errorf("%s:%d: graduated transport key still labeled experimental (%q)", docName, idx+1, m))
		}
	}
	return errs
}

func extractStabilityBullet(inventoryDoc, label string) (string, bool) {
	lines := strings.Split(normalizeEOL(inventoryDoc), "\n")
	prefix := fmt.Sprintf("  - `%s`:", label)
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(line, prefix) {
			start = i
			break
		}
	}
	if start < 0 {
		return "", false
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || !strings.HasPrefix(lines[i], "  ") || strings.HasPrefix(lines[i], "  - ") {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n"), true
}

func mutateStabilityBullet(t *testing.T, inventoryDoc, label, old, rep string) string {
	t.Helper()
	bullet, ok := extractStabilityBullet(inventoryDoc, label)
	require.Truef(t, ok, "docs/config-inventory.md missing - `%s`: bullet", label)
	mutatedBullet := strings.ReplaceAll(bullet, old, rep)
	require.NotEqual(t, bullet, mutatedBullet, "mutation %q -> %q did not change %s bullet", old, rep, label)
	return strings.Replace(normalizeEOL(inventoryDoc), bullet, mutatedBullet, 1)
}

func isAtOrBeforeV100Since(since string) bool {
	ver, ok := strings.CutPrefix(since, "v")
	if !ok {
		return true
	}
	parts := strings.Split(ver, ".")
	if len(parts) != 3 {
		return true
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patch, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return true
	}
	return major < 1 || (major == 1 && minor == 0 && patch == 0)
}

var (
	changelogV100HeadingPattern = regexp.MustCompile(`^##[ \t]+\[v?1\.0\.0\][ \t]+-[ \t]+\d{4}-\d{2}-\d{2}\b`)
	settledAIMDExperimentalKeys = []string{
		"write.backpressure.enabled",
		"write.backpressure.min_request_bytes",
		"write.backpressure.min_inflight_requests",
		"write.backpressure.decrease_factor",
		"write.backpressure.recovery_interval",
		"write.backpressure.latency_threshold",
	}
	settledV050ExperimentalKeys = []string{
		"limits.on_oversize",
		"redaction.hmac_key",
		"redaction.hmac_key_id",
		"redaction.pseudonymize_keys",
		"redaction.parse_json_strings",
		"redaction.max_json_parse_bytes",
		"redaction.max_json_parse_depth",
		"routing.from_resource_attribute",
		"routing.allowed_destinations",
		"routing.max_destinations",
		"routing.idle_ttl",
	}
)

func syntheticV100Golden() map[string]configKeyGolden {
	g := map[string]configKeyGolden{
		"write.max_row_bytes": {Since: "v0.0.1", Stability: stabilityStable},
	}
	for _, k := range graduatedTransportKeys {
		g[k] = configKeyGolden{Since: "v0.0.1", Stability: stabilityStable}
	}
	for _, k := range settledAIMDExperimentalKeys {
		g[k] = configKeyGolden{Since: "v0.0.1", Stability: stabilityExperimental}
	}
	for _, k := range settledV050ExperimentalKeys {
		g[k] = configKeyGolden{Since: "v0.5.0", Stability: stabilityExperimental}
	}
	return g
}

// syntheticInventoryFixture builds matching hermetic live, golden, doc, and
// anchor inputs from syntheticV100Golden so gate self-tests stay decoupled from
// post-v1.0.0 changes to live Config or docs.
func syntheticInventoryFixture() (map[string]configKeyInfo, map[string]configKeyGolden, inventoryDoc, map[string]struct{}) {
	golden := syntheticV100Golden()
	live := make(map[string]configKeyInfo, len(golden))
	doc := inventoryDoc{keys: make([]inventoryDocRow, 0, len(golden))}
	for _, path := range sortedPaths(golden) {
		g := golden[path]
		live[path] = configKeyInfo{Path: path, Type: "string", Default: `""`}
		doc.keys = append(doc.keys, inventoryDocRow{Path: path, Type: "string", Default: `""`, Since: g.Since, Stability: g.Stability, Notes: "Synthetic key."})
	}
	return live, golden, doc, map[string]struct{}{"worked-example-renaming-a-key": {}}
}

func syntheticSettledInventoryDoc() string {
	var v050List []string
	for _, k := range settledV050ExperimentalKeys {
		v050List = append(v050List, "`"+k+"`")
	}
	return strings.Join([]string{
		"# Configuration inventory",
		"",
		"- **Stability** is one of:",
		"  - `stable`: the key keeps its meaning and its default within the `v1.x` line.",
		"  - `experimental`: a tuning knob or opt-in feature whose default, bounds, or output format may change.",
		"    Exactly 17 keys remain `experimental` at `v1.0.0`: the six `write.backpressure.*` AIMD keys",
		"    alongside `development` instruments in `metadata.yaml` (`exporter_bigquery_backpressure_events`,",
		"    `exporter_bigquery_backpressure_level`, `exporter_bigquery_effective_request_bytes`), plus the 11",
		"    `v0.5.0` opt-in keys (" + strings.Join(v050List, ", ") + "). Names follow `N+2` releases and",
		"    six months deprecation protection in [`docs/migration.md`](migration.md#configuration-keys).",
		"",
	}, "\n")
}

func syntheticSettledMetadataYAML() string {
	return strings.Join([]string{
		"telemetry:",
		"  metrics:",
		"    exporter_bigquery_backpressure_events:",
		"      enabled: true",
		"      stability: development",
		"    exporter_bigquery_backpressure_level:",
		"      enabled: true",
		"      stability: development",
		"    exporter_bigquery_effective_request_bytes:",
		"      enabled: true",
		"      stability: development",
		"",
	}, "\n")
}

// leadingFenceRun reports a CommonMark §4.5 opening/closing fence run (at most
// 3 leading spaces, never 4+ spaces or any tab in the leading indentation) and
// the remainder after the fence characters. Keep in exact parity with
// tools/repocheck/migration_docs_test.go.
func leadingFenceRun(line string) (byte, int, string) {
	indent := 0
	for indent < len(line) && line[indent] == ' ' {
		indent++
		if indent > 3 {
			return 0, 0, ""
		}
	}
	rest := line[indent:]
	if rest == "" || (rest[0] != '`' && rest[0] != '~') {
		return 0, 0, ""
	}
	ch := rest[0]
	n := 0
	for n < len(rest) && rest[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, ""
	}
	return ch, n, rest[n:]
}

// asciiLower lowercases ASCII A-Z byte-for-byte so len(asciiLower(s)) == len(s)
// for every UTF-8 input (including multi-byte runes whose Unicode lowercase
// changes byte length, such as U+212A Kelvin sign). Keep in exact parity with
// tools/repocheck/migration_docs_test.go.
func asciiLower(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b == nil {
				b = []byte(s)
			}
			b[i] = c + ('a' - 'A')
		}
	}
	if b == nil {
		return s
	}
	return string(b)
}

// advanceMarkdownBlockState updates HTML-comment and <pre> block state across
// one line outside fenced code blocks, ignoring CommonMark §4.4 indented code
// lines (4+ spaces or leading tab; list-item continuation indentation is not
// tracked) when not already inside a comment or <pre> block, and skipping
// matched inline backtick code spans so literal `<!--` or `<pre>` tokens in
// prose do not blind later lines. Keep in exact parity with
// tools/repocheck/migration_docs_test.go.
func advanceMarkdownBlockState(line string, inHTMLComment, inPreBlock bool) (bool, bool) {
	if !inHTMLComment && !inPreBlock {
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		if indent >= 4 || (indent < len(line) && line[indent] == '\t') {
			return false, false
		}
	}
	lower := asciiLower(line)
	for i := 0; i < len(line); {
		if inHTMLComment {
			end := strings.Index(line[i:], "-->")
			if end < 0 {
				return true, inPreBlock
			}
			inHTMLComment = false
			i += end + 3
			continue
		}
		if inPreBlock {
			end := strings.Index(lower[i:], "</pre>")
			if end < 0 {
				return false, true
			}
			inPreBlock = false
			i += end + len("</pre>")
			continue
		}
		if line[i] == '`' {
			k := 0
			for i+k < len(line) && line[i+k] == '`' {
				k++
			}
			j := i + k
			closed := false
			for j < len(line) {
				if line[j] != '`' {
					j++
					continue
				}
				m := 0
				for j+m < len(line) && line[j+m] == '`' {
					m++
				}
				if m == k {
					i = j + m
					closed = true
					break
				}
				j += m
			}
			if !closed {
				i += k
			}
			continue
		}
		if strings.HasPrefix(line[i:], "<!--") {
			inHTMLComment = true
			i += 4
			continue
		}
		if strings.HasPrefix(lower[i:], "<pre") && i+4 < len(lower) && (lower[i+4] == '>' || lower[i+4] == ' ' || lower[i+4] == '\t') {
			if gt := strings.IndexByte(lower[i+4:], '>'); gt >= 0 {
				inPreBlock = true
				i += 4 + gt + 1
				continue
			}
		}
		i++
	}
	return inHTMLComment, inPreBlock
}

func hasTaggedV100Release(changelogDoc string) bool {
	var fenceChar byte
	fenceLen := 0
	inHTMLComment := false
	inPreBlock := false
	for line := range strings.SplitSeq(normalizeEOL(changelogDoc), "\n") {
		ch, n, rest := leadingFenceRun(line)
		if fenceLen == 0 {
			if !inHTMLComment && !inPreBlock && n >= 3 && (ch != '`' || !strings.ContainsRune(rest, '`')) {
				fenceChar = ch
				fenceLen = n
				continue
			}
		} else {
			if ch == fenceChar && n >= fenceLen && strings.TrimSpace(rest) == "" {
				fenceChar = 0
				fenceLen = 0
			}
			continue
		}
		if !inHTMLComment && !inPreBlock && changelogV100HeadingPattern.MatchString(line) {
			return true
		}
		inHTMLComment, inPreBlock = advanceMarkdownBlockState(line, inHTMLComment, inPreBlock)
	}
	return false
}

func validatedPostV1RetirementRegistries(deprecated []deprecatedConfigKey, retired []retiredGoField) ([]deprecatedConfigKey, []retiredGoField, []error) {
	var errs []error
	var postV1 []deprecatedConfigKey
	if err := validateDeprecationRules(deprecated); err != nil {
		errs = append(errs, fmt.Errorf("invalid deprecatedConfigKeys: %w", err))
	} else {
		for _, r := range deprecated {
			if cmp, err := compareReleases(r.DeprecatedIn, "v1.0.0"); err == nil && cmp > 0 {
				postV1 = append(postV1, r)
			}
		}
	}
	if err := validateRetiredGoFields(retired, deprecated); err != nil {
		return postV1, nil, append(errs, fmt.Errorf("invalid retiredGoFields: %w", err))
	}
	return postV1, retired, errs
}

func isRecordedRetiredKey(key string, postV1Deprecated []deprecatedConfigKey, validRetired []retiredGoField) bool {
	if isRetiredByRule(key, postV1Deprecated) {
		return true
	}
	for _, rf := range validRetired {
		if rf.YAMLKey == key || strings.HasPrefix(key, rf.YAMLKey+".") {
			return true
		}
	}
	return false
}

// checkSettledExperimentalPolicy enforces the v1.0.0 experimental-key freeze.
// Post-v1.0.0, frozen keys may graduate or be retired via a validated
// deprecatedConfigKeys or retiredGoFields entry (and dropped from the
// experimental bullet once retired).
func checkSettledExperimentalPolicy(golden map[string]configKeyGolden, inventoryDoc, metadataYAML string, v1Tagged bool, deprecated []deprecatedConfigKey, retired []retiredGoField, rootType reflect.Type) []error {
	settledExperimentalKeys := make(map[string]bool, len(settledAIMDExperimentalKeys)+len(settledV050ExperimentalKeys))
	for _, k := range settledAIMDExperimentalKeys {
		settledExperimentalKeys[k] = true
	}
	for _, k := range settledV050ExperimentalKeys {
		settledExperimentalKeys[k] = true
	}
	aimdMetrics := []string{
		"exporter_bigquery_backpressure_events",
		"exporter_bigquery_backpressure_level",
		"exporter_bigquery_effective_request_bytes",
	}

	postV1Deprecated, validRetired, errs := inspectIgnoredExportedConfigFields(rootType, deprecated, retired)

	for _, key := range graduatedTransportKeys {
		g, ok := golden[key]
		if !ok {
			if !v1Tagged {
				errs = append(errs, fmt.Errorf("settled transport key %s missing from configInventoryGolden", key))
			} else if !isRecordedRetiredKey(key, postV1Deprecated, validRetired) {
				errs = append(errs, fmt.Errorf("settled transport key %s missing from configInventoryGolden post-v1.0.0 without a validated deprecatedConfigKeys or retiredGoFields entry", key))
			}
			continue
		}
		if g.Stability != stabilityStable {
			errs = append(errs, fmt.Errorf("transport key %s must have stability %q, got %q", key, stabilityStable, g.Stability))
		}
	}
	// Before v1.0.0 is tagged, all 17 settled keys must remain experimental so
	// the GA freeze counts cannot silently drift. Once v1.0.0 is tagged, any of
	// those 17 keys may graduate to stable (or be retired with a validated
	// deprecatedConfigKeys or retiredGoFields entry) while no other <=v1.0.0
	// key may become experimental.
	for _, key := range append(slices.Clone(settledAIMDExperimentalKeys), settledV050ExperimentalKeys...) {
		g, ok := golden[key]
		if !ok {
			if !v1Tagged {
				errs = append(errs, fmt.Errorf("settled v1.0.0 experimental key %s missing from configInventoryGolden", key))
			} else if !isRecordedRetiredKey(key, postV1Deprecated, validRetired) {
				errs = append(errs, fmt.Errorf("settled v1.0.0 experimental key %s missing from configInventoryGolden post-v1.0.0 without a validated deprecatedConfigKeys or retiredGoFields entry", key))
			}
			continue
		}
		if !v1Tagged && g.Stability != stabilityExperimental {
			errs = append(errs, fmt.Errorf("settled v1.0.0 experimental key %s must retain stability %q, got %q", key, stabilityExperimental, g.Stability))
		}
	}
	for _, path := range sortedPaths(golden) {
		g := golden[path]
		if g.Stability == stabilityExperimental && !settledExperimentalKeys[path] && isAtOrBeforeV100Since(g.Since) {
			errs = append(errs, fmt.Errorf("unexpected <=v1.0.0 experimental key %s (since %s); only the 17 settled v1.0.0 experimental keys may remain experimental at GA freeze", path, g.Since))
		}
	}

	stableBullet, ok := extractStabilityBullet(inventoryDoc, stabilityStable)
	if !ok {
		errs = append(errs, fmt.Errorf("%s missing - `stable`: bullet under Stability", configInventoryDoc))
	} else {
		stableNorm := strings.Join(strings.Fields(stableBullet), " ")
		if !strings.Contains(stableNorm, "v1.x") {
			errs = append(errs, fmt.Errorf("%s - `stable`: bullet must state the v1.x compatibility guarantee", configInventoryDoc))
		}
		if strings.Contains(strings.ToLower(stableNorm), "within the beta line") {
			errs = append(errs, fmt.Errorf("%s - `stable`: bullet must not retain stale \"within the beta line\" wording", configInventoryDoc))
		}
	}

	bullet, ok := extractStabilityBullet(inventoryDoc, stabilityExperimental)
	if !ok {
		errs = append(errs, fmt.Errorf("%s missing - `experimental`: bullet under Stability", configInventoryDoc))
		return errs
	}
	bulletNorm := strings.Join(strings.Fields(bullet), " ")
	wantTokens := []string{
		"Exactly 17 keys remain `experimental` at `v1.0.0`",
		"write.backpressure.*",
		"AIMD",
		"development",
		"metadata.yaml",
		"docs/migration.md",
		"N+2",
		"six months",
	}
	wantTokens = append(wantTokens, aimdMetrics...)
	for _, key := range settledV050ExperimentalKeys {
		if v1Tagged && isRecordedRetiredKey(key, postV1Deprecated, validRetired) {
			continue
		}
		wantTokens = append(wantTokens, key)
	}
	for _, want := range wantTokens {
		if !strings.Contains(bulletNorm, want) {
			errs = append(errs, fmt.Errorf("%s - `experimental`: bullet missing %q", configInventoryDoc, want))
		}
	}
	lowerBullet := strings.ToLower(bulletNorm)
	if strings.Contains(lowerBullet, "minor release") {
		errs = append(errs, fmt.Errorf("%s - `experimental`: bullet must not promise minor-release floor (policy counts releases per config_deprecation.go)", configInventoryDoc))
	}
	if strings.Contains(lowerBullet, "a write-path tuning knob.") {
		errs = append(errs, fmt.Errorf("%s - `experimental`: bullet must not retain stale narrow \"a write-path tuning knob.\" definition", configInventoryDoc))
	}
	if strings.Contains(lowerBullet, "only the six") {
		errs = append(errs, fmt.Errorf("%s - `experimental`: bullet must not contradict the v1.0.0 17-key inventory with \"only the six\"", configInventoryDoc))
	}

	var meta struct {
		Telemetry struct {
			Metrics map[string]struct {
				Stability string `yaml:"stability"`
			} `yaml:"metrics"`
		} `yaml:"telemetry"`
	}
	if err := yaml.Unmarshal([]byte(metadataYAML), &meta); err != nil {
		errs = append(errs, fmt.Errorf("parse metadata.yaml: %w", err))
		return errs
	}
	for _, metric := range aimdMetrics {
		m, exists := meta.Telemetry.Metrics[metric]
		if !exists {
			errs = append(errs, fmt.Errorf("metadata.yaml missing AIMD metric %s", metric))
			continue
		}
		if m.Stability != "development" {
			errs = append(errs, fmt.Errorf("metadata.yaml metric %s has stability %q, want %q", metric, m.Stability, "development"))
		}
	}
	return errs
}

// TestConfigInventoryGateRejectsRemovalWithoutDeprecation proves the gate can
// fail: a key that leaves Config without a deprecation rule is an error, and
// the same key with a valid rule whose anchor exists in docs/migration.md is
// not.
func TestConfigInventoryGateRejectsRemovalWithoutDeprecation(t *testing.T) {
	const removed = "write.compression"
	live, golden, doc, anchors := syntheticInventoryFixture()
	require.Contains(t, live, removed)
	delete(live, removed)

	errs := checkConfigInventory(live, golden, nil, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], removed)
	assert.ErrorContains(t, errs[0], "without a deprecatedConfigKeys entry")

	rule := deprecatedConfigKey{
		OldPath:         removed,
		NewPath:         "",
		DeprecatedIn:    "v0.0.4",
		RemovalEarliest: "v0.0.6",
		Anchor:          "worked-example-renaming-a-key",
	}
	assert.Empty(t, checkConfigInventory(live, golden, []deprecatedConfigKey{rule}, nil))

	// The documentation side of the same gate: the deprecated-keys table must
	// list the rule, and its anchor must resolve in docs/migration.md.
	doc.keys = slices.DeleteFunc(doc.keys, func(r inventoryDocRow) bool { return r.Path == removed })
	withoutRow := checkConfigInventoryDoc(doc, live, golden, []deprecatedConfigKey{rule}, anchors)
	require.NotEmpty(t, withoutRow)
	assert.ErrorContains(t, errors.Join(withoutRow...), "deprecated keys table")

	doc.deprecated = append(doc.deprecated, deprecatedDocRow(rule))
	assert.Empty(t, checkConfigInventoryDoc(doc, live, golden, []deprecatedConfigKey{rule}, anchors))

	badAnchor := rule
	badAnchor.Anchor = "no-such-heading"
	doc.deprecated[len(doc.deprecated)-1].Anchor = badAnchor.Anchor
	errs = checkConfigInventoryDoc(doc, live, golden, []deprecatedConfigKey{badAnchor}, anchors)
	require.NotEmpty(t, errs)
	assert.ErrorContains(t, errors.Join(errs...), "no-such-heading")
}

// TestConfigInventoryGateRejectsUnregisteredKey proves the other direction: a
// key present in Config but absent from the golden inventory fails.
func TestConfigInventoryGateRejectsUnregisteredKey(t *testing.T) {
	live, golden, _, _ := syntheticInventoryFixture()
	live["write.brand_new_knob"] = configKeyInfo{Path: "write.brand_new_knob", Type: "int", Default: "0"}

	errs := checkConfigInventory(live, golden, nil, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "write.brand_new_knob")
	assert.ErrorContains(t, errs[0], "not in configInventoryGolden")
}

// TestConfigInventoryGateRejectsDeadRules proves a rule cannot name a key
// that is still declared, nor point at a replacement that does not exist, and
// a retiredGoFields entry with RemovedIn set cannot name a live key or block.
func TestConfigInventoryGateRejectsDeadRules(t *testing.T) {
	live, golden, _, _ := syntheticInventoryFixture()

	stillLive := deprecatedConfigKey{OldPath: "write.compression", NewPath: "", DeprecatedIn: "v0.0.4", RemovalEarliest: "v0.0.6", Anchor: "x"}
	errs := checkConfigInventory(live, golden, []deprecatedConfigKey{stillLive}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "still declared")

	// A retiredGoFields entry with RemovedIn set must also fail if its YAMLKey
	// is still declared in live Config (either as a leaf or as a block prefix),
	// whereas an active pre-removal entry (RemovedIn == "") is ignored here.
	stillLiveRetiredLeaf := retiredGoField{YAMLKey: "write.compression", GoField: "WriteConfig.Compression", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
	errs = checkConfigInventory(live, golden, nil, []retiredGoField{stillLiveRetiredLeaf})
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "write.compression")
	assert.ErrorContains(t, errs[0], "still declared")

	stillLiveRetiredBlock := retiredGoField{YAMLKey: "write.keepalive", GoField: "WriteConfig.Keepalive", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
	errs = checkConfigInventory(live, golden, nil, []retiredGoField{stillLiveRetiredBlock})
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "write.keepalive")
	assert.ErrorContains(t, errs[0], "still declared")

	activeRetiredEntry := retiredGoField{YAMLKey: "write.compression", GoField: "WriteConfig.Compression", DeprecatedIn: "v1.1.0"}
	assert.Empty(t, checkConfigInventory(live, golden, nil, []retiredGoField{activeRetiredEntry}))

	savedCompression := golden["write.compression"]
	delete(live, "write.compression")
	delete(golden, "write.compression")
	assert.Empty(t, checkConfigInventory(live, golden, nil, []retiredGoField{stillLiveRetiredLeaf}))

	golden["write.compression"] = savedCompression
	danglingNew := deprecatedConfigKey{OldPath: "write.compression", NewPath: "write.no_such_key", DeprecatedIn: "v0.0.4", RemovalEarliest: "v0.0.6", Anchor: "x"}
	errs = checkConfigInventory(live, golden, []deprecatedConfigKey{danglingNew}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "write.no_such_key")
}

// TestConfigInventoryGateAcceptsBlockDeprecation proves block-level
// deprecation rules (such as testBlockRule mapping legacy_keepalive ->
// write.keepalive, or retiring all write.keepalive.* leaves with a single
// write.keepalive rule) are accepted when valid and rejected when still
// declared or pointing at a nonexistent replacement block.
func TestConfigInventoryGateAcceptsBlockDeprecation(t *testing.T) {
	live, golden, doc, anchors := syntheticInventoryFixture()

	// testBlockRule (legacy_keepalive -> write.keepalive) targets the live
	// write.keepalive.* block and must pass checkConfigInventory.
	assert.Empty(t, checkConfigInventory(live, golden, []deprecatedConfigKey{testBlockRule}, nil))

	// A block rule whose OldPath still has live child keys in Config is rejected.
	stillLiveBlock := deprecatedConfigKey{
		OldPath:         "write.keepalive",
		NewPath:         "",
		DeprecatedIn:    "v0.0.4",
		RemovalEarliest: "v0.0.6",
		Anchor:          "worked-example-renaming-a-key",
	}
	errs := checkConfigInventory(live, golden, []deprecatedConfigKey{stillLiveBlock}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "still declared")

	// Removing all write.keepalive.* leaves without a rule fails for all 3 leaves;
	// adding a single block rule for write.keepalive satisfies both inventory checks.
	for k := range live {
		if strings.HasPrefix(k, "write.keepalive.") {
			delete(live, k)
		}
	}
	errs = checkConfigInventory(live, golden, nil, nil)
	require.Len(t, errs, 3)
	assert.Empty(t, checkConfigInventory(live, golden, []deprecatedConfigKey{stillLiveBlock}, nil))

	doc.keys = slices.DeleteFunc(doc.keys, func(r inventoryDocRow) bool {
		return strings.HasPrefix(r.Path, "write.keepalive.")
	})
	doc.deprecated = append(doc.deprecated, deprecatedDocRow(stillLiveBlock))
	assert.Empty(t, checkConfigInventoryDoc(doc, live, golden, []deprecatedConfigKey{stillLiveBlock}, anchors))

	// A block rule pointing at a nonexistent replacement block is rejected.
	danglingBlock := stillLiveBlock
	danglingBlock.NewPath = "write.no_such_block"
	errs = checkConfigInventory(live, golden, []deprecatedConfigKey{danglingBlock}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "write.no_such_block")
}

type (
	ptrCycleLeaf struct {
		Legacy string `mapstructure:"-"`
	}
	ptrCycleNode struct {
		Child *ptrCycleLeaf `mapstructure:"child"`
		Next  ptrCycleAlias `mapstructure:"next"`
	}
	ptrCycleAlias *ptrCycleNode
	ptrCycleRoot  struct {
		Node ptrCycleAlias `mapstructure:"node"`
	}
)

func syntheticActiveWriteConfigType() reflect.Type {
	type WriteConfig struct {
		Compression string `mapstructure:"compression"`
	}
	type activeTransportCfg struct {
		Write WriteConfig `mapstructure:"write"`
	}
	return reflect.TypeFor[activeTransportCfg]()
}

// TestConfigInventoryGateRejectsUnrecordedIgnoredExportedField proves exported
// mapstructure:"-" fields reachable from Config require a validated post-v1.0.0
// deprecatedConfigKeys or retiredGoFields entry at the exact reachable prefix.
func TestConfigInventoryGateRejectsUnrecordedIgnoredExportedField(t *testing.T) {
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[Config](), deprecatedConfigKeys, retiredGoFields))

	type syntheticWriteConfig struct {
		Compression   string `mapstructure:"-"`
		internalState int    `mapstructure:"-"`
	}
	type syntheticConfig struct {
		Write        syntheticWriteConfig `mapstructure:"write"`
		internalOnly bool                 `mapstructure:"-"`
	}
	cfg := syntheticConfig{Write: syntheticWriteConfig{internalState: 1}, internalOnly: true}
	require.True(t, cfg.internalOnly && cfg.Write.internalState == 1)
	rootType := reflect.TypeFor[syntheticConfig]()
	atV100 := deprecatedConfigKey{OldPath: "write.compression", DeprecatedIn: "v1.0.0", RemovalEarliest: "v1.2.0", Anchor: "a"}
	postV1 := deprecatedConfigKey{OldPath: "write.compression", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"}
	badDep := deprecatedConfigKey{OldPath: "write.compression", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.2.0", Anchor: "a"}
	retired := retiredGoField{YAMLKey: "write.compression", GoField: "syntheticWriteConfig.Compression", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
	badRetired := retired
	badRetired.RemovedIn = "v1.2.0"

	for _, tc := range []struct {
		name, want string
		dep        []deprecatedConfigKey
		ret        []retiredGoField
	}{
		{"unrecorded", "syntheticWriteConfig.Compression", nil, nil},
		{"at_v100", "syntheticWriteConfig.Compression", []deprecatedConfigKey{atV100}, nil},
		{"bad_deprecated", "invalid deprecatedConfigKeys", []deprecatedConfigKey{badDep}, nil},
		{"bad_retired", "invalid retiredGoFields", nil, []retiredGoField{badRetired}},
	} {
		errs := checkIgnoredExportedConfigFields(rootType, tc.dep, tc.ret)
		require.NotEmpty(t, errs, tc.name)
		assert.ErrorContains(t, errors.Join(errs...), tc.want, tc.name)
	}
	assert.Empty(t, checkIgnoredExportedConfigFields(rootType, []deprecatedConfigKey{postV1}, nil))
	assert.Empty(t, checkIgnoredExportedConfigFields(rootType, nil, []retiredGoField{retired}))

	type syntheticSignalConfig struct {
		LegacyFlag bool `mapstructure:"-"`
	}
	type syntheticSharedConfig struct {
		Traces  syntheticSignalConfig `mapstructure:"traces"`
		Metrics syntheticSignalConfig `mapstructure:"metrics"`
	}
	tracesRule := deprecatedConfigKey{OldPath: "traces.legacy_flag", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "t"}
	metricsRule := deprecatedConfigKey{OldPath: "metrics.legacy_flag", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "m"}
	errs := checkIgnoredExportedConfigFields(reflect.TypeFor[syntheticSharedConfig](), []deprecatedConfigKey{tracesRule}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "metrics")
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[syntheticSharedConfig](), []deprecatedConfigKey{tracesRule, metricsRule}, nil))

	// Unmatched retiredGoFields (fake selector or still-active non-"-" field) fail closed.
	type emptyConfig struct{}
	fakeRetired := retiredGoField{YAMLKey: "write.compression", GoField: "NoSuchType.NoSuchField", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
	activeFieldRetired := retiredGoField{YAMLKey: "write.compression", GoField: "WriteConfig.Compression", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
	for _, tc := range []struct {
		name string
		root reflect.Type
		rf   retiredGoField
	}{
		{"unmatched_fake_selector", reflect.TypeFor[emptyConfig](), fakeRetired},
		{"unmatched_active_field", syntheticActiveWriteConfigType(), activeFieldRetired},
	} {
		errs := checkIgnoredExportedConfigFields(tc.root, nil, []retiredGoField{tc.rf})
		require.NotEmpty(t, errs, tc.name)
		assert.ErrorContains(t, errors.Join(errs...), "does not match any reachable exported", tc.name)
	}

	// Slice elements strip parent prefix, so items.legacy cannot authorize them.
	type syntheticSliceConfig struct {
		Items []struct {
			Legacy string `mapstructure:"-"`
		} `mapstructure:"items"`
	}
	for _, oldPath := range []string{"legacy", "items.legacy"} {
		errs = checkIgnoredExportedConfigFields(reflect.TypeFor[syntheticSliceConfig](), []deprecatedConfigKey{{OldPath: oldPath, DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"}}, nil)
		require.Len(t, errs, 1, oldPath)
		assert.ErrorContains(t, errs[0], "Legacy", oldPath)
	}

	// Unnamed-tag (,omitempty) and untagged struct wrappers fail closed.
	type unnamedTagChild struct {
		Legacy string `mapstructure:"-"`
	}
	type unnamedTagConfig struct {
		Nested unnamedTagChild `mapstructure:",omitempty"`
	}
	type untaggedWrapperConfig struct {
		Nested unnamedTagChild
	}
	legacyRule := deprecatedConfigKey{OldPath: "legacy", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"}
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[unnamedTagConfig](), []deprecatedConfigKey{legacyRule}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "unnamedTagChild.Legacy")
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[untaggedWrapperConfig](), []deprecatedConfigKey{legacyRule}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "unnamedTagChild.Legacy")

	// ,squash preserves parent prefix for both exported and unexported embedded structs.
	type SquashedBase struct {
		Legacy string `mapstructure:"-"`
	}
	type squashedConfig struct {
		SquashedBase `mapstructure:",squash"`
	}
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[squashedConfig](), nil, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "SquashedBase.Legacy")
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[squashedConfig](), []deprecatedConfigKey{legacyRule}, nil))

	type unexportedSquashedBase struct {
		Legacy string `mapstructure:"-"`
	}
	type unexportedSquashedConfig struct {
		unexportedSquashedBase `mapstructure:",squash"`
	}
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[unexportedSquashedConfig](), nil, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "unexportedSquashedBase.Legacy")
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[unexportedSquashedConfig](), []deprecatedConfigKey{legacyRule}, nil))

	type wrappedSquashedConfig struct {
		Parent squashedConfig `mapstructure:"parent"`
	}
	type wrappedUnexportedSquashedConfig struct {
		Parent unexportedSquashedConfig `mapstructure:"parent"`
	}
	parentLegacyRule := deprecatedConfigKey{OldPath: "parent.legacy", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "p"}
	for _, tc := range []struct {
		name string
		root reflect.Type
		want string
	}{
		{"exported_parent_prefix", reflect.TypeFor[wrappedSquashedConfig](), "SquashedBase.Legacy"},
		{"unexported_parent_prefix", reflect.TypeFor[wrappedUnexportedSquashedConfig](), "unexportedSquashedBase.Legacy"},
	} {
		errs = checkIgnoredExportedConfigFields(tc.root, []deprecatedConfigKey{legacyRule}, nil)
		require.Len(t, errs, 1, tc.name)
		assert.ErrorContains(t, errs[0], tc.want, tc.name)
		assert.Empty(t, checkIgnoredExportedConfigFields(tc.root, []deprecatedConfigKey{parentLegacyRule}, nil), tc.name)
	}

	// Nil rootType fails closed rather than silently skipping reachability checks.
	errs = checkIgnoredExportedConfigFields(nil, nil, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "rootType must not be nil")

	// Recursive struct cycles terminate and fail closed even with a depth-1 rule.
	type cleanCycleNode struct {
		Next *cleanCycleNode `mapstructure:"next"`
	}
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[cleanCycleNode](), nil, nil))
	type ignoredCycleNode struct {
		Legacy string            `mapstructure:"-"`
		Next   *ignoredCycleNode `mapstructure:"next"`
	}
	type cycleRoot struct {
		Node *ignoredCycleNode `mapstructure:"node"`
	}
	cycleRule := deprecatedConfigKey{OldPath: "node.legacy", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "c"}
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[cycleRoot](), []deprecatedConfigKey{cycleRule}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "ignoredCycleNode.Legacy")

	// Self-referential named non-struct types terminate cleanly and still fail
	// closed when a cycle reaches an exported mapstructure:"-" field.
	type selfList []selfList
	type selfMap map[string]selfMap
	type selfKeyMap map[*selfKeyMap]int
	type selfPtr *selfPtr
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[selfList](), nil, nil))
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[selfMap](), nil, nil))
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[selfKeyMap](), nil, nil))
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[selfPtr](), nil, nil))

	type selfSliceCycleList []struct {
		Legacy string             `mapstructure:"-"`
		Kids   selfSliceCycleList `mapstructure:"kids"`
	}
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[selfSliceCycleList](), []deprecatedConfigKey{legacyRule}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "<anonymous>.Legacy")

	type selfMapCycle map[string]struct {
		Legacy   string       `mapstructure:"-"`
		Children selfMapCycle `mapstructure:"children"`
	}
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[selfMapCycle](), []deprecatedConfigKey{legacyRule}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "<anonymous>.Legacy")

	// Cycle-reachable descendants (struct field, pointer field + pointer-alias
	// cycle, and unexported ,squash embed), map elements, and unexported
	// non-,squash embeds all fail closed even when a matching rule exists.
	type structCycleLeaf struct {
		Legacy string `mapstructure:"-"`
	}
	type structCycleParent struct {
		Child structCycleLeaf    `mapstructure:"child"`
		Next  *structCycleParent `mapstructure:"next"`
	}
	type structCycleRoot struct {
		Node *structCycleParent `mapstructure:"node"`
	}
	type embeddedCycleLegacy struct {
		Legacy string `mapstructure:"-"`
	}
	type embeddedCycleNode struct {
		embeddedCycleLegacy `mapstructure:",squash"`
		Next                *embeddedCycleNode `mapstructure:"next"`
	}
	type embeddedCycleRoot struct {
		Node *embeddedCycleNode `mapstructure:"node"`
	}
	type mapElemConfig struct {
		M map[string]struct {
			Legacy string `mapstructure:"-"`
		} `mapstructure:"m"`
	}
	type unexportedEmbeddedLegacy struct {
		Legacy string `mapstructure:"-"`
	}
	type unexportedEmbeddedConfig struct {
		unexportedEmbeddedLegacy
	}
	childCycleRule := deprecatedConfigKey{OldPath: "node.child.legacy", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "c"}
	mapElemRule := deprecatedConfigKey{OldPath: "m.legacy", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "m"}
	for _, tc := range []struct {
		name string
		root reflect.Type
		rule deprecatedConfigKey
		want string
	}{
		{"cycle_struct_child", reflect.TypeFor[structCycleRoot](), childCycleRule, "structCycleLeaf.Legacy"},
		{"cycle_ptr_alias_child", reflect.TypeFor[ptrCycleRoot](), childCycleRule, "ptrCycleLeaf.Legacy"},
		{"cycle_unexported_squash_embed", reflect.TypeFor[embeddedCycleRoot](), cycleRule, "embeddedCycleLegacy.Legacy"},
		{"map_elem_ignored", reflect.TypeFor[mapElemConfig](), mapElemRule, "<anonymous>.Legacy"},
		{"unexported_non_squash_embed", reflect.TypeFor[unexportedEmbeddedConfig](), legacyRule, "unexportedEmbeddedLegacy.Legacy"},
	} {
		errs = checkIgnoredExportedConfigFields(tc.root, []deprecatedConfigKey{tc.rule}, nil)
		require.Len(t, errs, 1, tc.name)
		assert.ErrorContains(t, errs[0], tc.want, tc.name)
	}

	// Non-cyclic pointer fields preserve their parent YAML prefix and
	// allowlistability across dereference (unlike slices/arrays/maps).
	type ptrPrefixChild struct {
		Legacy string `mapstructure:"-"`
	}
	type ptrPrefixConfig struct {
		Sub *ptrPrefixChild `mapstructure:"sub"`
	}
	ptrSubRule := deprecatedConfigKey{OldPath: "sub.legacy", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "p"}
	ptrSubRetired := retiredGoField{YAMLKey: "sub.legacy", GoField: "ptrPrefixChild.Legacy", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[ptrPrefixConfig](), nil, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], `ptrPrefixChild.Legacy (parent prefix "sub")`)
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[ptrPrefixConfig](), []deprecatedConfigKey{legacyRule}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], `ptrPrefixChild.Legacy (parent prefix "sub")`)
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[ptrPrefixConfig](), []deprecatedConfigKey{ptrSubRule}, nil))
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[ptrPrefixConfig](), nil, []retiredGoField{ptrSubRetired}))

	// Fixed-size array types terminate on self-cycles, fail closed on array
	// elements even when a matching rule exists, and propagate cycle-reachability
	// through array elements to types also reached via a non-cyclic prefix.
	type selfArray [1]*selfArray
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[selfArray](), nil, nil))

	type arrayElemConfig struct {
		Items [2]struct {
			Legacy string `mapstructure:"-"`
		} `mapstructure:"items"`
	}
	arrayElemRule := deprecatedConfigKey{OldPath: "items.legacy", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"}
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[arrayElemConfig](), nil, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "<anonymous>.Legacy")
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[arrayElemConfig](), []deprecatedConfigKey{arrayElemRule}, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "<anonymous>.Legacy")

	type arrayCycleLeaf struct {
		Legacy string `mapstructure:"-"`
	}
	type arrayCycleNode struct {
		Arr  [1]arrayCycleLeaf `mapstructure:"arr"`
		Next *arrayCycleNode   `mapstructure:"next"`
	}
	type arrayCycleBridgeRoot struct {
		Direct *arrayCycleLeaf `mapstructure:"direct"`
		Loop   *arrayCycleNode `mapstructure:"loop"`
	}
	directRule := deprecatedConfigKey{OldPath: "direct.legacy", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "d"}
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[arrayCycleBridgeRoot](), []deprecatedConfigKey{directRule}, nil)
	require.Len(t, errs, 2)
	assert.ErrorContains(t, errors.Join(errs...), `arrayCycleLeaf.Legacy (parent prefix "direct")`)
	assert.ErrorContains(t, errors.Join(errs...), `arrayCycleLeaf.Legacy (parent prefix "")`)

	// Unexported anonymous embeds tagged mapstructure:"-,squash" are still
	// squashed by confmap/mapstructure, so exported mapstructure:"-" fields
	// inside them remain authorizable at the parent prefix.
	type dashSquashBase struct {
		Legacy string `mapstructure:"-"`
	}
	type dashSquashCfg struct {
		dashSquashBase `mapstructure:"-,squash"`
	}
	errs = checkIgnoredExportedConfigFields(reflect.TypeFor[dashSquashCfg](), nil, nil)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], `dashSquashBase.Legacy (parent prefix "")`)
	assert.Empty(t, checkIgnoredExportedConfigFields(reflect.TypeFor[dashSquashCfg](), []deprecatedConfigKey{legacyRule}, nil))
}

// TestConfigInventoryDocRejectsDrift proves the document comparison catches a
// default, type, release or stability that no longer matches the code.
func TestConfigInventoryDocRejectsDrift(t *testing.T) {
	live := indexConfigKeys(liveConfigKeys(t))
	anchors := markdownAnchors(readRepoFile(t, migrationGuideDoc))
	base := parseConfigInventoryDoc(t, readRepoFile(t, configInventoryDoc))
	require.Empty(t, checkConfigInventoryDoc(base, live, configInventoryGolden, deprecatedConfigKeys, anchors))

	mutate := func(name string, f func(r *inventoryDocRow)) {
		t.Run(name, func(t *testing.T) {
			doc := base
			doc.keys = slices.Clone(base.keys)
			i := slices.IndexFunc(doc.keys, func(r inventoryDocRow) bool { return r.Path == "write.max_row_bytes" })
			require.GreaterOrEqual(t, i, 0)
			f(&doc.keys[i])
			errs := checkConfigInventoryDoc(doc, live, configInventoryGolden, deprecatedConfigKeys, anchors)
			require.NotEmpty(t, errs)
			assert.ErrorContains(t, errors.Join(errs...), "write.max_row_bytes")
		})
	}
	mutate("default", func(r *inventoryDocRow) { r.Default = "2097152" })
	mutate("type", func(r *inventoryDocRow) { r.Type = "int64" })
	mutate("since", func(r *inventoryDocRow) { r.Since = "v0.0.2" })
	mutate("stability", func(r *inventoryDocRow) { r.Stability = stabilityExperimental })
	mutate("missing", func(r *inventoryDocRow) { r.Path = "write.max_row_bytez" })
}

// TestLiveConfigKeysShape pins the reflection walker itself: squashed
// upstream blocks surface as top-level keys, nested local blocks are
// flattened, and upstream blocks are leaves.
func TestLiveConfigKeysShape(t *testing.T) {
	live := indexConfigKeys(liveConfigKeys(t))

	assert.Equal(t, configKeyInfo{Path: "timeout", Type: "time.Duration", Default: "5s"}, live["timeout"])
	assert.Equal(t, configKeyInfo{Path: "write.backpressure.decrease_factor", Type: "float64", Default: "0.5"}, live["write.backpressure.decrease_factor"])
	assert.Equal(t, configKeyInfo{Path: "labels", Type: "map[string]string", Default: defaultUnset}, live["labels"])
	assert.Equal(t, configKeyInfo{Path: "credentials.json", Type: "configopaque.String", Default: `""`}, live["credentials.json"])
	assert.Equal(t, defaultUpstream, live["sending_queue"].Default)
	assert.Equal(t, "configoptional.Optional[queuebatch.Config]", live["sending_queue"].Type)
	assert.Equal(t, defaultUpstream, live["retry_on_failure"].Default)
	assert.Equal(t, "configretry.BackOffConfig", live["retry_on_failure"].Type)
	assert.Equal(t, defaultUpstream, live["endpoint.tls"].Default)
	assert.Equal(t, "configtls.ClientConfig", live["endpoint.tls"].Type)

	for path := range live {
		assert.NotContains(t, path, "..", path)
		assert.False(t, strings.HasSuffix(path, "."), path)
	}
}

// --- reflection ------------------------------------------------------------

// liveConfigKeys walks Config by reflection and returns every leaf key with
// its Go type and the default createDefaultConfig() assigns, sorted by path.
func liveConfigKeys(t *testing.T) []configKeyInfo {
	t.Helper()
	cfg, ok := createDefaultConfig().(*Config)
	require.True(t, ok)
	var out []configKeyInfo
	walkConfigKeys(t, reflect.ValueOf(cfg).Elem(), "", &out)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func walkConfigKeys(t *testing.T, v reflect.Value, prefix string, out *[]configKeyInfo) {
	t.Helper()
	st := v.Type()
	for i := range st.NumField() {
		f := st.Field(i)
		if !f.IsExported() {
			continue
		}
		tag, ok := f.Tag.Lookup("mapstructure")
		require.Truef(t, ok, "%s.%s has no mapstructure tag", st.Name(), f.Name)
		name, opts, _ := strings.Cut(tag, ",")
		if name == "-" {
			continue
		}
		fv := v.Field(i)
		if slices.Contains(strings.Split(opts, ","), "squash") {
			require.Equalf(t, reflect.Struct, fv.Kind(), "%s.%s squashes a non-struct", st.Name(), f.Name)
			walkConfigKeys(t, fv, prefix, out)
			continue
		}
		require.NotEmptyf(t, name, "%s.%s has an unnamed mapstructure tag", st.Name(), f.Name)
		path := prefix + name
		if fv.Kind() == reflect.Struct && strings.HasPrefix(fv.Type().PkgPath(), modulePath) {
			walkConfigKeys(t, fv, path+".", out)
			continue
		}
		*out = append(*out, configKeyInfo{Path: path, Type: shortTypeName(fv.Type()), Default: renderDefault(t, path, fv)})
	}
}

var importPathPrefix = regexp.MustCompile(`[\w.-]+(/[\w.-]+)+/`)

// shortTypeName renders a type the way the documentation names it: package
// qualified, without import paths inside generic parameters.
func shortTypeName(t reflect.Type) string {
	return importPathPrefix.ReplaceAllString(t.String(), "")
}

func renderDefault(t *testing.T, path string, v reflect.Value) string {
	t.Helper()
	if v.Type() == reflect.TypeFor[time.Duration]() {
		return v.Interface().(time.Duration).String()
	}
	switch v.Kind() {
	case reflect.String:
		return strconv.Quote(v.String())
	case reflect.Bool:
		return strconv.FormatBool(v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10)
	case reflect.Float32, reflect.Float64:
		return strconv.FormatFloat(v.Float(), 'g', -1, 64)
	case reflect.Slice, reflect.Map:
		if v.IsNil() || v.Len() == 0 {
			return defaultUnset
		}
		return fmt.Sprint(v.Interface())
	case reflect.Struct:
		return defaultUpstream
	default:
		t.Fatalf("%s: unsupported config field kind %s", path, v.Kind())
		return ""
	}
}

func indexConfigKeys(keys []configKeyInfo) map[string]configKeyInfo {
	out := make(map[string]configKeyInfo, len(keys))
	for _, k := range keys {
		out[k.Path] = k
	}
	return out
}

// --- the gate --------------------------------------------------------------

// checkIgnoredExportedConfigFields verifies that every exported mapstructure:"-"
// struct field reachable from rootType (within this module) is uniquely
// authorized by a validated post-v1.0.0 deprecatedConfigKeys or retiredGoFields
// entry at the exact reachable parent prefix, and that every retiredGoFields
// entry matches at least one such reachable field.
func checkIgnoredExportedConfigFields(rootType reflect.Type, deprecated []deprecatedConfigKey, retired []retiredGoField) []error {
	_, _, errs := inspectIgnoredExportedConfigFields(rootType, deprecated, retired)
	return errs
}

type ignoredExportedFieldSite struct {
	owner         reflect.Type
	label         string
	fieldName     string
	fieldType     reflect.Type
	prefix        string
	allowlistable bool
}

// collectIgnoredExportedConfigFields walks rootType (within this module) and
// returns every reachable exported mapstructure:"-" field site alongside the
// set of struct types participating in or reachable from a type cycle.
func collectIgnoredExportedConfigFields(rootType reflect.Type) ([]ignoredExportedFieldSite, map[reflect.Type]bool) {
	cycleTypes := make(map[reflect.Type]bool)
	if rootType == nil {
		return nil, cycleTypes
	}
	var sites []ignoredExportedFieldSite
	markedCycle := make(map[reflect.Type]bool)
	var markCycleReachable func(t reflect.Type)
	markCycleReachable = func(t reflect.Type) {
		if markedCycle[t] {
			return
		}
		markedCycle[t] = true
		switch t.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			markCycleReachable(t.Elem())
		case reflect.Map:
			markCycleReachable(t.Key())
			markCycleReachable(t.Elem())
		case reflect.Struct:
			if t.PkgPath() != "" && !strings.HasPrefix(t.PkgPath(), modulePath) {
				return
			}
			cycleTypes[t] = true
			for i := range t.NumField() {
				if f := t.Field(i); f.IsExported() || f.Anonymous {
					markCycleReachable(f.Type)
				}
			}
		}
	}

	var walkType func(t reflect.Type, prefix string, allowlistable bool, stack []reflect.Type)
	walkType = func(t reflect.Type, prefix string, allowlistable bool, stack []reflect.Type) {
		switch t.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map, reflect.Struct:
			if t.Kind() == reflect.Struct && t.PkgPath() != "" && !strings.HasPrefix(t.PkgPath(), modulePath) {
				return
			}
			if idx := slices.Index(stack, t); idx >= 0 {
				for _, ct := range stack[idx:] {
					markCycleReachable(ct)
				}
				return
			}
			stack = append(stack[:len(stack):len(stack)], t)
		default:
			return
		}
		switch t.Kind() {
		case reflect.Pointer:
			walkType(t.Elem(), prefix, allowlistable, stack)
		case reflect.Slice, reflect.Array:
			walkType(t.Elem(), "", false, stack)
		case reflect.Map:
			walkType(t.Key(), "", false, stack)
			walkType(t.Elem(), "", false, stack)
		case reflect.Struct:
			label := t.Name()
			if label == "" {
				label = "<anonymous>"
			}
			for i := range t.NumField() {
				f := t.Field(i)
				tag, ok := f.Tag.Lookup("mapstructure")
				if !f.IsExported() {
					if f.Anonymous {
						if ok {
							_, opts, _ := strings.Cut(tag, ",")
							if slices.Contains(strings.Split(opts, ","), "squash") {
								walkType(f.Type, prefix, allowlistable, stack)
								continue
							}
						}
						walkType(f.Type, "", false, stack)
					}
					continue
				}
				if !ok {
					walkType(f.Type, "", false, stack)
					continue
				}
				name, opts, _ := strings.Cut(tag, ",")
				if name == "-" {
					sites = append(sites, ignoredExportedFieldSite{
						owner:         t,
						label:         label,
						fieldName:     f.Name,
						fieldType:     f.Type,
						prefix:        prefix,
						allowlistable: allowlistable,
					})
					walkType(f.Type, "", false, stack)
					continue
				}
				nextPrefix, childAllow := prefix, allowlistable
				if !slices.Contains(strings.Split(opts, ","), "squash") {
					switch {
					case name == "":
						childAllow = false
					case prefix == "":
						nextPrefix = name
					default:
						nextPrefix = prefix + "." + name
					}
				}
				walkType(f.Type, nextPrefix, childAllow, stack)
			}
		}
	}
	walkType(rootType, "", true, nil)
	return sites, cycleTypes
}

func inspectIgnoredExportedConfigFields(rootType reflect.Type, deprecated []deprecatedConfigKey, retired []retiredGoField) ([]deprecatedConfigKey, []retiredGoField, []error) {
	postV1Deprecated, validRetired, errs := validatedPostV1RetirementRegistries(deprecated, retired)
	if rootType == nil {
		return postV1Deprecated, nil, append(errs, errors.New("rootType must not be nil"))
	}
	sites, cycleTypes := collectIgnoredExportedConfigFields(rootType)

	matchedIdx := make([]bool, len(validRetired))
	for _, s := range sites {
		if !s.allowlistable || cycleTypes[s.owner] {
			errs = append(errs, fmt.Errorf("exported mapstructure:\"-\" field %s.%s (parent prefix %q) has no validated post-v1.0.0 deprecatedConfigKeys or retiredGoFields entry", s.label, s.fieldName, s.prefix))
			continue
		}
		if rfIdx, ok := matchAuthorizedIgnoredExportedField(s.owner.Name(), s.fieldName, s.prefix, postV1Deprecated, validRetired); ok {
			if rfIdx >= 0 {
				matchedIdx[rfIdx] = true
			}
			continue
		}
		errs = append(errs, fmt.Errorf("exported mapstructure:\"-\" field %s.%s (parent prefix %q) has no validated post-v1.0.0 deprecatedConfigKeys or retiredGoFields entry", s.label, s.fieldName, s.prefix))
	}
	var matchedRetired []retiredGoField
	for i, rf := range validRetired {
		if matchedIdx[i] {
			matchedRetired = append(matchedRetired, rf)
			continue
		}
		errs = append(errs, fmt.Errorf("retiredGoFields[%d] (%s -> %s) does not match any reachable exported mapstructure:\"-\" field on %s", i, rf.YAMLKey, rf.GoField, rootType.Name()))
	}
	return postV1Deprecated, matchedRetired, errs
}

func matchAuthorizedIgnoredExportedField(structName, fieldName, parentPrefix string, postV1Deprecated []deprecatedConfigKey, validRetired []retiredGoField) (int, bool) {
	if structName != "" {
		selector, matches, idx := structName+"."+fieldName, 0, -1
		for i, rf := range validRetired {
			if parent, _ := splitYAMLPath(rf.YAMLKey); rf.GoField == selector && parent == parentPrefix {
				matches++
				idx = i
			}
		}
		if matches > 0 {
			return idx, matches == 1
		}
	}
	wantNorm, matches := strings.ToLower(fieldName), 0
	for _, r := range postV1Deprecated {
		parent, leaf := splitYAMLPath(r.OldPath)
		if parent == parentPrefix && strings.ReplaceAll(strings.ToLower(leaf), "_", "") == wantNorm {
			matches++
		}
	}
	return -1, matches == 1
}

// checkConfigInventory compares the live key set with the golden inventory,
// the deprecation registry, and N+2 removed retiredGoFields entries. It is pure
// so the tests above can feed it deliberately broken inputs.
func checkConfigInventory(live map[string]configKeyInfo, golden map[string]configKeyGolden, rules []deprecatedConfigKey, retired []retiredGoField) []error {
	var errs []error
	for _, path := range sortedPaths(golden) {
		g := golden[path]
		if !releasePattern.MatchString(g.Since) {
			errs = append(errs, fmt.Errorf("%s: golden Since %q is not a release tag", path, g.Since))
		}
		if g.Stability != stabilityStable && g.Stability != stabilityExperimental {
			errs = append(errs, fmt.Errorf("%s: golden Stability %q is neither %q nor %q", path, g.Stability, stabilityStable, stabilityExperimental))
		}
		if _, ok := live[path]; ok {
			continue
		}
		if !isRetiredByRule(path, rules) {
			errs = append(errs, fmt.Errorf("%s: key left Config without a deprecatedConfigKeys entry; register the rename or removal in config_deprecation.go and document it in %s", path, migrationGuideDoc))
		}
	}
	for _, path := range sortedPaths(live) {
		if _, ok := golden[path]; !ok {
			errs = append(errs, fmt.Errorf("%s: key is declared in Config but not in configInventoryGolden; add it there and to %s", path, configInventoryDoc))
		}
	}
	for _, r := range rules {
		if hasKeyOrBlock(live, r.OldPath) {
			errs = append(errs, fmt.Errorf("deprecation rule %s: key is still declared in Config; a rule may only retire a key that no longer exists", r.OldPath))
		}
		if r.NewPath != "" {
			if !hasKeyOrBlock(live, r.NewPath) {
				errs = append(errs, fmt.Errorf("deprecation rule %s: replacement %s is not a declared key", r.OldPath, r.NewPath))
			}
		}
	}
	for _, rf := range retired {
		if rf.RemovedIn == "" {
			continue
		}
		if hasKeyOrBlock(live, rf.YAMLKey) {
			errs = append(errs, fmt.Errorf("retired field %s (%s): removed key is still declared in Config", rf.YAMLKey, rf.GoField))
		}
	}
	return errs
}

// hasBlockPrefix reports whether path is a block prefix of at least one
// "<path>.*" leaf key in m.
func hasBlockPrefix[V any](m map[string]V, path string) bool {
	prefix := path + "."
	for k := range m {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

// hasKeyOrBlock reports whether path is an exact leaf key in m or a block
// prefix of at least one "<path>.*" leaf key in m.
func hasKeyOrBlock[V any](m map[string]V, path string) bool {
	if _, ok := m[path]; ok {
		return true
	}
	return hasBlockPrefix(m, path)
}

// isRetiredByRule reports whether leaf key path is retired by any rule in
// rules, either by exact OldPath match or by an "<OldPath>." block prefix.
func isRetiredByRule(path string, rules []deprecatedConfigKey) bool {
	for _, r := range rules {
		if r.OldPath == path || strings.HasPrefix(path, r.OldPath+".") {
			return true
		}
	}
	return false
}

// checkConfigInventoryDoc compares docs/config-inventory.md with the code.
func checkConfigInventoryDoc(doc inventoryDoc, live map[string]configKeyInfo, golden map[string]configKeyGolden, rules []deprecatedConfigKey, anchors map[string]struct{}) []error {
	var errs []error
	rows := make(map[string]inventoryDocRow, len(doc.keys))
	for _, r := range doc.keys {
		if _, dup := rows[r.Path]; dup {
			errs = append(errs, fmt.Errorf("%s: listed twice in %s", r.Path, configInventoryDoc))
		}
		rows[r.Path] = r
	}
	for _, path := range sortedPaths(live) {
		row, ok := rows[path]
		if !ok {
			errs = append(errs, fmt.Errorf("%s: missing from the keys table in %s", path, configInventoryDoc))
			continue
		}
		if row.Type != live[path].Type {
			errs = append(errs, fmt.Errorf("%s: documented type %q, code has %q", path, row.Type, live[path].Type))
		}
		if row.Default != live[path].Default {
			errs = append(errs, fmt.Errorf("%s: documented default %q, code has %q", path, row.Default, live[path].Default))
		}
		if g, ok := golden[path]; ok {
			if row.Since != g.Since {
				errs = append(errs, fmt.Errorf("%s: documented Since %q, golden has %q", path, row.Since, g.Since))
			}
			if row.Stability != g.Stability {
				errs = append(errs, fmt.Errorf("%s: documented stability %q, golden has %q", path, row.Stability, g.Stability))
			}
		}
		if strings.TrimSpace(row.Notes) == "" {
			errs = append(errs, fmt.Errorf("%s: notes column is empty in %s", path, configInventoryDoc))
		}
	}
	for _, path := range sortedPaths(rows) {
		if _, ok := live[path]; !ok {
			errs = append(errs, fmt.Errorf("%s: documented in %s but not declared in Config", path, configInventoryDoc))
		}
	}

	docRules := make(map[string]deprecatedDocRow, len(doc.deprecated))
	for _, r := range doc.deprecated {
		docRules[r.OldPath] = r
	}
	for _, r := range rules {
		row, ok := docRules[r.OldPath]
		if !ok {
			errs = append(errs, fmt.Errorf("deprecation rule %s: missing from the deprecated keys table in %s", r.OldPath, configInventoryDoc))
			continue
		}
		want := deprecatedDocRow(r)
		if row != want {
			errs = append(errs, fmt.Errorf("deprecation rule %s: documented as %+v, code has %+v", r.OldPath, row, want))
		}
		if _, ok := anchors[r.Anchor]; !ok {
			errs = append(errs, fmt.Errorf("deprecation rule %s: anchor %q has no heading in %s", r.OldPath, r.Anchor, migrationGuideDoc))
		}
	}
	for _, r := range doc.deprecated {
		if !slices.ContainsFunc(rules, func(rule deprecatedConfigKey) bool { return rule.OldPath == r.OldPath }) {
			errs = append(errs, fmt.Errorf("deprecated keys table lists %s, which has no deprecatedConfigKeys entry", r.OldPath))
		}
	}
	return errs
}

// --- markdown --------------------------------------------------------------

type inventoryDocRow struct {
	Path, Type, Default, Since, Stability, Notes string
}

type deprecatedDocRow struct {
	OldPath, NewPath, DeprecatedIn, RemovalEarliest, Anchor string
}

type inventoryDoc struct {
	keys       []inventoryDocRow
	deprecated []deprecatedDocRow
}

// parseConfigInventoryDoc reads the two tables under "## Keys" and
// "## Deprecated keys". Cells are stripped of surrounding backticks; a
// deprecated-keys row whose first cell is "none" is the empty placeholder.
func parseConfigInventoryDoc(t *testing.T, data []byte) inventoryDoc {
	t.Helper()
	var doc inventoryDoc
	keyRows := markdownTable(t, data, "## Keys")
	for _, cells := range keyRows {
		require.Lenf(t, cells, 6, "keys table row %v must have 6 columns", cells)
		doc.keys = append(doc.keys, inventoryDocRow{
			Path: cells[0], Type: cells[1], Default: cells[2], Since: cells[3], Stability: cells[4], Notes: cells[5],
		})
	}
	for _, cells := range markdownTable(t, data, "## Deprecated keys") {
		require.Lenf(t, cells, 5, "deprecated keys table row %v must have 5 columns", cells)
		if cells[0] == "none" {
			continue
		}
		doc.deprecated = append(doc.deprecated, deprecatedDocRow{
			OldPath: cells[0], NewPath: cells[1], DeprecatedIn: cells[2], RemovalEarliest: cells[3], Anchor: cells[4],
		})
	}
	return doc
}

// markdownTable returns the body rows of the first table under heading.
func markdownTable(t *testing.T, data []byte, heading string) [][]string {
	t.Helper()
	var (
		rows      [][]string
		inSection bool
		inTable   bool
		headerSep bool
	)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == heading:
			inSection = true
			continue
		case !inSection:
			continue
		case strings.HasPrefix(line, "## "):
			require.Truef(t, inTable, "no table found under %q", heading)
			return rows
		case !strings.HasPrefix(line, "|"):
			if inTable {
				return rows
			}
			continue
		}
		inTable = true
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.Trim(strings.TrimSpace(cells[i]), "`")
		}
		if !headerSep {
			if strings.HasPrefix(cells[0], "---") {
				headerSep = true
			}
			continue
		}
		rows = append(rows, cells)
	}
	require.NoError(t, sc.Err())
	require.Truef(t, inTable, "no table found under %q", heading)
	return rows
}

var (
	markdownHeading  = regexp.MustCompile(`^#{1,6}\s+(.*?)\s*$`)
	anchorDropChars  = regexp.MustCompile(`[^a-z0-9 _-]`)
	anchorCollapseWS = regexp.MustCompile(` `)
)

// markdownAnchors returns the GitHub-style anchors of every heading, with a
// numeric suffix for repeated headings, the way GitHub renders them.
func markdownAnchors(data []byte) map[string]struct{} {
	out := make(map[string]struct{})
	seen := make(map[string]int)
	inFence := false
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		m := markdownHeading.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		title := strings.ReplaceAll(m[1], "`", "")
		slug := anchorDropChars.ReplaceAllString(strings.ToLower(title), "")
		slug = anchorCollapseWS.ReplaceAllString(slug, "-")
		if n := seen[slug]; n > 0 {
			out[fmt.Sprintf("%s-%d", slug, n)] = struct{}{}
		} else {
			out[slug] = struct{}{}
		}
		seen[slug]++
	}
	return out
}

func normalizeEOL(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

func readRepoFile(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(".", filepath.FromSlash(rel)))
	require.NoError(t, err)
	return []byte(normalizeEOL(string(data)))
}

func sortedPaths[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

var readmeConfigRootType = reflect.TypeFor[Config]()

func checkReadmeDocumentedConfigKeys(live map[string]configKeyInfo, readme string) []error {
	return checkDocumentedConfigKeys(live, deprecatedConfigKeys, retiredGoFields, readmeConfigRootType, "README.md", readme)
}

// TestBetaDocumentationLinksAndSections verifies that README.md links the
// configuration inventory, migration guide, and cost-estimation guide,
// documents known limitations and feature-gate status, and references only
// valid Config keys outside fenced code blocks.
func TestBetaDocumentationLinksAndSections(t *testing.T) {
	live := indexConfigKeys(liveConfigKeys(t))
	sharedTopics := []string{
		"\n## Known limitations and misuse\n",
		"\n## Feature gates\n",
		"no component-specific feature gates",
		"pkg.exporterhelper.queueBatchEnabled",
		"_dedup",
		"sending_queue.storage",
		"quarantine.enabled",
		"write.stream_pool_size",
		"write.max_request_bytes",
		"auto_create",
		"endpoint.without_authentication",
		"docs/cost-estimation.md",
		"redaction.enabled",
	}

	readme := string(readRepoFile(t, "README.md"))
	for _, want := range append([]string{
		"(docs/config-inventory.md)",
		"(docs/migration.md)",
		"(docs/cost-estimation.md)",
	}, sharedTopics...) {
		assert.Containsf(t, readme, want, "README.md must include %q", want)
	}
	if wantRoot := reflect.TypeFor[Config](); readmeConfigRootType != wantRoot {
		if readmeConfigRootType != nil && readmeConfigRootType.String() == wantRoot.String() {
			t.Fatalf("readmeConfigRootType = %v (pkg %q), want %v (pkg %q)", readmeConfigRootType, readmeConfigRootType.PkgPath(), wantRoot, wantRoot.PkgPath())
		}
		t.Fatalf("readmeConfigRootType = %v, want %v", readmeConfigRootType, wantRoot)
	}
	for _, err := range checkReadmeDocumentedConfigKeys(live, readme) {
		assert.NoError(t, err)
	}

	// Mutates package-level registry and root-type globals; must stay sequential
	// (do not add t.Parallel()).
	t.Run("readme_check_wires_deprecated_and_retired_registries", func(t *testing.T) {
		savedDeprecated := deprecatedConfigKeys
		savedRetired := retiredGoFields
		savedRootType := readmeConfigRootType
		t.Cleanup(func() {
			deprecatedConfigKeys = savedDeprecated
			retiredGoFields = savedRetired
			readmeConfigRootType = savedRootType
		})

		type retiredReadmeBlockCfg struct {
			LegacyKeepalive   KeepaliveConfig `mapstructure:"-"`
			ArchivedKeepalive KeepaliveConfig `mapstructure:"-"`
		}
		readmeConfigRootType = reflect.TypeFor[retiredReadmeBlockCfg]()
		deprecatedConfigKeys = []deprecatedConfigKey{
			{
				OldPath:         "legacy_block.old_bucket",
				NewPath:         "write.stream_pool_size",
				DeprecatedIn:    "v1.1.0",
				RemovalEarliest: "v1.3.0",
				Anchor:          "anchor",
			},
			{
				OldPath:         "legacy_keepalive",
				NewPath:         "",
				DeprecatedIn:    "v1.1.0",
				RemovalEarliest: "v1.3.0",
				Anchor:          "anchor",
			},
		}
		retiredGoFields = []retiredGoField{
			{
				YAMLKey:      "removed_block.old_field",
				GoField:      "RemovedBlockConfig.OldField",
				DeprecatedIn: "v1.1.0",
				RemovedIn:    "v1.3.0",
			},
			{
				YAMLKey:      "removed_keepalive",
				GoField:      "retiredReadmeBlockCfg.ArchivedKeepalive",
				DeprecatedIn: "v1.1.0",
				RemovedIn:    "v1.3.0",
			},
		}

		for _, tc := range []struct {
			name string
			doc  string
			want string
		}{
			{"deprecated_dotted_key", "# README\nUses `legacy_block.old_bucket`.\n", "legacy_block.old_bucket"},
			{"retired_dotted_key", "# README\nUses `removed_block.old_field`.\n", "removed_block.old_field"},
			{"deprecated_single_segment_block_no_replacement", "# README\nUses `legacy_keepalive.timeout`.\n", "legacy_keepalive.timeout"},
			{"retired_single_segment_block", "# README\nUses `removed_keepalive.timeout`.\n", "removed_keepalive.timeout"},
		} {
			errs := checkReadmeDocumentedConfigKeys(live, tc.doc)
			require.Len(t, errs, 1, tc.name)
			assert.ErrorContains(t, errs[0], tc.want, tc.name)
		}
	})
}

func TestBetaDocumentationGuardRejectsUnknownKeysAndHandlesEOL(t *testing.T) {
	live := indexConfigKeys(liveConfigKeys(t))

	badDoc := strings.Join([]string{
		"Valid keys: `limits.max_attribute_count`, `write.max_row_bytes`, `limits.*`, `write.keepalive.*`, `sending_queue.storage`, `bigquery.tables.get`, `docs/config-inventory.md`, `cfg.Validate()`.",
		"```yaml",
		"# Fenced snippets are checked by confmap tests, not prose key scanning:",
		"limits.max_attributes: 10",
		"```",
		"Bad keys in prose: `limits.max_attributes`, `limits.max_row_bytes`, `redaction.redact_prompts`, `limits.unknown.*`, `limits.max_*.foo`.",
	}, "\n")
	errs := checkDocumentedConfigKeys(live, nil, nil, nil, "mutant.md", badDoc)
	require.Len(t, errs, 5, "expected all 5 invalid dotted config tokens outside code fences to fail: %v", errs)
	joined := errors.Join(errs...).Error()
	for _, bad := range []string{
		"limits.max_attributes",
		"limits.max_row_bytes",
		"redaction.redact_prompts",
		"limits.unknown.*",
		"limits.max_*.foo",
	} {
		assert.Contains(t, joined, bad)
	}

	// Verify Windows CRLF (\r\n) and lone CR (\r) normalization in
	// checkDocumentedConfigKeys.
	crlfDoc := "# Header\r\n\r\nValid: `redaction.redact_log_body`.\r\n\r\n## Feature gates\r\rUses `sending_queue.batch`.\r\n"
	assert.Empty(t, checkDocumentedConfigKeys(live, nil, nil, nil, "crlf.md", crlfDoc))

	t.Run("deprecated_keys_section_accepts_only_registered_old_paths", func(t *testing.T) {
		retiredRules := []deprecatedConfigKey{testRenameRule}
		docWithRegistered := strings.Join([]string{
			"## Keys",
			"| `write.stream_pool_size` | `int` | `1` | v0.0.1 | stable | Live key. |",
			"",
			"## Deprecated keys",
			"| Old key | Replacement | Deprecated in | Earliest removal | Migration anchor |",
			"| --- | --- | --- | --- | --- |",
			"| `write.legacy_pool_size` | `write.stream_pool_size` | v1.1.0 | v1.3.0 | `anchor` |",
		}, "\n")
		assert.Empty(t, checkDocumentedConfigKeys(live, retiredRules, nil, nil, "inventory.md", docWithRegistered))

		// Unregistered retired key inside ## Deprecated keys must fail.
		errs := checkDocumentedConfigKeys(live, nil, nil, nil, "inventory.md", docWithRegistered)
		require.Len(t, errs, 1)
		assert.ErrorContains(t, errs[0], "write.legacy_pool_size")

		// A typo inside ## Deprecated keys must still fail even when another
		// key is registered.
		docWithTypo := docWithRegistered + "\n| `write.typo_pool_size` | `write.stream_pool_size` | v1.1.0 | v1.3.0 | `anchor` |\n"
		errs = checkDocumentedConfigKeys(live, retiredRules, nil, nil, "inventory.md", docWithTypo)
		require.Len(t, errs, 1)
		assert.ErrorContains(t, errs[0], "write.typo_pool_size")

		// A registered OldPath mentioned outside ## Deprecated keys — before
		// the first ## heading, in an earlier ## section, in a subsequent ##
		// section, or after an H1 (# ) heading — must still fail.
		docBeforeFirstHeading := "Intro mentioning `write.legacy_pool_size` before any heading.\n\n" + docWithRegistered
		errs = checkDocumentedConfigKeys(live, retiredRules, nil, nil, "inventory.md", docBeforeFirstHeading)
		require.Len(t, errs, 1)
		assert.ErrorContains(t, errs[0], "write.legacy_pool_size")

		docOutsideSection := docWithRegistered + "\n## Notes\nDo not use `write.legacy_pool_size` here.\n"
		errs = checkDocumentedConfigKeys(live, retiredRules, nil, nil, "inventory.md", docOutsideSection)
		require.Len(t, errs, 1)
		assert.ErrorContains(t, errs[0], "write.legacy_pool_size")

		docAfterH1 := docWithRegistered + "\n# Appendix\nDo not use `write.legacy_pool_size` here.\n"
		errs = checkDocumentedConfigKeys(live, retiredRules, nil, nil, "inventory.md", docAfterH1)
		require.Len(t, errs, 1)
		assert.ErrorContains(t, errs[0], "write.legacy_pool_size")

		// A "## Deprecated keys" heading inside an HTML comment, tilde fence,
		// or 4-space indented block must not open the deprecated section.
		for _, tc := range []struct {
			name string
			doc  string
		}{
			{
				name: "html_comment_heading",
				doc:  "<!--\n## Deprecated keys\n-->\nMentions `write.legacy_pool_size`.\n",
			},
			{
				name: "tilde_fence_heading",
				doc:  "~~~\n## Deprecated keys\n~~~\nMentions `write.legacy_pool_size`.\n",
			},
			{
				name: "indented_code_heading",
				doc:  "    ## Deprecated keys\nMentions `write.legacy_pool_size`.\n",
			},
			{
				name: "four_space_indented_fence_does_not_hide_section_reset",
				doc:  "## Deprecated keys\n    ```yaml\n## Notes\nMentions `write.legacy_pool_size`.\n",
			},
			{
				name: "tab_indented_fence_does_not_hide_section_reset",
				doc:  "## Deprecated keys\n\t```yaml\n## Notes\nMentions `write.legacy_pool_size`.\n",
			},
			{
				name: "space_tab_indented_fence_does_not_hide_section_reset",
				doc:  "## Deprecated keys\n \t```yaml\n## Notes\nMentions `write.legacy_pool_size`.\n",
			},
			{
				name: "space_tab_indented_heading",
				doc:  " \t## Deprecated keys\nMentions `write.legacy_pool_size`.\n",
			},
			{"four_space_indented_html_comment_does_not_hide_section_reset", "## Deprecated keys\n    <!--\n## Notes\nMentions `write.legacy_pool_size`.\n"},
			{"four_space_indented_pre_does_not_hide_section_reset", "## Deprecated keys\n    <pre>\n## Notes\nMentions `write.legacy_pool_size`.\n"},
			{"tab_indented_html_comment_does_not_hide_section_reset", "## Deprecated keys\n\t<!--\n## Notes\nMentions `write.legacy_pool_size`.\n"},
		} {
			errs = checkDocumentedConfigKeys(live, retiredRules, nil, nil, "inventory.md", tc.doc)
			require.Len(t, errs, 1, tc.name)
			assert.ErrorContains(t, errs[0], "write.legacy_pool_size", tc.name)
		}

		// Retiring an entire top-level block (no keys left in live) must keep
		// that block prefix checked inside and outside ## Deprecated keys.
		retiredBlockRule := []deprecatedConfigKey{{
			OldPath:         "legacy_block.old_bucket",
			NewPath:         "write.stream_pool_size",
			DeprecatedIn:    "v1.1.0",
			RemovalEarliest: "v1.3.0",
			Anchor:          "anchor",
		}}
		blockDoc := "## Deprecated keys\n| `legacy_block.old_bucket` | `write.stream_pool_size` | v1.1.0 | v1.3.0 | `anchor` |\n"
		assert.Empty(t, checkDocumentedConfigKeys(live, retiredBlockRule, nil, nil, "inventory.md", blockDoc))

		errs = checkDocumentedConfigKeys(live, retiredBlockRule, nil, nil, "inventory.md", blockDoc+"| `legacy_block.typo_bucket` | `write.stream_pool_size` | v1.1.0 | v1.3.0 | `anchor` |\n")
		require.Len(t, errs, 1)
		assert.ErrorContains(t, errs[0], "legacy_block.typo_bucket")

		errs = checkDocumentedConfigKeys(live, retiredBlockRule, nil, nil, "inventory.md", blockDoc+"\n## Notes\nUses `legacy_block.old_bucket`.\n")
		require.Len(t, errs, 1)
		assert.ErrorContains(t, errs[0], "legacy_block.old_bucket")

		// Single-segment retired block (OldPath without a dot) must also seed
		// topBlocks when its replacement is a live block, so typos and stray
		// dotted references fail inside and outside ## Deprecated keys.
		singleSegRule := []deprecatedConfigKey{{OldPath: "legacy_keepalive", NewPath: "write.keepalive", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"}}
		singleSegDoc := "## Deprecated keys\n| `legacy_keepalive` | `write.keepalive` | v1.1.0 | v1.3.0 | `anchor` |\n"
		assert.Empty(t, checkDocumentedConfigKeys(live, singleSegRule, nil, nil, "inventory.md", singleSegDoc))
		for _, badDoc := range []string{
			singleSegDoc + "Typo `legacy_keepalive.typo_timeout`.\n",
			singleSegDoc + "\n## Notes\nUses `legacy_keepalive.timeout`.\n",
		} {
			errs = checkDocumentedConfigKeys(live, singleSegRule, nil, nil, "inventory.md", badDoc)
			require.Len(t, errs, 1)
			assert.ErrorContains(t, errs[0], "legacy_keepalive.")
		}

		// Retiring a top-level scalar, map, or TextUnmarshaler scalar struct
		// (whether actively deprecated or N+2 removed) must NOT turn that key
		// into a block prefix, so dotted prose such as `project.dataset` is
		// not falsely flagged. By contrast, retiring a nested key
		// (`legacy_block.*`) or a top-level config-block struct — whether
		// local (`KeepaliveConfig`) or upstream (`configretry.BackOffConfig`,
		// `configoptional.Optional[exporterhelper.QueueBatchConfig]`) — must
		// seed topBlocks so stale child references fail inside and outside
		// ## Deprecated keys (including in README-style docs with no
		// ## Deprecated keys section).
		type squashedRetiredBlock struct {
			SquashedKeepalive KeepaliveConfig `mapstructure:"-"`
		}
		type nestedRetiredBlock struct {
			NestedOnly KeepaliveConfig `mapstructure:"-"`
		}
		type retiredTopLevelCfg struct {
			squashedRetiredBlock `mapstructure:",squash"`
			Nested               nestedRetiredBlock                                       `mapstructure:"nested"`
			Project              string                                                   `mapstructure:"-"`
			Labels               map[string]string                                        `mapstructure:"-"`
			Timestamp            time.Time                                                `mapstructure:"-"`
			LegacyOptScalar      configoptional.Optional[string]                          `mapstructure:"-"`
			LegacyKeepalive      KeepaliveConfig                                          `mapstructure:"-"`
			AltKeepalive         *KeepaliveConfig                                         `mapstructure:"-"`
			LegacyRetry          configretry.BackOffConfig                                `mapstructure:"-"`
			LegacyQueue          configoptional.Optional[exporterhelper.QueueBatchConfig] `mapstructure:"-"`
		}
		retiredTopType := reflect.TypeFor[retiredTopLevelCfg]()

		// A nested mapstructure:"-" struct field inside a sub-block has a
		// non-empty parent prefix and must NOT seed a top-level topBlocks entry
		// for a same-named single-segment rule or retiredGoField.
		nestedCollisionDoc := "## Notes\nMentions `nested_only.note`.\n"
		assert.Empty(t, checkDocumentedConfigKeys(
			live,
			[]deprecatedConfigKey{{OldPath: "nested_only", NewPath: "", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"}},
			nil,
			retiredTopType,
			"inventory.md",
			nestedCollisionDoc,
		))
		assert.Empty(t, checkDocumentedConfigKeys(
			live,
			nil,
			[]retiredGoField{{YAMLKey: "nested_only", GoField: "nestedRetiredBlock.NestedOnly", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}},
			retiredTopType,
			"inventory.md",
			nestedCollisionDoc,
		))

		// A mapstructure:"-" struct field reached through a slice has
		// prefix == "" and !cycleTypes[owner], so only !s.allowlistable keeps
		// it from seeding a top-level topBlocks entry.
		type sliceItemRetiredBlock struct {
			SliceOnly KeepaliveConfig `mapstructure:"-"`
		}
		type sliceRetiredTopCfg struct {
			Items []sliceItemRetiredBlock `mapstructure:"items"`
		}
		sliceTopType := reflect.TypeFor[sliceRetiredTopCfg]()
		sliceCollisionDoc := "## Notes\nMentions `slice_only.note`.\n"
		assert.Empty(t, checkDocumentedConfigKeys(
			live,
			[]deprecatedConfigKey{{OldPath: "slice_only", NewPath: "", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"}},
			nil,
			sliceTopType,
			"inventory.md",
			sliceCollisionDoc,
		))
		assert.Empty(t, checkDocumentedConfigKeys(
			live,
			nil,
			[]retiredGoField{{YAMLKey: "slice_only", GoField: "sliceItemRetiredBlock.SliceOnly", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}},
			sliceTopType,
			"inventory.md",
			sliceCollisionDoc,
		))

		// A top-level mapstructure:"-" struct field on a cyclic root struct has
		// prefix == "" and allowlistable == true, so only cycleTypes[s.owner]
		// keeps it from seeding a top-level topBlocks entry.
		type cyclicRetiredTopCfg struct {
			Next      *cyclicRetiredTopCfg `mapstructure:"next"`
			CycleOnly KeepaliveConfig      `mapstructure:"-"`
		}
		cyclicTopType := reflect.TypeFor[cyclicRetiredTopCfg]()
		cycleCollisionDoc := "## Notes\nMentions `cycle_only.note`.\n"
		assert.Empty(t, checkDocumentedConfigKeys(
			live,
			[]deprecatedConfigKey{{OldPath: "cycle_only", NewPath: "", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"}},
			nil,
			cyclicTopType,
			"inventory.md",
			cycleCollisionDoc,
		))
		assert.Empty(t, checkDocumentedConfigKeys(
			live,
			nil,
			[]retiredGoField{{YAMLKey: "cycle_only", GoField: "cyclicRetiredTopCfg.CycleOnly", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}},
			cyclicTopType,
			"inventory.md",
			cycleCollisionDoc,
		))

		deprecatedScalars := []deprecatedConfigKey{
			{OldPath: "project", NewPath: "write.stream_pool_size", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"},
			{OldPath: "labels", NewPath: "", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"},
			{OldPath: "timestamp", NewPath: "", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"},
			{OldPath: "legacy_opt_scalar", NewPath: "", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"},
		}
		scalarProseDoc := "## Deprecated keys\nMentions `project.dataset` and `labels.env`.\n\n## Notes\nUses `project.dataset.table`, `labels.env`, `timestamp.utc`, and `legacy_opt_scalar.note`.\n"
		assert.Empty(t, checkDocumentedConfigKeys(live, deprecatedScalars, nil, retiredTopType, "inventory.md", scalarProseDoc))

		removedTopLevelScalars := []retiredGoField{
			{YAMLKey: "project", GoField: "retiredTopLevelCfg.Project", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"},
			{YAMLKey: "labels", GoField: "retiredTopLevelCfg.Labels", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"},
			{YAMLKey: "timestamp", GoField: "retiredTopLevelCfg.Timestamp", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"},
			{YAMLKey: "legacy_opt_scalar", GoField: "retiredTopLevelCfg.LegacyOptScalar", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"},
		}
		assert.Empty(t, checkDocumentedConfigKeys(live, nil, removedTopLevelScalars, retiredTopType, "inventory.md", scalarProseDoc))
		assert.Empty(t, checkDocumentedConfigKeys(live, nil, removedTopLevelScalars, nil, "inventory.md", scalarProseDoc))

		removedRetired := []retiredGoField{
			{YAMLKey: "legacy_block.old_bucket", GoField: "LegacyBlockConfig.OldBucket", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"},
			{YAMLKey: "legacy_keepalive", GoField: "retiredTopLevelCfg.LegacyKeepalive", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"},
			{YAMLKey: "alt_keepalive", GoField: "retiredTopLevelCfg.AltKeepalive", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"},
			{YAMLKey: "squashed_keepalive", GoField: "squashedRetiredBlock.SquashedKeepalive", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"},
			{YAMLKey: "legacy_retry", GoField: "retiredTopLevelCfg.LegacyRetry", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"},
			{YAMLKey: "legacy_queue", GoField: "retiredTopLevelCfg.LegacyQueue", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"},
		}
		for _, tc := range []struct {
			name     string
			rootType reflect.Type
			doc      string
			want     string
		}{
			{"removed_dotted_inside_deprecated", nil, blockDoc, "legacy_block.old_bucket"},
			{"removed_dotted_outside_deprecated", nil, "## Notes\nUses `legacy_block.old_bucket`.\n", "legacy_block.old_bucket"},
			{"removed_struct_block_inside_deprecated", retiredTopType, "## Deprecated keys\nStale `legacy_keepalive.timeout`.\n", "legacy_keepalive.timeout"},
			{"removed_struct_block_outside_deprecated", retiredTopType, "## Notes\nUses `legacy_keepalive.timeout`.\n", "legacy_keepalive.timeout"},
			{"removed_ptr_struct_block_outside_deprecated", retiredTopType, "## Notes\nUses `alt_keepalive.timeout`.\n", "alt_keepalive.timeout"},
			{"removed_squashed_struct_block_outside_deprecated", retiredTopType, "## Notes\nUses `squashed_keepalive.timeout`.\n", "squashed_keepalive.timeout"},
			{"removed_upstream_retry_block_inside_deprecated", retiredTopType, "## Deprecated keys\nStale `legacy_retry.initial_interval`.\n", "legacy_retry.initial_interval"},
			{"removed_upstream_retry_block_outside_deprecated", retiredTopType, "## Notes\nUses `legacy_retry.initial_interval`.\n", "legacy_retry.initial_interval"},
			{"removed_upstream_queue_block_outside_deprecated", retiredTopType, "## Notes\nUses `legacy_queue.storage`.\n", "legacy_queue.storage"},
		} {
			errs = checkDocumentedConfigKeys(live, nil, removedRetired, tc.rootType, "inventory.md", tc.doc)
			require.Len(t, errs, 1, tc.name)
			assert.ErrorContains(t, errs[0], tc.want, tc.name)
		}

		// Actively removing a whole top-level config-block struct (local or
		// upstream) without a replacement (NewPath == "") also seeds topBlocks
		// when reflected via rootType (both by normalized name and via
		// explicit retiredGoField), catching stale references in README-style
		// docs during the N..N+1 deprecation window.
		removedBlockNoRepl := []deprecatedConfigKey{
			{OldPath: "legacy_keepalive", NewPath: "", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"},
			{OldPath: "renamed_keepalive", NewPath: "", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"},
			{OldPath: "legacy_retry", NewPath: "", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"},
			{OldPath: "renamed_queue", NewPath: "", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "anchor"},
		}
		activeRenamedSelector := []retiredGoField{
			{YAMLKey: "renamed_keepalive", GoField: "retiredTopLevelCfg.AltKeepalive", DeprecatedIn: "v1.1.0"},
			{YAMLKey: "renamed_queue", GoField: "retiredTopLevelCfg.LegacyQueue", DeprecatedIn: "v1.1.0"},
		}
		for _, tc := range []struct {
			name string
			doc  string
			want string
		}{
			{"deprecated_no_repl_struct_block", "## Notes\nUses `legacy_keepalive.timeout`.\n", "legacy_keepalive.timeout"},
			{"deprecated_no_repl_selector_struct_block", "## Notes\nUses `renamed_keepalive.timeout`.\n", "renamed_keepalive.timeout"},
			{"deprecated_no_repl_upstream_retry_in_readme", "# README\nUses `legacy_retry.initial_interval`.\n", "legacy_retry.initial_interval"},
			{"deprecated_no_repl_selector_upstream_queue_in_readme", "# README\nUses `renamed_queue.storage`.\n", "renamed_queue.storage"},
		} {
			errs = checkDocumentedConfigKeys(live, removedBlockNoRepl, activeRenamedSelector, retiredTopType, "README.md", tc.doc)
			require.Len(t, errs, 1, tc.name)
			assert.ErrorContains(t, errs[0], tc.want, tc.name)
		}

		// Self-referential pointer types terminate safely in both
		// collectIgnoredExportedConfigFields and derefType.
		type selfPtr *selfPtr
		type selfPtrFieldCfg struct {
			Loop selfPtr `mapstructure:"-"`
		}
		assert.Empty(t, checkDocumentedConfigKeys(live, nil, removedTopLevelScalars, reflect.TypeFor[selfPtr](), "inventory.md", scalarProseDoc))
		assert.Empty(t, checkDocumentedConfigKeys(live, nil, []retiredGoField{{YAMLKey: "loop", GoField: "selfPtrFieldCfg.Loop", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}}, reflect.TypeFor[selfPtrFieldCfg](), "inventory.md", "## Notes\nUses `loop.item`.\n"))

		activeOnlyRetired := []retiredGoField{{YAMLKey: "legacy_block.old_bucket", GoField: "LegacyBlockConfig.OldBucket", DeprecatedIn: "v1.1.0"}}
		assert.Empty(t, checkDocumentedConfigKeys(live, nil, activeOnlyRetired, nil, "inventory.md", "## Notes\nMentions `legacy_block.old_bucket`.\n"))
	})

	t.Run("is_struct_config_block_type_unwraps_configoptional", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			typ  reflect.Type
			want bool
		}{
			{"optional_queue_batch_struct", reflect.TypeFor[configoptional.Optional[exporterhelper.QueueBatchConfig]](), true},
			{"ptr_optional_queue_batch_struct", reflect.TypeFor[*configoptional.Optional[exporterhelper.QueueBatchConfig]](), true},
			{"optional_local_struct", reflect.TypeFor[configoptional.Optional[KeepaliveConfig]](), true},
			{"optional_ptr_local_struct", reflect.TypeFor[configoptional.Optional[*KeepaliveConfig]](), true},
			{"nested_optional_struct", reflect.TypeFor[configoptional.Optional[configoptional.Optional[KeepaliveConfig]]](), true},
			{"optional_string", reflect.TypeFor[configoptional.Optional[string]](), false},
			{"ptr_optional_string", reflect.TypeFor[*configoptional.Optional[string]](), false},
			{"optional_int", reflect.TypeFor[configoptional.Optional[int]](), false},
			{"optional_text_unmarshaler_time", reflect.TypeFor[configoptional.Optional[time.Time]](), false},
			{"optional_map", reflect.TypeFor[configoptional.Optional[map[string]string]](), false},
			{"nested_optional_string", reflect.TypeFor[configoptional.Optional[configoptional.Optional[string]]](), false},
			{"local_lookalike_optional_string", reflect.TypeFor[Optional[string]](), true},
			{"ptr_local_lookalike_optional_string", reflect.TypeFor[*Optional[string]](), true},
		} {
			assert.Equalf(t, tc.want, isStructConfigBlockType(tc.typ), tc.name)
		}
	})
}

// Optional is a test-only look-alike generic type in this package used to
// verify that unwrapConfigOptionalType checks configOptionalPkgPath rather than
// matching any struct named "Optional[...]" with a Get() *T method.
type Optional[T any] struct {
	v T
}

// Get returns a pointer to the wrapped value so Optional[T] matches
// configoptional.Optional[T]'s method signature.
func (o *Optional[T]) Get() *T {
	return &o.v
}

var (
	inlineCodeSpanPattern = regexp.MustCompile("`([^`]+)`")
	dottedKeyTokenPattern = regexp.MustCompile(`(?:^|[^A-Za-z0-9_./-])([a-z][a-z0-9_]*(?:\.[a-z0-9_*]+)+)`)
	textUnmarshalerType   = reflect.TypeFor[encoding.TextUnmarshaler]()
	configOptionalPkgPath = reflect.TypeFor[configoptional.Optional[struct{}]]().PkgPath()
)

func derefType(t reflect.Type) reflect.Type {
	seen := make(map[reflect.Type]bool)
	for t != nil && t.Kind() == reflect.Pointer {
		if seen[t] {
			return nil
		}
		seen[t] = true
		t = t.Elem()
	}
	return t
}

func unwrapConfigOptionalType(t reflect.Type) (reflect.Type, bool) {
	if t == nil || t.Kind() != reflect.Struct {
		return nil, false
	}
	if t.PkgPath() != configOptionalPkgPath || !strings.HasPrefix(t.Name(), "Optional[") {
		return nil, false
	}
	m, ok := reflect.PointerTo(t).MethodByName("Get")
	if !ok || m.Type.NumIn() != 1 || m.Type.NumOut() != 1 {
		return nil, false
	}
	out := m.Type.Out(0)
	if out.Kind() != reflect.Pointer {
		return nil, false
	}
	return out.Elem(), true
}

// isStructConfigBlockType reports whether t (after pointer dereferencing and
// unwrapping any configoptional.Optional[T] wrapper) is a struct type
// (module-local, upstream such as configretry.BackOffConfig, or anonymous)
// that does not implement encoding.TextUnmarshaler (on either the value or
// pointer receiver, excluding text-decoded scalar structs such as time.Time).
// Scalar, map, and TextUnmarshaler Optionals such as
// configoptional.Optional[string] return false because they decode non-block
// values.
func isStructConfigBlockType(t reflect.Type) bool {
	seen := make(map[reflect.Type]bool)
	for {
		ft := derefType(t)
		if ft == nil || ft.Kind() != reflect.Struct || seen[ft] {
			return false
		}
		seen[ft] = true
		if inner, ok := unwrapConfigOptionalType(ft); ok {
			t = inner
			continue
		}
		if ft.Implements(textUnmarshalerType) || reflect.PointerTo(ft).Implements(textUnmarshalerType) {
			return false
		}
		return true
	}
}

// hasTopLevelStructBlockSite reports whether sites (collected via
// collectIgnoredExportedConfigFields) contains a top-level (prefix == ""),
// non-cyclic, allowlistable exported mapstructure:"-" field matching goField
// ("StructType.FieldName") — or, when goField is empty, matching yamlKey
// case-insensitively with underscores stripped — whose type is a struct config
// block.
func hasTopLevelStructBlockSite(sites []ignoredExportedFieldSite, cycleTypes map[reflect.Type]bool, yamlKey, goField string) bool {
	var wantType, wantField, wantNorm string
	if goField != "" {
		var ok bool
		wantType, wantField, ok = strings.Cut(goField, ".")
		if !ok || wantType == "" || wantField == "" || strings.Contains(wantField, ".") {
			return false
		}
	} else {
		wantNorm = strings.ReplaceAll(strings.ToLower(yamlKey), "_", "")
	}
	for _, s := range sites {
		if s.prefix != "" || !s.allowlistable || cycleTypes[s.owner] {
			continue
		}
		var matched bool
		if goField != "" {
			matched = s.owner.Name() == wantType && s.fieldName == wantField
		} else {
			matched = strings.ToLower(s.fieldName) == wantNorm
		}
		if matched && isStructConfigBlockType(s.fieldType) {
			return true
		}
	}
	return false
}

func isDeprecatedTopLevelBlock(sites []ignoredExportedFieldSite, cycleTypes map[reflect.Type]bool, live map[string]configKeyInfo, r deprecatedConfigKey, retired []retiredGoField) bool {
	if r.NewPath != "" && hasBlockPrefix(live, r.NewPath) {
		return true
	}
	for _, rf := range retired {
		if rf.RemovedIn == "" && rf.YAMLKey == r.OldPath && hasTopLevelStructBlockSite(sites, cycleTypes, rf.YAMLKey, rf.GoField) {
			return true
		}
	}
	return hasTopLevelStructBlockSite(sites, cycleTypes, r.OldPath, "")
}

// checkDocumentedConfigKeys validates every inline backticked dotted token in
// markdown (outside fenced code blocks) whose leading segment names one of
// Config's block prefixes (live, deprecated, or N+2 removed) against the
// reflection-derived live key map. Top-level scalar, map, and TextUnmarshaler
// scalar-struct keys never seed block prefixes (whether live, deprecated, or
// removed) so dotted prose such as `project.dataset` is not falsely flagged,
// while retired top-level struct blocks (module-local, upstream, or anonymous)
// still seed block prefixes so stale child keys are caught. Inside a
// "## Deprecated keys" section, registered deprecatedConfigKey.OldPath entries
// are also accepted so post-v1.0.0 retirements pass without blindly skipping
// the section for typos.
func checkDocumentedConfigKeys(live map[string]configKeyInfo, deprecated []deprecatedConfigKey, retired []retiredGoField, rootType reflect.Type, docName, markdown string) []error {
	sites, cycleTypes := collectIgnoredExportedConfigFields(rootType)
	topBlocks := make(map[string]struct{})
	for path := range live {
		if top, _, ok := strings.Cut(path, "."); ok {
			topBlocks[top] = struct{}{}
		}
	}
	deprecatedPaths := make(map[string]struct{}, len(deprecated))
	for _, r := range deprecated {
		deprecatedPaths[r.OldPath] = struct{}{}
		if top, _, ok := strings.Cut(r.OldPath, "."); ok {
			topBlocks[top] = struct{}{}
		} else if top != "" && isDeprecatedTopLevelBlock(sites, cycleTypes, live, r, retired) {
			topBlocks[top] = struct{}{}
		}
	}
	for _, rf := range retired {
		if rf.RemovedIn == "" {
			continue
		}
		if top, _, ok := strings.Cut(rf.YAMLKey, "."); ok {
			topBlocks[top] = struct{}{}
		} else if top != "" && hasTopLevelStructBlockSite(sites, cycleTypes, rf.YAMLKey, rf.GoField) {
			topBlocks[top] = struct{}{}
		}
	}

	var (
		errs                []error
		fenceChar           byte
		fenceLen            int
		inHTMLComment       bool
		inPreBlock          bool
		inDeprecatedSection bool
	)
	for lineIdx, line := range strings.Split(normalizeEOL(markdown), "\n") {
		trimmed := strings.TrimSpace(line)
		ch, runLen, rest := leadingFenceRun(line)
		if fenceLen == 0 {
			if !inHTMLComment && !inPreBlock && runLen >= 3 && (ch != '`' || !strings.ContainsRune(rest, '`')) {
				fenceChar = ch
				fenceLen = runLen
				continue
			}
		} else {
			if ch == fenceChar && runLen >= fenceLen && strings.TrimSpace(rest) == "" {
				fenceChar = 0
				fenceLen = 0
			}
			continue
		}
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		isIndentedCode := indent >= 4 || (indent < len(line) && line[indent] == '\t')
		if !inHTMLComment && !inPreBlock && !isIndentedCode {
			if strings.HasPrefix(trimmed, "# ") {
				inDeprecatedSection = false
			} else if strings.HasPrefix(trimmed, "## ") {
				inDeprecatedSection = trimmed == "## Deprecated keys"
			}
		}
		inHTMLComment, inPreBlock = advanceMarkdownBlockState(line, inHTMLComment, inPreBlock)

		for _, span := range inlineCodeSpanPattern.FindAllStringSubmatch(line, -1) {
			content := span[1]
			for _, idx := range dottedKeyTokenPattern.FindAllStringSubmatchIndex(content, -1) {
				tok := content[idx[2]:idx[3]]
				rest := content[idx[3]:]
				if strings.HasPrefix(rest, "/") || strings.HasPrefix(strings.TrimLeft(rest, " \t"), "(") {
					continue
				}
				top, _, _ := strings.Cut(tok, ".")
				if _, isConfigBlock := topBlocks[top]; !isConfigBlock {
					continue
				}
				if !isValidDocumentedConfigToken(live, tok) {
					if inDeprecatedSection {
						if _, ok := deprecatedPaths[tok]; ok {
							continue
						}
					}
					errs = append(errs, fmt.Errorf("%s:%d: documented config key %q is not declared in Config", docName, lineIdx+1, tok))
				}
			}
		}
	}
	return errs
}

func isValidDocumentedConfigToken(live map[string]configKeyInfo, tok string) bool {
	if stem, ok := strings.CutSuffix(tok, ".*"); ok {
		if strings.Contains(stem, "*") {
			return false
		}
		prefix := stem + "."
		for path := range live {
			if strings.HasPrefix(path, prefix) {
				return true
			}
		}
		return false
	}
	if strings.Contains(tok, "*") {
		return false
	}
	return hasKeyOrBlock(live, tok)
}
