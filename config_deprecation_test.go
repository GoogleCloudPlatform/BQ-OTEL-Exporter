// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/confmap"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// The rules below are fixtures; none of these keys is really deprecated. The
// replacement keys are real so that end-to-end decoding can be checked.
var (
	testRenameRule = deprecatedConfigKey{
		OldPath:         "write.legacy_pool_size",
		NewPath:         "write.stream_pool_size",
		DeprecatedIn:    "v0.0.4",
		RemovalEarliest: "v0.0.6",
		Anchor:          "writelegacy_pool_size--writestream_pool_size-deprecated-in-v004",
	}
	testRemoveRule = deprecatedConfigKey{
		OldPath:         "legacy_flag",
		NewPath:         "",
		DeprecatedIn:    "v0.0.4",
		RemovalEarliest: "v0.0.6",
		Anchor:          "legacy_flag-removed-in-v004",
	}
	testBlockRule = deprecatedConfigKey{
		OldPath:         "legacy_keepalive",
		NewPath:         "write.keepalive",
		DeprecatedIn:    "v0.0.4",
		RemovalEarliest: "v0.0.6",
		Anchor:          "legacy_keepalive--writekeepalive-deprecated-in-v004",
	}
)

func TestDeprecatedConfigKeysRegistryIsValid(t *testing.T) {
	require.NoError(t, validateDeprecationRules(deprecatedConfigKeys))
}

func TestApplyConfigDeprecations(t *testing.T) {
	tests := []struct {
		name        string
		in          map[string]any
		rules       []deprecatedConfigKey
		wantWork    map[string]any
		wantApplied []deprecatedConfigKey
		wantErr     []string
	}{
		{
			name:     "no rules leaves the map alone",
			in:       map[string]any{"project": "p", "write": map[string]any{"stream_pool_size": 2}},
			rules:    nil,
			wantWork: map[string]any{"project": "p", "write": map[string]any{"stream_pool_size": 2}},
		},
		{
			name:     "rule for an unset key is a no-op",
			in:       map[string]any{"project": "p"},
			rules:    []deprecatedConfigKey{testRenameRule, testRemoveRule},
			wantWork: map[string]any{"project": "p"},
		},
		{
			name:        "old key is stripped from work Conf and recorded in applied",
			in:          map[string]any{"project": "p", "write": map[string]any{"legacy_pool_size": 4}},
			rules:       []deprecatedConfigKey{testRenameRule},
			wantWork:    map[string]any{"project": "p"},
			wantApplied: []deprecatedConfigKey{testRenameRule},
		},
		{
			name:     "replacement already set is untouched",
			in:       map[string]any{"write": map[string]any{"stream_pool_size": 3}},
			rules:    []deprecatedConfigKey{testRenameRule},
			wantWork: map[string]any{"write": map[string]any{"stream_pool_size": 3}},
		},
		{
			name:    "both old and new set is an error",
			in:      map[string]any{"write": map[string]any{"legacy_pool_size": 4, "stream_pool_size": 3}},
			rules:   []deprecatedConfigKey{testRenameRule},
			wantErr: []string{"write.legacy_pool_size is deprecated and replaced by write.stream_pool_size, but both are set", migrationGuideURL + "#" + testRenameRule.Anchor},
		},
		{
			name:        "removed key is dropped",
			in:          map[string]any{"project": "p", "legacy_flag": true},
			rules:       []deprecatedConfigKey{testRemoveRule},
			wantWork:    map[string]any{"project": "p"},
			wantApplied: []deprecatedConfigKey{testRemoveRule},
		},
		{
			name:        "whole block is stripped from work Conf while siblings survive",
			in:          map[string]any{"legacy_keepalive": map[string]any{"time": "30s", "permit_without_stream": true}, "write": map[string]any{"compression": "gzip"}},
			rules:       []deprecatedConfigKey{testBlockRule},
			wantWork:    map[string]any{"write": map[string]any{"compression": "gzip"}},
			wantApplied: []deprecatedConfigKey{testBlockRule},
		},
		{
			name:        "several rules apply in registry order",
			in:          map[string]any{"legacy_flag": 1, "write": map[string]any{"legacy_pool_size": 2}},
			rules:       []deprecatedConfigKey{testRenameRule, testRemoveRule},
			wantWork:    map[string]any{},
			wantApplied: []deprecatedConfigKey{testRenameRule, testRemoveRule},
		},
		{
			name:    "invalid registry fails before touching the map",
			in:      map[string]any{"legacy_flag": 1},
			rules:   []deprecatedConfigKey{{OldPath: "legacy_flag", DeprecatedIn: "v0.0.4", RemovalEarliest: "v0.0.5", Anchor: "a"}},
			wantErr: []string{"at least 2 required"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orig := maps.Clone(tt.in)
			conf := confmap.NewFromStringMap(tt.in)
			work, applied, err := applyConfigDeprecations(conf, tt.rules)
			assert.Equal(t, orig, conf.ToStringMap(), "caller confmap.Conf must never be mutated in place")
			if len(tt.wantErr) > 0 {
				require.Error(t, err)
				for _, want := range tt.wantErr {
					assert.ErrorContains(t, err, want)
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantWork, work.ToStringMap())
			assert.Equal(t, tt.wantApplied, applied)
		})
	}
}

// TestConfigUnmarshalAppliesDeprecations covers the confmap.Unmarshaler
// path: a deprecated key decodes into the replacement field, the old key does
// not trip the unknown-key check, and the configuration remembers what was
// rewritten so the exporter can warn.
func TestConfigUnmarshalAppliesDeprecations(t *testing.T) {
	t.Run("leaf rename, removed key, and whole block move", func(t *testing.T) {
		conf := confmap.NewFromStringMap(map[string]any{
			"project":          "my-project",
			"dataset":          "otel",
			"legacy_flag":      true,
			"legacy_keepalive": map[string]any{"time": "30s", "permit_without_stream": true},
			"write":            map[string]any{"legacy_pool_size": 4, "connection_pool_size": 4, "compression": "gzip"},
		})
		cfg := createDefaultConfig().(*Config)
		rules := []deprecatedConfigKey{testRenameRule, testRemoveRule, testBlockRule}
		require.NoError(t, cfg.unmarshalWithDeprecations(conf, rules))

		assert.Equal(t, "my-project", cfg.Project)
		assert.Equal(t, 4, cfg.Write.StreamPoolSize)
		assert.Equal(t, "gzip", cfg.Write.Compression)
		assert.Equal(t, 30*time.Second, cfg.Write.Keepalive.Time)
		assert.True(t, cfg.Write.Keepalive.PermitWithoutStream)
		assert.Equal(t, time.Duration(0), cfg.Write.Keepalive.Timeout, "unset fields inside a moved block keep their defaults")
		assert.Equal(t, defaultEnableMultiplexing, cfg.Write.EnableMultiplexing, "unrelated defaults survive")
		require.NotNil(t, cfg.deprecations)
		assert.Equal(t, rules, cfg.deprecations.applied)
		require.NoError(t, cfg.Validate())
	})

	t.Run("top-level conf.Unmarshal invokes Config.Unmarshal with active registry", func(t *testing.T) {
		saved := deprecatedConfigKeys
		deprecatedConfigKeys = []deprecatedConfigKey{testRenameRule, testRemoveRule}
		t.Cleanup(func() { deprecatedConfigKeys = saved })

		conf := confmap.NewFromStringMap(map[string]any{
			"project":     "my-project",
			"dataset":     "otel",
			"legacy_flag": true,
			"write":       map[string]any{"legacy_pool_size": 4, "connection_pool_size": 4},
		})
		cfg := createDefaultConfig().(*Config)
		require.NoError(t, conf.Unmarshal(cfg))

		assert.Equal(t, 4, cfg.Write.StreamPoolSize)
		require.NotNil(t, cfg.deprecations)
		assert.Equal(t, []deprecatedConfigKey{testRenameRule, testRemoveRule}, cfg.deprecations.applied)
		require.NoError(t, cfg.Validate())
	})
}

// TestConfigUnmarshalPreservesExpandedEnvValues verifies that ${env:...}
// expansions whose raw string looks like a YAML int ("123456") or bool
// ("true") preserve confmap's internal ExpandedValue wrapper when moved from
// a deprecated key to a string or configopaque.String field.
func TestConfigUnmarshalPreservesExpandedEnvValues(t *testing.T) {
	inputYAML := strings.Join([]string{
		"project: my-project",
		"dataset: otel",
		"credentials:",
		"  legacy_quota_project: ${env:TEST_NUMERIC_QUOTA_PROJ}",
		"  legacy_json: ${env:TEST_OPAQUE_SECRET}",
		"logs:",
		"  legacy_insert_id_attribute: ${env:TEST_BOOL_INSERT_ATTR}",
		"write:",
		"  legacy_pool_size: ${env:TEST_POOL_SIZE}",
		"  connection_pool_size: 4",
	}, "\n")

	envValues := map[string]string{
		"TEST_NUMERIC_QUOTA_PROJ": "123456",
		"TEST_OPAQUE_SECRET":      "987654",
		"TEST_BOOL_INSERT_ATTR":   "true",
		"TEST_POOL_SIZE":          "4",
	}

	inputProvider := confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
		return &staticYAMLProvider{scheme: "input", RetrieveFunc: func(context.Context, string, confmap.WatcherFunc) (*confmap.Retrieved, error) {
			return confmap.NewRetrievedFromYAML([]byte(inputYAML))
		}}
	})
	envProvider := confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
		return &staticYAMLProvider{scheme: "env", RetrieveFunc: func(_ context.Context, uri string, _ confmap.WatcherFunc) (*confmap.Retrieved, error) {
			name := strings.TrimPrefix(uri, "env:")
			return confmap.NewRetrievedFromYAML([]byte(envValues[name]))
		}}
	})

	resolver, err := confmap.NewResolver(confmap.ResolverSettings{
		URIs:              []string{"input:collector.yaml"},
		ProviderFactories: []confmap.ProviderFactory{inputProvider, envProvider},
		DefaultScheme:     "env",
	})
	require.NoError(t, err)
	conf, err := resolver.Resolve(context.Background())
	require.NoError(t, err)
	rootTestShutdownCleanup(t, "confmap resolver Shutdown", resolver.Shutdown)

	rules := []deprecatedConfigKey{
		{
			OldPath:         "credentials.legacy_quota_project",
			NewPath:         "credentials.quota_project",
			DeprecatedIn:    "v0.0.4",
			RemovalEarliest: "v0.0.6",
			Anchor:          "a",
		},
		{
			OldPath:         "credentials.legacy_json",
			NewPath:         "credentials.json",
			DeprecatedIn:    "v0.0.4",
			RemovalEarliest: "v0.0.6",
			Anchor:          "b",
		},
		{
			OldPath:         "logs.legacy_insert_id_attribute",
			NewPath:         "logs.insert_id_attribute",
			DeprecatedIn:    "v0.0.4",
			RemovalEarliest: "v0.0.6",
			Anchor:          "c",
		},
		testRenameRule,
	}

	cfg := createDefaultConfig().(*Config)
	require.NoError(t, cfg.unmarshalWithDeprecations(conf, rules))
	assert.Equal(t, "123456", cfg.Credentials.QuotaProject)
	assert.Equal(t, configopaque.String("987654"), cfg.Credentials.JSON)
	assert.Equal(t, "true", cfg.Logs.InsertIDAttribute)
	assert.Equal(t, 4, cfg.Write.StreamPoolSize)
	require.NotNil(t, cfg.deprecations)
	assert.Equal(t, rules, cfg.deprecations.applied)
}

type staticYAMLProvider struct {
	scheme       string
	RetrieveFunc func(context.Context, string, confmap.WatcherFunc) (*confmap.Retrieved, error)
}

func (p *staticYAMLProvider) Retrieve(ctx context.Context, uri string, watcher confmap.WatcherFunc) (*confmap.Retrieved, error) {
	return p.RetrieveFunc(ctx, uri, watcher)
}

func (p *staticYAMLProvider) Scheme() string { return p.scheme }

func (p *staticYAMLProvider) Shutdown(context.Context) error { return nil }

func TestConfigUnmarshalWithoutDeprecatedKeys(t *testing.T) {
	t.Run("plain configuration decodes through Unmarshal", func(t *testing.T) {
		conf := confmap.NewFromStringMap(map[string]any{
			"project": "my-project",
			"dataset": "otel",
			"write":   map[string]any{"stream_pool_size": 2},
		})
		cfg := createDefaultConfig().(*Config)
		require.NoError(t, conf.Unmarshal(cfg))
		assert.Equal(t, 2, cfg.Write.StreamPoolSize)
		assert.Nil(t, cfg.deprecations, "nothing to warn about")
	})
	t.Run("unknown keys are still rejected", func(t *testing.T) {
		conf := confmap.NewFromStringMap(map[string]any{
			"project": "my-project",
			"dataset": "otel",
			"write":   map[string]any{"legacy_pool_size": 4},
		})
		cfg := createDefaultConfig().(*Config)
		err := conf.Unmarshal(cfg)
		require.Error(t, err)
		assert.ErrorContains(t, err, "legacy_pool_size")
	})
	t.Run("conflicting keys fail Unmarshal", func(t *testing.T) {
		conf := confmap.NewFromStringMap(map[string]any{
			"write": map[string]any{"legacy_pool_size": 4, "stream_pool_size": 3},
		})
		cfg := createDefaultConfig().(*Config)
		err := cfg.unmarshalWithDeprecations(conf, []deprecatedConfigKey{testRenameRule})
		require.Error(t, err)
		assert.ErrorContains(t, err, "both are set")

		blockConflict := confmap.NewFromStringMap(map[string]any{
			"legacy_keepalive": map[string]any{"time": "30s"},
			"write":            map[string]any{"keepalive": map[string]any{"timeout": "5s"}},
		})
		err = cfg.unmarshalWithDeprecations(blockConflict, []deprecatedConfigKey{testBlockRule})
		require.Error(t, err)
		assert.ErrorContains(t, err, "both are set")
	})
	t.Run("nil Conf is a no-op and clears stale deprecations", func(t *testing.T) {
		cfg := createDefaultConfig().(*Config)
		cfg.deprecations = &configDeprecations{applied: []deprecatedConfigKey{testRenameRule}}
		require.NoError(t, cfg.Unmarshal(nil))
		assert.Nil(t, cfg.deprecations)
	})
	t.Run("re-unmarshaling a clean configuration clears stale deprecations", func(t *testing.T) {
		cfg := createDefaultConfig().(*Config)
		first := confmap.NewFromStringMap(map[string]any{
			"project": "my-project",
			"dataset": "otel",
			"write":   map[string]any{"legacy_pool_size": 4},
		})
		require.NoError(t, cfg.unmarshalWithDeprecations(first, []deprecatedConfigKey{testRenameRule}))
		require.NotNil(t, cfg.deprecations)

		clean := confmap.NewFromStringMap(map[string]any{
			"project": "my-project",
			"dataset": "otel",
			"write":   map[string]any{"stream_pool_size": 2},
		})
		require.NoError(t, cfg.unmarshalWithDeprecations(clean, []deprecatedConfigKey{testRenameRule}))
		assert.Equal(t, 2, cfg.Write.StreamPoolSize)
		assert.Nil(t, cfg.deprecations, "stale deprecations must not survive re-unmarshal")
	})
	t.Run("caller Conf is not mutated across repeated Unmarshal calls", func(t *testing.T) {
		conf := confmap.NewFromStringMap(map[string]any{
			"project": "my-project",
			"dataset": "otel",
			"write":   map[string]any{"legacy_pool_size": 4},
		})
		cfg1 := createDefaultConfig().(*Config)
		require.NoError(t, cfg1.unmarshalWithDeprecations(conf, []deprecatedConfigKey{testRenameRule}))
		assert.Equal(t, 4, cfg1.Write.StreamPoolSize)
		require.NotNil(t, cfg1.deprecations)

		cfg2 := createDefaultConfig().(*Config)
		require.NoError(t, cfg2.unmarshalWithDeprecations(conf, []deprecatedConfigKey{testRenameRule}))
		assert.Equal(t, 4, cfg2.Write.StreamPoolSize)
		require.NotNil(t, cfg2.deprecations)
		assert.Equal(t, cfg1.deprecations.applied, cfg2.deprecations.applied)
	})
	t.Run("invalid scalar parent is not masked by a deprecated rename", func(t *testing.T) {
		topToNested := deprecatedConfigKey{
			OldPath:         "legacy_pool_size",
			NewPath:         "write.stream_pool_size",
			DeprecatedIn:    "v0.0.4",
			RemovalEarliest: "v0.0.6",
			Anchor:          "a",
		}
		conf := confmap.NewFromStringMap(map[string]any{
			"project":          "my-project",
			"dataset":          "otel",
			"legacy_pool_size": 4,
			"write":            "not-a-map",
		})
		cfg := createDefaultConfig().(*Config)
		err := cfg.unmarshalWithDeprecations(conf, []deprecatedConfigKey{topToNested})
		require.Error(t, err)
		assert.ErrorContains(t, err, "write")
		assert.Nil(t, cfg.deprecations)
	})
	t.Run("null deprecated value matches confmap nil decoding and records warning", func(t *testing.T) {
		conf := confmap.NewFromStringMap(map[string]any{
			"project":          "my-project",
			"dataset":          "otel",
			"legacy_keepalive": nil,
			"write":            map[string]any{"legacy_pool_size": nil},
		})
		cfg := createDefaultConfig().(*Config)
		cfg.Write.Keepalive.Time = 15 * time.Second
		rules := []deprecatedConfigKey{testRenameRule, testBlockRule}
		require.NoError(t, cfg.unmarshalWithDeprecations(conf, rules))
		assert.Equal(t, 0, cfg.Write.StreamPoolSize, "DecodeNil zeroes an explicit nil scalar just like write.stream_pool_size: nil")
		assert.Equal(t, 15*time.Second, cfg.Write.Keepalive.Time, "nil block section leaves struct defaults intact")
		require.NotNil(t, cfg.deprecations)
		assert.Equal(t, rules, cfg.deprecations.applied)
	})
	t.Run("unknown key inside a deprecated block is rejected", func(t *testing.T) {
		conf := confmap.NewFromStringMap(map[string]any{
			"project":          "my-project",
			"dataset":          "otel",
			"legacy_keepalive": map[string]any{"no_such_keepalive_knob": true},
		})
		cfg := createDefaultConfig().(*Config)
		err := cfg.unmarshalWithDeprecations(conf, []deprecatedConfigKey{testBlockRule})
		require.Error(t, err)
		assert.ErrorContains(t, err, "no_such_keepalive_knob")
	})
}

func TestLogConfigDeprecations(t *testing.T) {
	newLogger := func() (*zap.Logger, *observer.ObservedLogs) {
		core, logs := observer.New(zapcore.DebugLevel)
		return zap.New(core), logs
	}
	fieldsOf := func(e observer.LoggedEntry) map[string]any {
		return e.ContextMap()
	}

	t.Run("nothing applied logs nothing", func(t *testing.T) {
		logger, logs := newLogger()
		logConfigDeprecations(logger, &Config{})
		logConfigDeprecations(logger, nil)
		logConfigDeprecations(nil, &Config{deprecations: &configDeprecations{applied: []deprecatedConfigKey{testRenameRule}}})
		assert.Equal(t, 0, logs.Len())
	})

	t.Run("one warning per key, once per configuration", func(t *testing.T) {
		logger, logs := newLogger()
		cfg := &Config{deprecations: &configDeprecations{applied: []deprecatedConfigKey{testRenameRule, testRemoveRule}}}

		logConfigDeprecations(logger, cfg)
		logConfigDeprecations(logger, cfg)
		logConfigDeprecations(logger, cfg)

		entries := logs.All()
		require.Len(t, entries, 2, "second and third calls must not log again")

		rename := entries[0]
		assert.Equal(t, zapcore.WarnLevel, rename.Level)
		assert.Contains(t, rename.Message, `"write.legacy_pool_size" is deprecated`)
		assert.Contains(t, rename.Message, `applied to "write.stream_pool_size"`)
		assert.Contains(t, rename.Message, migrationGuideURL+"#"+testRenameRule.Anchor)
		assert.Equal(t, map[string]any{
			"deprecated_key":   "write.legacy_pool_size",
			"replacement_key":  "write.stream_pool_size",
			"deprecated_in":    "v0.0.4",
			"removal_earliest": "v0.0.6",
			"migration_guide":  "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/docs/migration.md#writelegacy_pool_size--writestream_pool_size-deprecated-in-v004",
		}, fieldsOf(rename))

		removed := entries[1]
		assert.Equal(t, zapcore.WarnLevel, removed.Level)
		assert.Contains(t, removed.Message, `"legacy_flag" is deprecated and has no effect`)
		fields := fieldsOf(removed)
		assert.NotContains(t, fields, "replacement_key")
		assert.Equal(t, "legacy_flag", fields["deprecated_key"])
		assert.Equal(t, migrationGuideURL+"#"+testRemoveRule.Anchor, fields["migration_guide"])
	})

	t.Run("signal exporters sharing a configuration warn once", func(t *testing.T) {
		logger, logs := newLogger()
		set := componenttest.NewNopTelemetrySettings()
		set.Logger = logger

		cfg := createDefaultConfig().(*Config)
		cfg.Project = "my-project"
		cfg.Dataset = "otel"
		cfg.deprecations = &configDeprecations{applied: []deprecatedConfigKey{testRenameRule}}

		_, err := newTracesExporter(set, cfg)
		require.NoError(t, err)
		_, err = newLogsExporter(set, cfg)
		require.NoError(t, err)
		_, err = newMetricsExporter(set, cfg)
		require.NoError(t, err)

		warnings := logs.FilterLevelExact(zapcore.WarnLevel).FilterFieldKey("deprecated_key")
		assert.Equal(t, 1, warnings.Len())
	})
}

func TestValidateDeprecationRules(t *testing.T) {
	valid := testRenameRule
	tests := []struct {
		name    string
		mutate  func(r *deprecatedConfigKey)
		rules   []deprecatedConfigKey
		wantErr string
	}{
		{name: "valid rename", mutate: func(*deprecatedConfigKey) {}},
		{name: "valid removal", mutate: func(r *deprecatedConfigKey) { r.NewPath = "" }},
		{name: "valid across minor releases", mutate: func(r *deprecatedConfigKey) { r.DeprecatedIn = "v0.170.0"; r.RemovalEarliest = "v0.172.0" }},
		{name: "valid across a major release", mutate: func(r *deprecatedConfigKey) { r.DeprecatedIn = "v0.0.9"; r.RemovalEarliest = "v1.0.0" }},
		{name: "empty old path", mutate: func(r *deprecatedConfigKey) { r.OldPath = "" }, wantErr: "OldPath must be a dotted key"},
		{name: "upper-case old path", mutate: func(r *deprecatedConfigKey) { r.OldPath = "Write.Pool" }, wantErr: "OldPath must be a dotted key"},
		{name: "confmap delimiter in old path", mutate: func(r *deprecatedConfigKey) { r.OldPath = "write::pool" }, wantErr: "OldPath must be a dotted key"},
		{name: "bad new path", mutate: func(r *deprecatedConfigKey) { r.NewPath = "write.Pool-Size" }, wantErr: "NewPath"},
		{name: "same old and new", mutate: func(r *deprecatedConfigKey) { r.NewPath = r.OldPath }, wantErr: "NewPath must differ"},
		{name: "bad anchor", mutate: func(r *deprecatedConfigKey) { r.Anchor = "#Has Spaces" }, wantErr: "Anchor"},
		{name: "empty anchor", mutate: func(r *deprecatedConfigKey) { r.Anchor = "" }, wantErr: "Anchor"},
		{name: "bad deprecated release", mutate: func(r *deprecatedConfigKey) { r.DeprecatedIn = "0.0.4" }, wantErr: "DeprecatedIn"},
		{name: "bad removal release", mutate: func(r *deprecatedConfigKey) { r.RemovalEarliest = "v0.0" }, wantErr: "RemovalEarliest"},
		{name: "removal one release later", mutate: func(r *deprecatedConfigKey) { r.RemovalEarliest = "v0.0.5" }, wantErr: "at least 2 required"},
		{name: "removal same release", mutate: func(r *deprecatedConfigKey) { r.RemovalEarliest = "v0.0.4" }, wantErr: "at least 2 required"},
		{name: "removal before deprecation", mutate: func(r *deprecatedConfigKey) { r.RemovalEarliest = "v0.0.3" }, wantErr: "precedes"},
		{name: "removal one minor later", mutate: func(r *deprecatedConfigKey) { r.DeprecatedIn = "v0.170.0"; r.RemovalEarliest = "v0.171.0" }, wantErr: "at least 2 required"},
		{
			name:    "duplicate old path",
			rules:   []deprecatedConfigKey{valid, valid},
			wantErr: "listed twice",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules := tt.rules
			if rules == nil {
				r := valid
				tt.mutate(&r)
				rules = []deprecatedConfigKey{r}
			}
			err := validateDeprecationRules(rules)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestNestedStringMap(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	root := reflect.ValueOf(cfg).Elem()

	timeoutField, err := lookupConfigField(root, "timeout")
	require.NoError(t, err)
	assert.Equal(t, cfg.TimeoutSettings.Timeout, timeoutField.Interface())

	poolField, err := lookupConfigField(root, "write.stream_pool_size")
	require.NoError(t, err)
	assert.Equal(t, cfg.Write.StreamPoolSize, poolField.Interface())

	_, err = lookupConfigField(root, "write.no_such_field")
	require.Error(t, err)
	assert.Equal(t, "write::keepalive::time", confmapKey("write.keepalive.time"))
}

func compareReleases(a, b string) (int, error) {
	pa, err := parseRelease(a)
	if err != nil {
		return 0, fmt.Errorf("release %q: %w", a, err)
	}
	pb, err := parseRelease(b)
	if err != nil {
		return 0, fmt.Errorf("release %q: %w", b, err)
	}
	for i := range pa {
		if pa[i] < pb[i] {
			return -1, nil
		}
		if pa[i] > pb[i] {
			return 1, nil
		}
	}
	return 0, nil
}

func isCalendarFloorMet(deprecatedAt, targetAt time.Time) bool {
	return !targetAt.Before(deprecatedAt.AddDate(0, 6, 0))
}

// evaluateDeprecationRemovals evaluates which rules are eligible for retirement
// at targetRelease/targetDate. Production validateDeprecationRules enforces
// releaseDistance (which treats a major-version jump as unbounded at rule
// registration time); this audit helper additionally checks releaseSchedule
// positions so an actual retirement gate requires targetRelease to sit at
// index >= deprecatedIndex + minimumReleasesBeforeRemoval (N+2 on the tagged
// release schedule), plus the six-calendar-month floor.
func evaluateDeprecationRemovals(
	rules []deprecatedConfigKey,
	targetRelease string,
	targetDate time.Time,
	releaseSchedule []string,
	releaseDates map[string]time.Time,
) ([]deprecatedConfigKey, error) {
	if err := validateDeprecationRules(rules); err != nil {
		return nil, err
	}
	if _, err := parseRelease(targetRelease); err != nil {
		return nil, fmt.Errorf("targetRelease %q: %w", targetRelease, err)
	}
	scheduleIndex := make(map[string]int, len(releaseSchedule))
	for i, tag := range releaseSchedule {
		scheduleIndex[tag] = i
	}
	var eligible []deprecatedConfigKey
	for _, r := range rules {
		cmp, err := compareReleases(targetRelease, r.RemovalEarliest)
		if err != nil {
			return nil, err
		}
		if cmp < 0 {
			continue
		}
		depIdx, okDep := scheduleIndex[r.DeprecatedIn]
		if !okDep {
			return nil, fmt.Errorf("deprecation rule %q: DeprecatedIn %s missing from release schedule", r.OldPath, r.DeprecatedIn)
		}
		targetIdx, okTarget := scheduleIndex[targetRelease]
		if !okTarget {
			return nil, fmt.Errorf("deprecation rule %q: targetRelease %s missing from release schedule", r.OldPath, targetRelease)
		}
		if targetIdx-depIdx < minimumReleasesBeforeRemoval {
			continue
		}
		depDate, ok := releaseDates[r.DeprecatedIn]
		if !ok {
			return nil, fmt.Errorf("deprecation rule %q: missing release date for DeprecatedIn %s", r.OldPath, r.DeprecatedIn)
		}
		if isCalendarFloorMet(depDate, targetDate) {
			eligible = append(eligible, r)
		}
	}
	return eligible, nil
}

func commentHasDeprecatedPrefix(cg *ast.CommentGroup) (string, token.Pos, int, bool) {
	if cg == nil {
		return "", token.NoPos, 0, false
	}
	for _, c := range cg.List {
		for offset, rawLine := range strings.Split(c.Text, "\n") {
			line := strings.TrimSpace(rawLine)
			line = strings.TrimPrefix(line, "//")
			line = strings.TrimPrefix(line, "/*")
			line = strings.TrimSuffix(line, "*/")
			line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "*"))
			if strings.HasPrefix(strings.ToLower(line), "deprecated:") {
				return line, c.Pos(), offset, true
			}
		}
	}
	return "", token.NoPos, 0, false
}

// filterPreOrAtV1Deprecations returns every deprecation rule whose DeprecatedIn
// tag is at or before cutoff (<= cutoff).
func filterPreOrAtV1Deprecations(rules []deprecatedConfigKey, cutoff string) ([]deprecatedConfigKey, error) {
	var out []deprecatedConfigKey
	for _, r := range rules {
		cmp, err := compareReleases(r.DeprecatedIn, cutoff)
		if err != nil {
			return nil, err
		}
		if cmp <= 0 {
			out = append(out, r)
		}
	}
	return out, nil
}

func parseFieldMapstructure(f *ast.Field, prefix string) (keyPath string, isSquash, isIgnored bool) {
	if f.Tag == nil {
		return "", false, false
	}
	rawTag, err := strconv.Unquote(f.Tag.Value)
	if err != nil {
		return "", false, false
	}
	msTag, ok := reflect.StructTag(rawTag).Lookup("mapstructure")
	if !ok {
		return "", false, false
	}
	tagName, opts, _ := strings.Cut(msTag, ",")
	if tagName == "-" {
		return "", false, true
	}
	isSquash = slices.Contains(strings.Split(opts, ","), "squash")
	if isSquash {
		return prefix, true, false
	}
	if tagName == "" {
		return "", false, false
	}
	if prefix != "" {
		return prefix + "." + tagName, false, false
	}
	return tagName, false, false
}

// retiredGoField authorizes an exported mapstructure:"-" Go struct field's
// // Deprecated: doc comment across the v1.x N -> N+2 -> v2.0.0 lifecycle:
//   - While actively deprecated (RemovedIn == ""), it acts as an explicit
//     "StructType.FieldName" selector for keys whose Go field identifier differs
//     from the YAML mapstructure leaf (for example Config.QueueSettings for
//     sending_queue or Config.BackOffConfig for retry_on_failure), requiring a
//     matching post-v1.0.0 entry in deprecatedConfigKeys.
//   - Once YAML removal ships at N+2 (RemovedIn != "", strictly after
//     DeprecatedIn), the YAML key is deleted from deprecatedConfigKeys so
//     startup rejects it as unknown, while the exported Go field remains on
//     Config with mapstructure:"-" and // Deprecated: until v2.0.0 so
//     ./scripts/check_apidiff.sh stays compatible.
type retiredGoField struct {
	YAMLKey      string
	GoField      string
	DeprecatedIn string
	RemovedIn    string
}

var retiredGoFields = []retiredGoField{}

func validateRetiredGoFields(entries []retiredGoField, active []deprecatedConfigKey) error {
	activeByPath := make(map[string]deprecatedConfigKey, len(active))
	for _, r := range active {
		activeByPath[r.OldPath] = r
	}
	seen := make(map[string]struct{}, len(entries))
	for i, rf := range entries {
		if !configKeyPattern.MatchString(rf.YAMLKey) {
			return fmt.Errorf("retiredGoFields[%d]: invalid YAMLKey %q", i, rf.YAMLKey)
		}
		typeName, fieldName, ok := strings.Cut(rf.GoField, ".")
		if !ok || typeName == "" || fieldName == "" || strings.Contains(fieldName, ".") || !ast.IsExported(fieldName) {
			return fmt.Errorf("retiredGoFields[%d]: GoField %q must be \"StructType.ExportedField\"", i, rf.GoField)
		}
		cmp, err := compareReleases(rf.DeprecatedIn, "v1.0.0")
		if err != nil {
			return fmt.Errorf("retiredGoFields[%d]: invalid DeprecatedIn %q: %w", i, rf.DeprecatedIn, err)
		}
		if cmp <= 0 {
			return fmt.Errorf("retiredGoFields[%d]: DeprecatedIn %s must be strictly after v1.0.0", i, rf.DeprecatedIn)
		}
		key := rf.GoField + "|" + rf.YAMLKey
		if _, dup := seen[key]; dup {
			return fmt.Errorf("retiredGoFields[%d]: duplicate entry for %s (%s)", i, rf.GoField, rf.YAMLKey)
		}
		seen[key] = struct{}{}
		act, isActive := activeByPath[rf.YAMLKey]
		if rf.RemovedIn == "" {
			if !isActive {
				return fmt.Errorf("retiredGoFields[%d]: %s has empty RemovedIn so YAMLKey %q must exist in deprecatedConfigKeys", i, rf.GoField, rf.YAMLKey)
			}
			if rf.DeprecatedIn != act.DeprecatedIn {
				return fmt.Errorf("retiredGoFields[%d]: DeprecatedIn %s must match active deprecatedConfigKeys rule %s", i, rf.DeprecatedIn, act.DeprecatedIn)
			}
			continue
		}
		dist, err := releaseDistance(rf.DeprecatedIn, rf.RemovedIn)
		if err != nil {
			return fmt.Errorf("retiredGoFields[%d]: invalid RemovedIn %q: %w", i, rf.RemovedIn, err)
		}
		if dist < minimumReleasesBeforeRemoval {
			return fmt.Errorf("retiredGoFields[%d]: RemovedIn %s must be at least %d releases after DeprecatedIn %s", i, rf.RemovedIn, minimumReleasesBeforeRemoval, rf.DeprecatedIn)
		}
		if isActive {
			return fmt.Errorf("retiredGoFields[%d]: YAMLKey %q has RemovedIn %s so it must be deleted from deprecatedConfigKeys", i, rf.YAMLKey, rf.RemovedIn)
		}
	}
	return nil
}

func TestRetiredGoFieldsRegistryIsValid(t *testing.T) {
	require.NoError(t, validateRetiredGoFields(retiredGoFields, deprecatedConfigKeys))
}

// matchIgnoredFieldToAllowedKey matches an exported mapstructure:"-" struct
// field (retained in Go for apidiff compatibility while actively deprecated or
// after N+2 YAML removal) against either:
//  1. a unique explicit retiredGoField "StructType.FieldName" selector whose
//     YAMLKey sits under the exact same parent prefix (and is post-cutoff, with
//     either an active deprecatedConfigKeys entry matching DeprecatedIn or
//     RemovedIn at least N+2 releases after DeprecatedIn and not still active), or
//  2. a unique post-cutoff active deprecatedConfigKeys entry under the same
//     parent prefix whose underscore-stripped leaf matches the Go field name.
//
// Returns ("", false) on unexported fields, multiple names, or zero/ambiguous
// matches so unregistered ignored fields fail closed.
func matchIgnoredFieldToAllowedKey(
	f *ast.Field,
	structTypeName string,
	prefix string,
	activeAllowedKeys map[string]struct{},
	retiredAllowed []retiredGoField,
) (string, bool) {
	if len(f.Names) != 1 || !ast.IsExported(f.Names[0].Name) {
		return "", false
	}
	fieldName := f.Names[0].Name

	// 1. Check explicit StructType.FieldName selectors first (covers N+2
	// YAML-removed fields and fields whose Go name differs from the YAML leaf).
	if structTypeName != "" {
		selector := structTypeName + "." + fieldName
		var matched string
		for _, rf := range retiredAllowed {
			if rf.GoField != selector {
				continue
			}
			parent, _ := splitYAMLPath(rf.YAMLKey)
			if parent != prefix {
				continue
			}
			if rf.RemovedIn == "" {
				if _, active := activeAllowedKeys[rf.YAMLKey]; !active {
					continue
				}
			}
			if matched != "" {
				return "", false
			}
			matched = rf.YAMLKey
		}
		if matched != "" {
			return matched, true
		}
	}

	// 2. Fallback: match active post-cutoff deprecatedConfigKeys by normalized
	// leaf name under the exact same parent prefix.
	wantNorm := strings.ToLower(fieldName)
	var matched string
	for kp := range activeAllowedKeys {
		parent, leaf := splitYAMLPath(kp)
		if parent != prefix {
			continue
		}
		if strings.ReplaceAll(strings.ToLower(leaf), "_", "") != wantNorm {
			continue
		}
		if matched != "" {
			return "", false
		}
		matched = kp
	}
	return matched, matched != ""
}

func splitYAMLPath(kp string) (parent, leaf string) {
	if dot := strings.LastIndex(kp, "."); dot >= 0 {
		return kp[:dot], kp[dot+1:]
	}
	return "", kp
}

// findUnregisteredDeprecatedDocComments scans struct fields in filename (or
// src) for Deprecated: doc or inline comments, allowing a field comment only
// when every reachable dotted mapstructure path from Config is individually
// allowlistable and matches a registered post-cutoff deprecation rule
// (DeprecatedIn > cutoff). Exported mapstructure:"-" fields retained until
// v2.0.0 for Go API compatibility are allowed only when every reachable parent
// prefix uniquely matches either a post-cutoff retiredGoField selector or an
// active post-cutoff rule. Fields reached through slices, maps, recursive
// cycles, or structs unreachable from Config fail closed. Non-field comments
// (such as Go method deprecations) are outside configuration-key deprecation
// scope.
func findUnregisteredDeprecatedDocComments(filename string, src any, registered []deprecatedConfigKey, retired []retiredGoField, cutoff string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}

	registeredByPath := make(map[string]string, len(registered))
	activeAllowedKeys := make(map[string]struct{})
	for _, r := range registered {
		registeredByPath[r.OldPath] = r.DeprecatedIn
		cmp, err := compareReleases(r.DeprecatedIn, cutoff)
		if err != nil {
			return nil, err
		}
		if cmp > 0 {
			activeAllowedKeys[r.OldPath] = struct{}{}
		}
	}

	var retiredAllowed []retiredGoField
	for _, rf := range retired {
		if !configKeyPattern.MatchString(rf.YAMLKey) {
			continue
		}
		typeName, fieldName, ok := strings.Cut(rf.GoField, ".")
		if !ok || typeName == "" || fieldName == "" || strings.Contains(fieldName, ".") || !ast.IsExported(fieldName) {
			continue
		}
		cmp, err := compareReleases(rf.DeprecatedIn, cutoff)
		if err != nil {
			return nil, err
		}
		if cmp <= 0 {
			continue
		}
		actDep, isActive := registeredByPath[rf.YAMLKey]
		if rf.RemovedIn == "" {
			if !isActive || actDep != rf.DeprecatedIn {
				continue
			}
		} else {
			if isActive {
				continue
			}
			dist, err := releaseDistance(rf.DeprecatedIn, rf.RemovedIn)
			if err != nil {
				return nil, err
			}
			if dist < minimumReleasesBeforeRemoval {
				continue
			}
		}
		retiredAllowed = append(retiredAllowed, rf)
	}

	structs := make(map[string]*ast.StructType)
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			if st, ok := ts.Type.(*ast.StructType); ok {
				structs[ts.Name.Name] = st
			}
		}
	}

	fieldPaths := make(map[*ast.Field][]string)
	fieldIsIgnored := make(map[*ast.Field]bool)
	fieldNonAllowlistable := make(map[*ast.Field]bool)
	visitedFromConfig := make(map[*ast.Field]bool)

	var markStructFieldsNonAllowlistable func(st *ast.StructType, visitedTypes map[string]bool)
	var markExprNonAllowlistable func(expr ast.Expr, visitedTypes map[string]bool)

	markExprNonAllowlistable = func(expr ast.Expr, visitedTypes map[string]bool) {
		switch t := expr.(type) {
		case *ast.ParenExpr:
			markExprNonAllowlistable(t.X, visitedTypes)
		case *ast.Ident:
			if visitedTypes[t.Name] {
				return
			}
			if nested, exists := structs[t.Name]; exists {
				visitedTypes[t.Name] = true
				markStructFieldsNonAllowlistable(nested, visitedTypes)
			}
		case *ast.StructType:
			markStructFieldsNonAllowlistable(t, visitedTypes)
		case *ast.StarExpr:
			markExprNonAllowlistable(t.X, visitedTypes)
		case *ast.ArrayType:
			markExprNonAllowlistable(t.Elt, visitedTypes)
		case *ast.MapType:
			markExprNonAllowlistable(t.Key, visitedTypes)
			markExprNonAllowlistable(t.Value, visitedTypes)
		}
	}

	markStructFieldsNonAllowlistable = func(st *ast.StructType, visitedTypes map[string]bool) {
		if st == nil || st.Fields == nil {
			return
		}
		for _, cf := range st.Fields.List {
			fieldNonAllowlistable[cf] = true
			markExprNonAllowlistable(cf.Type, visitedTypes)
		}
	}

	var walkStruct func(st *ast.StructType, structTypeName, prefix string, allowlistable bool, activeStack []string)
	var walkFieldType func(expr ast.Expr, nextPrefix string, childAllowlistable bool, activeStack []string)

	walkFieldType = func(expr ast.Expr, nextPrefix string, childAllowlistable bool, activeStack []string) {
		switch t := expr.(type) {
		case *ast.ParenExpr:
			walkFieldType(t.X, nextPrefix, childAllowlistable, activeStack)
		case *ast.Ident:
			nested, exists := structs[t.Name]
			if !exists {
				return
			}
			if idx := slices.Index(activeStack, t.Name); idx >= 0 {
				// Recursive struct cycles have unbounded key paths; fail closed
				// on every struct participating in the cycle and all inline or
				// named descendant structs reachable from them.
				visitedTypes := make(map[string]bool, len(activeStack)-idx)
				for _, cycleName := range activeStack[idx:] {
					if visitedTypes[cycleName] {
						continue
					}
					visitedTypes[cycleName] = true
					markStructFieldsNonAllowlistable(structs[cycleName], visitedTypes)
				}
				return
			}
			walkStruct(nested, t.Name, nextPrefix, childAllowlistable, append(activeStack, t.Name))
		case *ast.StructType:
			walkStruct(t, "", nextPrefix, childAllowlistable, activeStack)
		case *ast.StarExpr:
			walkFieldType(t.X, nextPrefix, childAllowlistable, activeStack)
		case *ast.ArrayType:
			walkFieldType(t.Elt, "", false, activeStack)
		case *ast.MapType:
			walkFieldType(t.Key, "", false, activeStack)
			walkFieldType(t.Value, "", false, activeStack)
		}
	}

	walkStruct = func(st *ast.StructType, structTypeName, prefix string, allowlistable bool, activeStack []string) {
		if st == nil || st.Fields == nil {
			return
		}
		for _, f := range st.Fields.List {
			visitedFromConfig[f] = true
			keyPath, isSquash, isIgnored := parseFieldMapstructure(f, prefix)
			if isIgnored {
				fieldIsIgnored[f] = true
			}
			switch {
			case !allowlistable || isSquash || (!isIgnored && keyPath == ""):
				fieldNonAllowlistable[f] = true
			case isIgnored:
				if matchedKey, ok := matchIgnoredFieldToAllowedKey(f, structTypeName, prefix, activeAllowedKeys, retiredAllowed); ok {
					if !slices.Contains(fieldPaths[f], matchedKey) {
						fieldPaths[f] = append(fieldPaths[f], matchedKey)
					}
				} else {
					fieldNonAllowlistable[f] = true
				}
			default:
				if !slices.Contains(fieldPaths[f], keyPath) {
					fieldPaths[f] = append(fieldPaths[f], keyPath)
				}
			}
			childAllowlistable := allowlistable && !isIgnored && (isSquash || keyPath != "")
			walkFieldType(f.Type, keyPath, childAllowlistable, activeStack)
		}
	}

	if root, ok := structs["Config"]; ok {
		walkStruct(root, "Config", "", true, []string{"Config"})
	}

	// Fallback pass over every struct type in the file (including structs
	// unreachable from Config): any field not visited from Config fails closed
	// rather than receiving a bare top-level keyPath.
	var allFields []*ast.Field
	seenInAllFields := make(map[*ast.Field]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		st, ok := n.(*ast.StructType)
		if !ok || st.Fields == nil {
			return true
		}
		for _, f := range st.Fields.List {
			if !seenInAllFields[f] {
				seenInAllFields[f] = true
				allFields = append(allFields, f)
			}
			if !visitedFromConfig[f] {
				fieldNonAllowlistable[f] = true
			}
		}
		return true
	})

	var hits []string
	for _, f := range allFields {
		allowed := !fieldNonAllowlistable[f] && len(fieldPaths[f]) > 0
		if allowed && !fieldIsIgnored[f] {
			for _, kp := range fieldPaths[f] {
				if _, ok := activeAllowedKeys[kp]; !ok {
					allowed = false
					break
				}
			}
		}
		if allowed {
			continue
		}
		for _, cg := range []*ast.CommentGroup{f.Doc, f.Comment} {
			if line, commentPos, offset, found := commentHasDeprecatedPrefix(cg); found {
				pos := fset.Position(commentPos)
				hits = append(hits, fmt.Sprintf("%s:%d: %s", pos.Filename, pos.Line+offset, line))
			}
		}
	}

	slices.Sort(hits)
	return hits, nil
}

// TestV1_0_0GADeprecationRetirementAudit certifies that no pre-GA/v1.0.0
// configuration key in deprecatedConfigKeys or config.go is eligible for
// removal at v1.0.0 under the N+2 release and six-month calendar deprecation
// floor (without blocking future post-v1.0.0 deprecations), and proves the
// evaluator enforces exact calendar-month and cross-major release boundaries.
func TestV1_0_0GADeprecationRetirementAudit(t *testing.T) {
	auditDate := time.Date(2026, time.December, 21, 0, 0, 0, 0, time.UTC)
	schedule := []string{"v0.4.0", "v0.5.0", "v1.0.0", "v1.1.0"}

	preOrAtV1Rules, err := filterPreOrAtV1Deprecations(deprecatedConfigKeys, "v1.0.0")
	require.NoError(t, err)
	require.Empty(t, preOrAtV1Rules, "v1.0.0 GA audit expects zero pre-GA/v1.0.0 deprecated config keys")

	eligible, err := evaluateDeprecationRemovals(preOrAtV1Rules, "v1.0.0", auditDate, schedule, nil)
	require.NoError(t, err)
	assert.Empty(t, eligible, "zero keys are eligible for retirement at v1.0.0")

	hits, err := findUnregisteredDeprecatedDocComments("config.go", nil, deprecatedConfigKeys, retiredGoFields, "v1.0.0")
	require.NoError(t, err)
	assert.Empty(t, hits, "config.go must have zero unregistered or pre-v1.0.0 struct-field Deprecated: comments")

	v040ToV100 := deprecatedConfigKey{
		OldPath:         "write.legacy_pool_size",
		NewPath:         "write.stream_pool_size",
		DeprecatedIn:    "v0.4.0",
		RemovalEarliest: "v1.0.0",
		Anchor:          "writelegacy_pool_size--writestream_pool_size-deprecated-in-v040",
	}

	t.Run("exact_six_calendar_months_and_n_plus_2_eligible", func(t *testing.T) {
		dates := map[string]time.Time{
			"v0.4.0": time.Date(2026, time.June, 21, 0, 0, 0, 0, time.UTC),
		}
		got, err := evaluateDeprecationRemovals([]deprecatedConfigKey{v040ToV100}, "v1.0.0", auditDate, schedule, dates)
		require.NoError(t, err)
		assert.Equal(t, []deprecatedConfigKey{v040ToV100}, got)
	})

	t.Run("one_day_short_of_six_calendar_months_retained", func(t *testing.T) {
		dates := map[string]time.Time{
			"v0.4.0": time.Date(2026, time.June, 22, 0, 0, 0, 0, time.UTC),
		}
		got, err := evaluateDeprecationRemovals([]deprecatedConfigKey{v040ToV100}, "v1.0.0", auditDate, schedule, dates)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("end_of_month_calendar_floor_boundary", func(t *testing.T) {
		jan31 := time.Date(2026, time.January, 31, 0, 0, 0, 0, time.UTC)
		assert.False(t, isCalendarFloorMet(jan31, time.Date(2026, time.July, 30, 0, 0, 0, 0, time.UTC)))
		assert.True(t, isCalendarFloorMet(jan31, time.Date(2026, time.July, 31, 0, 0, 0, 0, time.UTC)))
	})

	t.Run("cross_major_n_plus_1_retained_even_after_six_months", func(t *testing.T) {
		// In schedule [v0.4.0, v0.5.0, v1.0.0], v0.5.0 -> v1.0.0 is only N+1
		// releases even though releaseDistance across a major boundary is permissive.
		v050ToV100 := v040ToV100
		v050ToV100.DeprecatedIn = "v0.5.0"
		dates := map[string]time.Time{
			"v0.5.0": time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
		}
		got, err := evaluateDeprecationRemovals([]deprecatedConfigKey{v050ToV100}, "v1.0.0", auditDate, schedule, dates)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("retained_before_removal_earliest", func(t *testing.T) {
		later := v040ToV100
		later.RemovalEarliest = "v1.1.0"
		dates := map[string]time.Time{
			"v0.4.0": time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC),
		}
		got, err := evaluateDeprecationRemovals([]deprecatedConfigKey{later}, "v1.0.0", auditDate, schedule, dates)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("missing_release_date_fails_closed", func(t *testing.T) {
		_, err := evaluateDeprecationRemovals([]deprecatedConfigKey{v040ToV100}, "v1.0.0", auditDate, schedule, map[string]time.Time{})
		require.Error(t, err)
		assert.ErrorContains(t, err, "v0.4.0")
	})

	t.Run("missing_release_in_schedule_fails_closed", func(t *testing.T) {
		_, err := evaluateDeprecationRemovals([]deprecatedConfigKey{v040ToV100}, "v1.0.0", auditDate, []string{"v0.5.0", "v1.0.0"}, map[string]time.Time{
			"v0.4.0": time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC),
		})
		require.Error(t, err)
		assert.ErrorContains(t, err, "release schedule")
	})

	t.Run("enforces_n_plus_2_rule_before_evaluating", func(t *testing.T) {
		tooSoon := v040ToV100
		tooSoon.DeprecatedIn = "v0.5.0"
		tooSoon.RemovalEarliest = "v0.5.1"
		_, err := evaluateDeprecationRemovals([]deprecatedConfigKey{tooSoon}, "v1.0.0", auditDate, schedule, map[string]time.Time{
			"v0.5.0": time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC),
		})
		require.Error(t, err)
		assert.ErrorContains(t, err, "at least 2 required")
	})

	t.Run("deprecated_in_v1_0_0_exact_boundary", func(t *testing.T) {
		atV100 := v040ToV100
		atV100.DeprecatedIn = "v1.0.0"
		atV100.RemovalEarliest = "v1.2.0"

		postV100 := v040ToV100
		postV100.OldPath = "write.post_ga_legacy"
		postV100.DeprecatedIn = "v1.0.1"
		postV100.RemovalEarliest = "v1.0.3"

		got, err := filterPreOrAtV1Deprecations([]deprecatedConfigKey{atV100, postV100}, "v1.0.0")
		require.NoError(t, err)
		assert.Equal(t, []deprecatedConfigKey{atV100}, got, "DeprecatedIn == v1.0.0 must be included (<=), while v1.0.1 is excluded")
	})

	t.Run("config_ast_deprecated_comment_enforcement", func(t *testing.T) {
		src := `package bigqueryexporter
type Config struct {
	Write WriteConfig ` + "`mapstructure:\"write\"`" + `
}
type WriteConfig struct {
	// Deprecated: use StreamPoolSize instead.
	LegacyPoolSize int ` + "`mapstructure:\"legacy_pool_size\"`" + `
}
// Deprecated: internal contract helper may be unexported.
func (*Config) ValidateForContract() error { return nil }
`
		// Unregistered field-level Deprecated: comment fails (method-level is ignored).
		got, err := findUnregisteredDeprecatedDocComments("synthetic_config.go", src, nil, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Contains(t, got[0], "Deprecated: use StreamPoolSize instead.")

		// Pre-v1.0.0 registered rule still fails the v1.0.0 GA audit.
		got, err = findUnregisteredDeprecatedDocComments("synthetic_config.go", src, []deprecatedConfigKey{v040ToV100}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1)

		// Exact DeprecatedIn == v1.0.0 boundary still fails (must be strictly > v1.0.0).
		atV100 := v040ToV100
		atV100.DeprecatedIn = "v1.0.0"
		atV100.RemovalEarliest = "v1.2.0"
		got, err = findUnregisteredDeprecatedDocComments("synthetic_config.go", src, []deprecatedConfigKey{atV100}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1)

		// Post-v1.0.0 (v1.0.1 and v1.1.0) registered deprecation is allowed, and
		// method-level Deprecated: comment is never flagged.
		for _, tc := range []struct {
			deprecatedIn    string
			removalEarliest string
		}{
			{deprecatedIn: "v1.0.1", removalEarliest: "v1.0.3"},
			{deprecatedIn: "v1.1.0", removalEarliest: "v1.3.0"},
		} {
			postGA := v040ToV100
			postGA.DeprecatedIn = tc.deprecatedIn
			postGA.RemovalEarliest = tc.removalEarliest
			got, err = findUnregisteredDeprecatedDocComments("synthetic_config.go", src, []deprecatedConfigKey{postGA}, nil, "v1.0.0")
			require.NoError(t, err)
			assert.Empty(t, got, "DeprecatedIn=%s must be allowed", tc.deprecatedIn)
		}
	})

	t.Run("config_ast_shared_struct_requires_all_reachable_paths", func(t *testing.T) {
		src := `package bigqueryexporter
type Config struct {
	Traces  SignalConfig ` + "`mapstructure:\"traces\"`" + `
	Metrics SignalConfig ` + "`mapstructure:\"metrics\"`" + `
}
type SignalConfig struct {
	// Deprecated: use Table instead.
	Foo string ` + "`mapstructure:\"foo\"`" + `
}
`
		tracesRule := deprecatedConfigKey{OldPath: "traces.foo", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"}
		metricsRule := deprecatedConfigKey{OldPath: "metrics.foo", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "b"}

		got, err := findUnregisteredDeprecatedDocComments("shared_config.go", src, []deprecatedConfigKey{tracesRule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "registering only traces.foo must fail when SignalConfig is also reachable at metrics.foo")

		got, err = findUnregisteredDeprecatedDocComments("shared_config.go", src, []deprecatedConfigKey{tracesRule, metricsRule}, nil, "v1.0.0")
		require.NoError(t, err)
		assert.Empty(t, got, "registering both traces.foo and metrics.foo must pass")
	})

	t.Run("config_ast_slice_element_fails_closed_against_top_level_collision", func(t *testing.T) {
		src := `package bigqueryexporter
type Config struct {
	Dataset string        ` + "`mapstructure:\"dataset\"`" + `
	Routing RoutingConfig ` + "`mapstructure:\"routing\"`" + `
}
type RoutingConfig struct {
	AllowedDestinations []RoutingDestination ` + "`mapstructure:\"allowed_destinations\"`" + `
}
type RoutingDestination struct {
	// Deprecated: use TargetDataset instead.
	Dataset string ` + "`mapstructure:\"dataset\"`" + `
}
`
		topDataset := deprecatedConfigKey{OldPath: "dataset", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"}
		prefixedSliceDataset := deprecatedConfigKey{OldPath: "routing.allowed_destinations.dataset", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "b"}

		got, err := findUnregisteredDeprecatedDocComments("slice_config.go", src, []deprecatedConfigKey{topDataset}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "registering top-level dataset must not suppress RoutingDestination.Dataset")
		assert.Contains(t, got[0], "Deprecated: use TargetDataset instead.")

		got, err = findUnregisteredDeprecatedDocComments("slice_config.go", src, []deprecatedConfigKey{topDataset, prefixedSliceDataset}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "slice element structs must fail closed even when a prefixed path is registered")
		assert.Contains(t, got[0], "Deprecated: use TargetDataset instead.")
	})

	t.Run("config_ast_unreachable_struct_fails_closed", func(t *testing.T) {
		src := `package bigqueryexporter
type Config struct {
	Foo string ` + "`mapstructure:\"foo\"`" + `
}
type Unused struct {
	// Deprecated: remove unused helper field.
	Foo string ` + "`mapstructure:\"foo\"`" + `
}
`
		topFoo := deprecatedConfigKey{OldPath: "foo", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"}
		got, err := findUnregisteredDeprecatedDocComments("unused_config.go", src, []deprecatedConfigKey{topFoo}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "unreachable struct field must fail closed even when top-level foo is registered")
		assert.Contains(t, got[0], "Deprecated: remove unused helper field.")
	})

	t.Run("config_ast_map_value_struct_fails_closed", func(t *testing.T) {
		src := `package bigqueryexporter
type Config struct {
	Items map[string]Item ` + "`mapstructure:\"items\"`" + `
}
type Item struct {
	// Deprecated: use Bar instead.
	Foo string ` + "`mapstructure:\"foo\"`" + `
}
`
		bareFoo := deprecatedConfigKey{OldPath: "foo", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"}
		prefixedFoo := deprecatedConfigKey{OldPath: "items.foo", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "b"}
		got, err := findUnregisteredDeprecatedDocComments("map_config.go", src, []deprecatedConfigKey{bareFoo, prefixedFoo}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "map value struct fields must fail closed even when bare or prefixed keys are registered")
		assert.Contains(t, got[0], "Deprecated: use Bar instead.")
	})

	t.Run("config_ast_recursive_struct_cycle_fails_closed", func(t *testing.T) {
		src := `package bigqueryexporter
type Config struct {
	Root *Node ` + "`mapstructure:\"root\"`" + `
}
type LeafConfig struct {
	// Deprecated: use LeafID instead.
	Code string ` + "`mapstructure:\"code\"`" + `
}
type PtrLeafConfig struct {
	// Deprecated: use PtrID instead.
	Ref string ` + "`mapstructure:\"ref\"`" + `
}
type Node struct {
	// Deprecated: use Label instead.
	Name string ` + "`mapstructure:\"name\"`" + `
	Meta struct {
		// Deprecated: use MetaLabel instead.
		Tag string ` + "`mapstructure:\"tag\"`" + `
	} ` + "`mapstructure:\"meta\"`" + `
	Leaf    LeafConfig     ` + "`mapstructure:\"leaf\"`" + `
	PtrLeaf *PtrLeafConfig ` + "`mapstructure:\"ptr_leaf\"`" + `
	Next    *Node          ` + "`mapstructure:\"next\"`" + `
}
`
		rules := []deprecatedConfigKey{
			{OldPath: "root.name", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"},
			{OldPath: "root.meta.tag", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "b"},
			{OldPath: "root.leaf.code", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "c"},
			{OldPath: "root.ptr_leaf.ref", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "d"},
		}
		got, err := findUnregisteredDeprecatedDocComments("cycle_config.go", src, rules, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 4, "recursive struct cycle fields, inline anonymous struct fields, and value/pointer descendant structs must all fail closed")
		joined := strings.Join(got, "\n")
		assert.Contains(t, joined, "Deprecated: use Label instead.")
		assert.Contains(t, joined, "Deprecated: use MetaLabel instead.")
		assert.Contains(t, joined, "Deprecated: use LeafID instead.")
		assert.Contains(t, joined, "Deprecated: use PtrID instead.")
	})

	t.Run("config_ast_mapstructure_ignored_retired_field_requires_post_v1_rule", func(t *testing.T) {
		src := `package bigqueryexporter
type Config struct {
	Write WriteConfig ` + "`mapstructure:\"write\"`" + `
}
type WriteConfig struct {
	// Deprecated: removed from YAML in v1.3.0; retained for Go API compatibility until v2.0.0.
	LegacyPoolSize int ` + "`mapstructure:\"-\"`" + `
}
`
		postV1Rule := deprecatedConfigKey{
			OldPath:         "write.legacy_pool_size",
			NewPath:         "write.stream_pool_size",
			DeprecatedIn:    "v1.1.0",
			RemovalEarliest: "v1.3.0",
			Anchor:          "a",
		}
		got, err := findUnregisteredDeprecatedDocComments("ignored_config.go", src, []deprecatedConfigKey{postV1Rule}, nil, "v1.0.0")
		require.NoError(t, err)
		assert.Empty(t, got, "exported mapstructure:\"-\" field uniquely matched to an active post-v1.0.0 rule must pass")

		got, err = findUnregisteredDeprecatedDocComments("ignored_config.go", src, nil, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "unregistered mapstructure:\"-\" field must fail closed")

		atCutoffRule := postV1Rule
		atCutoffRule.DeprecatedIn = "v1.0.0"
		got, err = findUnregisteredDeprecatedDocComments("ignored_config.go", src, []deprecatedConfigKey{atCutoffRule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "mapstructure:\"-\" field matched only to a v1.0.0 cutoff rule must fail closed")

		wrongPrefixRule := postV1Rule
		wrongPrefixRule.OldPath = "legacy_pool_size"
		got, err = findUnregisteredDeprecatedDocComments("ignored_config.go", src, []deprecatedConfigKey{wrongPrefixRule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "mapstructure:\"-\" field under write must not match a top-level rule")

		// Ambiguous match (two distinct active keys normalizing to the same Go
		// field name) must fail closed.
		ambiguousRule := postV1Rule
		ambiguousRule.OldPath = "write.legacypoolsize"
		got, err = findUnregisteredDeprecatedDocComments("ignored_config.go", src, []deprecatedConfigKey{postV1Rule, ambiguousRule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "ambiguous active rules normalizing to the same Go field name must fail closed")

		// Multi-name struct field declaration must fail closed.
		multiNameSrc := `package bigqueryexporter
type Config struct {
	Write WriteConfig ` + "`mapstructure:\"write\"`" + `
}
type WriteConfig struct {
	// Deprecated: multi-name field must not match a single YAML key.
	LegacyPoolSize, OtherLegacy int ` + "`mapstructure:\"-\"`" + `
}
`
		got, err = findUnregisteredDeprecatedDocComments("ignored_multiname.go", multiNameSrc, []deprecatedConfigKey{postV1Rule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "multi-name mapstructure:\"-\" field must fail closed")

		unexportedSrc := `package bigqueryexporter
type Config struct {
	Write WriteConfig ` + "`mapstructure:\"write\"`" + `
}
type WriteConfig struct {
	// Deprecated: internal field.
	legacyPoolSize int ` + "`mapstructure:\"-\"`" + `
}
`
		got, err = findUnregisteredDeprecatedDocComments("ignored_unexported.go", unexportedSrc, []deprecatedConfigKey{postV1Rule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "unexported mapstructure:\"-\" field must fail closed")

		// N+2 YAML removal: key is deleted from deprecatedConfigKeys (so YAML
		// rejects it at startup) while retiredGoFields authorizes the retained
		// mapstructure:"-" Go struct field until v2.0.0.
		retiredEntry := retiredGoField{
			YAMLKey:      "write.legacy_pool_size",
			GoField:      "WriteConfig.LegacyPoolSize",
			DeprecatedIn: "v1.1.0",
			RemovedIn:    "v1.3.0",
		}
		require.NoError(t, validateRetiredGoFields([]retiredGoField{retiredEntry}, nil))
		got, err = findUnregisteredDeprecatedDocComments("ignored_config.go", src, nil, []retiredGoField{retiredEntry}, "v1.0.0")
		require.NoError(t, err)
		assert.Empty(t, got, "N+2 YAML-removed mapstructure:\"-\" field registered in retiredGoFields must pass without deprecatedConfigKeys")

		// Retired entry at/before v1.0.0 cutoff, malformed YAMLKey, empty
		// RemovedIn without an active rule or with mismatched DeprecatedIn,
		// RemovedIn still present in deprecatedConfigKeys, duplicate entries,
		// or premature N+1 RemovedIn must fail closed.
		retiredAtCutoff := retiredEntry
		retiredAtCutoff.DeprecatedIn = "v1.0.0"
		require.Error(t, validateRetiredGoFields([]retiredGoField{retiredAtCutoff}, nil))
		got, err = findUnregisteredDeprecatedDocComments("ignored_config.go", src, nil, []retiredGoField{retiredAtCutoff}, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "retiredGoField with DeprecatedIn == v1.0.0 must fail closed")

		retiredPreV1 := retiredEntry
		retiredPreV1.DeprecatedIn = "v0.5.0"
		require.Error(t, validateRetiredGoFields([]retiredGoField{retiredPreV1}, nil))

		retiredBadYAMLKey := retiredEntry
		retiredBadYAMLKey.YAMLKey = "Write..BadKey"
		require.Error(t, validateRetiredGoFields([]retiredGoField{retiredBadYAMLKey}, nil))

		for _, badGoField := range []string{
			"QueueSettings",
			"Config.",
			".QueueSettings",
			"Config.queueSettings",
			"Config.Sub.Field",
		} {
			bad := retiredEntry
			bad.GoField = badGoField
			require.Error(t, validateRetiredGoFields([]retiredGoField{bad}, nil), "malformed GoField %q must fail", badGoField)
		}

		retiredStillActive := retiredEntry
		require.Error(t, validateRetiredGoFields([]retiredGoField{retiredStillActive}, []deprecatedConfigKey{postV1Rule}))

		require.Error(t, validateRetiredGoFields([]retiredGoField{retiredEntry, retiredEntry}, nil))

		retiredNoRemoved := retiredEntry
		retiredNoRemoved.RemovedIn = ""
		require.Error(t, validateRetiredGoFields([]retiredGoField{retiredNoRemoved}, nil))
		got, err = findUnregisteredDeprecatedDocComments("ignored_config.go", src, nil, []retiredGoField{retiredNoRemoved}, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "retiredGoField with empty RemovedIn must fail closed when YAMLKey is absent from deprecatedConfigKeys")

		retiredMismatchedDep := retiredNoRemoved
		retiredMismatchedDep.DeprecatedIn = "v1.2.0"
		require.Error(t, validateRetiredGoFields([]retiredGoField{retiredMismatchedDep}, []deprecatedConfigKey{postV1Rule}))

		retiredPrematureNPlus1 := retiredEntry
		retiredPrematureNPlus1.RemovedIn = "v1.2.0"
		require.Error(t, validateRetiredGoFields([]retiredGoField{retiredPrematureNPlus1}, nil))
		got, err = findUnregisteredDeprecatedDocComments("ignored_config.go", src, nil, []retiredGoField{retiredPrematureNPlus1}, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "retiredGoField with premature N+1 RemovedIn (v1.1.0 -> v1.2.0) must fail closed")

		retiredBadOrder := retiredEntry
		retiredBadOrder.RemovedIn = "v1.1.0"
		require.Error(t, validateRetiredGoFields([]retiredGoField{retiredBadOrder}, nil))
		got, err = findUnregisteredDeprecatedDocComments("ignored_config.go", src, nil, []retiredGoField{retiredBadOrder}, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "retiredGoField with RemovedIn <= DeprecatedIn must fail closed")

		// Go field identifier differing from YAML leaf (for example
		// Config.QueueSettings -> sending_queue, Config.BackOffConfig ->
		// retry_on_failure) fails without an explicit GoField selector and
		// passes with one both from N until YAML removal and after N+2 YAML
		// removal.
		mismatchSrc := `package bigqueryexporter
type Config struct {
	// Deprecated: use new queue settings; retained for Go API compatibility until v2.0.0.
	QueueSettings int ` + "`mapstructure:\"-\"`" + `
}
`
		queueRule := deprecatedConfigKey{OldPath: "sending_queue", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "q"}
		queueSelectorActive := retiredGoField{YAMLKey: "sending_queue", GoField: "Config.QueueSettings", DeprecatedIn: "v1.1.0"}
		queueSelectorRemoved := retiredGoField{YAMLKey: "sending_queue", GoField: "Config.QueueSettings", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}

		got, err = findUnregisteredDeprecatedDocComments("ignored_mismatch.go", mismatchSrc, []deprecatedConfigKey{queueRule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "mismatched Go field name vs YAML leaf must fail closed without explicit GoField selector")

		require.NoError(t, validateRetiredGoFields([]retiredGoField{queueSelectorActive}, []deprecatedConfigKey{queueRule}))
		got, err = findUnregisteredDeprecatedDocComments("ignored_mismatch.go", mismatchSrc, []deprecatedConfigKey{queueRule}, []retiredGoField{queueSelectorActive}, "v1.0.0")
		require.NoError(t, err)
		assert.Empty(t, got, "mismatched Go field name must pass when bound via explicit retiredGoField selector to an active post-v1.0.0 rule")

		// Active selector with mismatched DeprecatedIn or orphaned RemovedIn == ""
		// must fail closed in findUnregisteredDeprecatedDocComments as well.
		queueSelectorMismatchedDep := queueSelectorActive
		queueSelectorMismatchedDep.DeprecatedIn = "v1.2.0"
		got, err = findUnregisteredDeprecatedDocComments("ignored_mismatch.go", mismatchSrc, []deprecatedConfigKey{queueRule}, []retiredGoField{queueSelectorMismatchedDep}, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "active retiredGoField with mismatched DeprecatedIn must fail closed in AST scan")

		got, err = findUnregisteredDeprecatedDocComments("ignored_mismatch.go", mismatchSrc, nil, []retiredGoField{queueSelectorActive}, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "orphaned active retiredGoField (RemovedIn == \"\") must fail closed in AST scan")

		// RemovedIn != "" overlapping registered (whether post-cutoff or <= cutoff)
		// must fail closed in findUnregisteredDeprecatedDocComments.
		got, err = findUnregisteredDeprecatedDocComments("ignored_mismatch.go", mismatchSrc, []deprecatedConfigKey{queueRule}, []retiredGoField{queueSelectorRemoved}, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "removed retiredGoField still overlapping post-cutoff registered rule must fail closed")

		queueRuleAtCutoff := queueRule
		queueRuleAtCutoff.DeprecatedIn = "v1.0.0"
		got, err = findUnregisteredDeprecatedDocComments("ignored_mismatch.go", mismatchSrc, []deprecatedConfigKey{queueRuleAtCutoff}, []retiredGoField{queueSelectorRemoved}, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "removed retiredGoField still overlapping <=cutoff registered rule must fail closed")

		// Two retiredGoFields sharing the same GoField selector and parent
		// prefix must fail closed as ambiguous.
		queueSelectorAmbiguous := retiredGoField{YAMLKey: "legacy_queue", GoField: "Config.QueueSettings", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
		got, err = findUnregisteredDeprecatedDocComments("ignored_mismatch.go", mismatchSrc, nil, []retiredGoField{queueSelectorRemoved, queueSelectorAmbiguous}, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "ambiguous retiredGoFields sharing selector and parent prefix must fail closed")

		require.NoError(t, validateRetiredGoFields([]retiredGoField{queueSelectorRemoved}, nil))
		got, err = findUnregisteredDeprecatedDocComments("ignored_mismatch.go", mismatchSrc, nil, []retiredGoField{queueSelectorRemoved}, "v1.0.0")
		require.NoError(t, err)
		assert.Empty(t, got, "mismatched Go field name must pass after N+2 YAML removal via retiredGoField with RemovedIn")

		sharedSrc := `package bigqueryexporter
type Config struct {
	Traces  SignalConfig ` + "`mapstructure:\"traces\"`" + `
	Metrics SignalConfig ` + "`mapstructure:\"metrics\"`" + `
}
type SignalConfig struct {
	// Deprecated: removed from YAML in v1.3.0.
	LegacyFlag bool ` + "`mapstructure:\"-\"`" + `
}
`
		tracesRule := deprecatedConfigKey{OldPath: "traces.legacy_flag", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "t"}
		metricsRule := deprecatedConfigKey{OldPath: "metrics.legacy_flag", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "m"}

		got, err = findUnregisteredDeprecatedDocComments("ignored_shared.go", sharedSrc, []deprecatedConfigKey{tracesRule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "shared struct mapstructure:\"-\" field must fail closed when only one prefix is registered")

		got, err = findUnregisteredDeprecatedDocComments("ignored_shared.go", sharedSrc, []deprecatedConfigKey{tracesRule, metricsRule}, nil, "v1.0.0")
		require.NoError(t, err)
		assert.Empty(t, got, "shared struct mapstructure:\"-\" field must pass when every reachable prefix is registered")

		tracesRetired := retiredGoField{YAMLKey: "traces.legacy_flag", GoField: "SignalConfig.LegacyFlag", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
		metricsRetired := retiredGoField{YAMLKey: "metrics.legacy_flag", GoField: "SignalConfig.LegacyFlag", DeprecatedIn: "v1.1.0", RemovedIn: "v1.3.0"}
		got, err = findUnregisteredDeprecatedDocComments("ignored_shared.go", sharedSrc, nil, []retiredGoField{tracesRetired}, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "shared struct retiredGoField must fail closed when only one prefix is registered")

		got, err = findUnregisteredDeprecatedDocComments("ignored_shared.go", sharedSrc, nil, []retiredGoField{tracesRetired, metricsRetired}, "v1.0.0")
		require.NoError(t, err)
		assert.Empty(t, got, "shared struct retiredGoField must pass when every reachable prefix is registered")
	})

	t.Run("config_ast_pointer_struct_requires_prefixed_path", func(t *testing.T) {
		src := `package bigqueryexporter
type Config struct {
	Sub *SubConfig ` + "`mapstructure:\"sub\"`" + `
}
type SubConfig struct {
	// Deprecated: use Bar instead.
	Foo string ` + "`mapstructure:\"foo\"`" + `
}
`
		bareRule := deprecatedConfigKey{OldPath: "foo", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"}
		prefixedRule := deprecatedConfigKey{OldPath: "sub.foo", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "b"}

		got, err := findUnregisteredDeprecatedDocComments("ptr_config.go", src, []deprecatedConfigKey{bareRule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1, "bare foo must not suppress SubConfig.Foo reached via *SubConfig")

		got, err = findUnregisteredDeprecatedDocComments("ptr_config.go", src, []deprecatedConfigKey{prefixedRule}, nil, "v1.0.0")
		require.NoError(t, err)
		assert.Empty(t, got, "registering sub.foo must allow *SubConfig field deprecation")
	})

	t.Run("config_ast_inline_anonymous_struct_and_trailing_comment_and_root_ordering", func(t *testing.T) {
		// AutoCreateConfig is declared and sorted alphabetically before Config
		// to prove Config root traversal runs first and never falls back to bare "".
		src := `package bigqueryexporter
type AutoCreateConfig struct {
	Foo string ` + "`mapstructure:\"foo\"`" + ` // Deprecated: use AutoBar instead.
}
type Config struct {
	AutoCreate AutoCreateConfig ` + "`mapstructure:\"auto_create\"`" + `
	Parent     struct {
		// Deprecated: use ParentBar instead.
		Foo string ` + "`mapstructure:\"foo\"`" + `
	} ` + "`mapstructure:\"parent\"`" + `
}
`
		bareRule := deprecatedConfigKey{OldPath: "foo", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "a"}
		autoRule := deprecatedConfigKey{OldPath: "auto_create.foo", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "b"}
		parentRule := deprecatedConfigKey{OldPath: "parent.foo", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "c"}

		// Bare "foo" must suppress neither AutoCreateConfig.Foo nor inline Parent.Foo.
		got, err := findUnregisteredDeprecatedDocComments("inline_config.go", src, []deprecatedConfigKey{bareRule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 2)

		// Registering only auto_create.foo still flags inline Parent.Foo.
		got, err = findUnregisteredDeprecatedDocComments("inline_config.go", src, []deprecatedConfigKey{autoRule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Contains(t, got[0], "Deprecated: use ParentBar instead.")

		// Registering only parent.foo still flags trailing inline comment on AutoCreateConfig.Foo.
		got, err = findUnregisteredDeprecatedDocComments("inline_config.go", src, []deprecatedConfigKey{parentRule}, nil, "v1.0.0")
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Contains(t, got[0], "Deprecated: use AutoBar instead.")

		// Registering both passes.
		got, err = findUnregisteredDeprecatedDocComments("inline_config.go", src, []deprecatedConfigKey{autoRule, parentRule}, nil, "v1.0.0")
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}
