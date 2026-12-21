// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

func TestRoutingConfigDefaults(t *testing.T) {
	cfg := CreateDefaultConfig().(*Config)
	assert.Empty(t, cfg.Routing.FromResourceAttribute)
	assert.Nil(t, cfg.Routing.AllowedDestinations)
	assert.Equal(t, 64, cfg.Routing.MaxDestinations)
	assert.Equal(t, 15*time.Minute, cfg.Routing.IdleTTL)
}

func TestValidateRoutingAcceptsExplicitAllowlist(t *testing.T) {
	cfg := validConfig()
	cfg.Routing = RoutingConfig{
		FromResourceAttribute: "tenant.id",
		AllowedDestinations: []RoutingDestination{
			{
				Alias:        "tenant-a",
				Project:      "tenant-a-proj",
				Dataset:      "otel_a",
				TracesTable:  "spans_a",
				LogsTable:    "logs_a",
				MetricsTable: "metrics_a",
			},
			{
				// Second alias targeting the same physical signal tables is valid.
				Alias:        "tenant-a-legacy",
				Project:      "tenant-a-proj",
				Dataset:      "otel_a",
				TracesTable:  "spans_a",
				LogsTable:    "logs_a",
				MetricsTable: "metrics_a",
			},
			{
				// No alias and no per-signal overrides: matches "project.dataset"
				// and inherits cfg.{traces,logs,metrics}.table defaults.
				Project: "tenant-b-proj",
				Dataset: "otel_b",
			},
			{
				// Exact identical match to the default destination is allowed.
				Alias:   "default-exact",
				Project: cfg.Project,
				Dataset: cfg.Dataset,
			},
		},
		MaxDestinations: 16,
		IdleTTL:         5 * time.Minute,
	}
	require.NoError(t, cfg.Validate())

	d0 := cfg.Routing.AllowedDestinations[0]
	assert.Equal(t, "tenant-a", d0.MatchKey())
	assert.Equal(t, "spans_a", d0.TableForSignal(schema.SignalSpans, cfg))
	assert.Equal(t, "logs_a", d0.TableForSignal(schema.SignalLogs, cfg))
	assert.Equal(t, "metrics_a", d0.TableForSignal(schema.SignalMetrics, cfg))

	d2 := cfg.Routing.AllowedDestinations[2]
	assert.Equal(t, "tenant-b-proj.otel_b", d2.MatchKey())
	assert.Equal(t, cfg.Traces.Table, d2.TableForSignal(schema.SignalSpans, cfg))
	assert.Equal(t, cfg.Logs.Table, d2.TableForSignal(schema.SignalLogs, cfg))
	assert.Equal(t, cfg.Metrics.Table, d2.TableForSignal(schema.SignalMetrics, cfg))
}

func TestValidateRoutingRejects(t *testing.T) {
	validDest := func() RoutingDestination {
		return RoutingDestination{
			Alias:        "tenant-a",
			Project:      "tenant-a-proj",
			Dataset:      "otel_a",
			TracesTable:  "spans_a",
			LogsTable:    "logs_a",
			MetricsTable: "metrics_a",
		}
	}

	tests := map[string]struct {
		mutate func(*Config)
		want   string
	}{
		"empty allowlist when routing enabled": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = nil
			},
			want: "routing.allowed_destinations must not be empty",
		},
		"blank from_resource_attribute": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "   "
				c.Routing.AllowedDestinations = []RoutingDestination{validDest()}
			},
			want: "routing.from_resource_attribute",
		},
		"wildcard in project": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.Project = "tenant-*"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "wildcards are not allowed",
		},
		"wildcard in dataset": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.Dataset = "otel_*"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "wildcards are not allowed",
		},
		"wildcard in traces_table": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.TracesTable = "*"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "wildcards are not allowed",
		},
		"wildcard in logs_table": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.LogsTable = "logs_*"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "wildcards are not allowed",
		},
		"wildcard in metrics_table": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.MetricsTable = "metrics_*"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "wildcards are not allowed",
		},
		"wildcard in alias": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.Alias = "tenant-*"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "wildcards are not allowed",
		},
		"empty project": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.Project = ""
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "routing.allowed_destinations[0].project",
		},
		"invalid project": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.Project = "BAD_PROJECT"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "not a valid Google Cloud project ID",
		},
		"empty dataset": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.Dataset = ""
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "routing.allowed_destinations[0].dataset",
		},
		"invalid dataset": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.Dataset = "bad-dataset"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "letters, numbers and underscores",
		},
		"invalid traces_table": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.TracesTable = "bad-table"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "letters, numbers and underscores",
		},
		"invalid logs_table": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.LogsTable = "bad-table"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "letters, numbers and underscores",
		},
		"invalid metrics_table": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.MetricsTable = "bad-table"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "letters, numbers and underscores",
		},
		"duplicate alias match key": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d1 := validDest()
				d2 := RoutingDestination{
					Alias:   "tenant-a",
					Project: "tenant-b-proj",
					Dataset: "otel_b",
				}
				c.Routing.AllowedDestinations = []RoutingDestination{d1, d2}
			},
			want: "duplicate match key",
		},
		"duplicate canonical match key": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d1 := RoutingDestination{
					Project: "tenant-a-proj",
					Dataset: "otel_a",
				}
				d2 := RoutingDestination{
					Alias:   "tenant-a-proj.otel_a",
					Project: "tenant-b-proj",
					Dataset: "otel_b",
				}
				c.Routing.AllowedDestinations = []RoutingDestination{d1, d2}
			},
			want: "duplicate match key",
		},
		"same destination resolves logs_table to default traces table": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{
					{
						Alias:     "tenant-a",
						Project:   "tenant-a-proj",
						Dataset:   "otel_a",
						LogsTable: c.Traces.Table,
					},
				}
			},
			want: "to the same destination table",
		},
		"same destination resolves traces and metrics to same table case-insensitively": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{
					{
						Alias:        "tenant-a",
						Project:      "tenant-a-proj",
						Dataset:      "otel_a",
						TracesTable:  "SHARED_TBL",
						MetricsTable: "shared_tbl",
					},
				}
			},
			want: "to the same destination table",
		},
		"cross-destination cross-signal physical table collision": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{
					{
						Alias:       "alias-1",
						Project:     "tenant-a-proj",
						Dataset:     "otel_a",
						TracesTable: "shared_tbl",
					},
					{
						Alias:     "alias-2",
						Project:   "tenant-a-proj",
						Dataset:   "otel_a",
						LogsTable: "SHARED_TBL",
					},
				}
			},
			want: "to the same destination table",
		},
		"same-signal case-only dataset collision between allowlist entries": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{
					{
						Project: "shared-proj",
						Dataset: "Acme",
					},
					{
						Project: "shared-proj",
						Dataset: "acme",
					},
				}
			},
			want: "differs only by case",
		},
		"same-signal case-only table collision between allowlist entries": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{
					{
						Alias:       "tenant-upper",
						Project:     "shared-proj",
						Dataset:     "otel_shared",
						TracesTable: "Spans_Shared",
					},
					{
						Alias:       "tenant-lower",
						Project:     "shared-proj",
						Dataset:     "otel_shared",
						TracesTable: "spans_shared",
					},
				}
			},
			want: "differs only by case",
		},
		"same-signal case-only dataset collision against default destination": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{
					{
						Alias:   "default-upper",
						Project: c.Project,
						Dataset: strings.ToUpper(c.Dataset),
					},
				}
			},
			want: "differs only by case from default",
		},
		"same-signal case-only table collision against default destination": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{
					{
						Alias:       "default-table-upper",
						Project:     c.Project,
						Dataset:     c.Dataset,
						TracesTable: strings.ToUpper(c.Traces.Table),
					},
				}
			},
			want: "differs only by case from default",
		},
		"zero max_destinations when enabled": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{validDest()}
				c.Routing.MaxDestinations = 0
			},
			want: "routing.max_destinations",
		},
		"negative max_destinations": {
			mutate: func(c *Config) {
				c.Routing.MaxDestinations = -1
			},
			want: "routing.max_destinations",
		},
		"max_destinations above ceiling": {
			mutate: func(c *Config) {
				c.Routing.MaxDestinations = 1025
			},
			want: "routing.max_destinations",
		},
		"zero idle_ttl when enabled": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{validDest()}
				c.Routing.IdleTTL = 0
			},
			want: "routing.idle_ttl",
		},
		"negative idle_ttl": {
			mutate: func(c *Config) {
				c.Routing.IdleTTL = -time.Second
			},
			want: "routing.idle_ttl",
		},
		"traces_table collides with quarantine table in same project and dataset": {
			mutate: func(c *Config) {
				c.Quarantine.Enabled = true
				c.Quarantine.Table = "otel_quarantine"
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{
					{
						Alias:       "bad",
						Project:     c.Project,
						Dataset:     c.Dataset,
						TracesTable: "OTEL_QUARANTINE",
					},
				}
			},
			want: "collides case-insensitively with quarantine.table",
		},
		"logs_table collides with quarantine table in same project and dataset": {
			mutate: func(c *Config) {
				c.Quarantine.Enabled = true
				c.Quarantine.Table = "otel_quarantine"
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{
					{
						Alias:     "bad",
						Project:   c.Project,
						Dataset:   c.Dataset,
						LogsTable: "otel_quarantine",
					},
				}
			},
			want: "collides case-insensitively with quarantine.table",
		},
		"rejects auto_create.companion_views when routing enabled": {
			mutate: func(c *Config) {
				c.AutoCreate.Tables = true
				c.AutoCreate.CompanionViews = true
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{validDest()}
			},
			want: "auto_create.companion_views",
		},
		"rejects auto_create.companion_tvfs when routing enabled": {
			mutate: func(c *Config) {
				c.AutoCreate.Tables = true
				c.AutoCreate.CompanionTVFs = true
				c.Routing.FromResourceAttribute = "tenant.id"
				c.Routing.AllowedDestinations = []RoutingDestination{validDest()}
			},
			want: "auto_create.companion_tvfs",
		},
		"alias with leading whitespace": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.Alias = " tenant-a"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "whitespace or control characters",
		},
		"alias with embedded space": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.Alias = "tenant a"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "whitespace or control characters",
		},
		"alias with control character": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.Alias = "tenant\na"
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "whitespace or control characters",
		},
		"blank alias": {
			mutate: func(c *Config) {
				c.Routing.FromResourceAttribute = "tenant.id"
				d := validDest()
				d.Alias = "   "
				c.Routing.AllowedDestinations = []RoutingDestination{d}
			},
			want: "whitespace or control characters",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig()
			tc.mutate(cfg)
			err := cfg.Validate()
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}
