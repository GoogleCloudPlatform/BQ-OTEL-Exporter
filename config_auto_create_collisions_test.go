// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

func schemaOwnedCompanionViews(c schema.Contract) []string {
	names := make([]string, 0, 15)
	for name := range schema.CompanionViewsMetadataForContract(c, "p", "d", "otel_spans", "otel_logs", true) {
		names = append(names, name)
	}
	for name := range schema.CompanionViewsMetadataForContract(c, "p", "d", "otel_spans", "otel_logs", false) {
		names = append(names, name)
	}
	for name := range schema.MetricsCompanionViewsMetadataForContract(c, "p", "d", "otel_metrics") {
		names = append(names, name)
	}
	names = append(names, schema.GenAIMetricExemplarsViewName)
	slices.Sort(names)
	return names
}

func schemaOwnedCompanionTVFs(c schema.Contract) []string {
	names := make([]string, 0, 3)
	for name := range schema.CompanionTVFDDLsForContract(c, "p", "d", "otel_spans", "otel_logs") {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func TestOwnedCompanionObjectListsMatchSchema(t *testing.T) {
	for _, tc := range []struct {
		name     string
		contract schema.Contract
	}{
		{"v1", schema.ContractV1},
		{"v1_1", schema.ContractV1_1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotViews := slices.Clone(ownedCompanionViewNames)
			slices.Sort(gotViews)
			assert.Equal(t, schemaOwnedCompanionViews(tc.contract), gotViews)

			gotTVFs := slices.Clone(ownedCompanionTVFNames)
			slices.Sort(gotTVFs)
			assert.Equal(t, schemaOwnedCompanionTVFs(tc.contract), gotTVFs)
		})
	}
}

func TestConfigValidateAutoCreateDedupViewCollisions(t *testing.T) {
	rejectCases := []struct {
		name    string
		mutate  func(*Config)
		wantErr []string
	}{
		{
			name: "logs_table_collides_with_traces_dedup_exact",
			mutate: func(c *Config) {
				c.AutoCreate.Tables = true
				c.Traces.Table = "otel_spans"
				c.Logs.Table = "otel_spans_dedup"
			},
			wantErr: []string{"traces.table", "otel_spans_dedup", "logs.table"},
		},
		{
			name: "logs_table_collides_with_traces_dedup_mixed_case",
			mutate: func(c *Config) {
				c.AutoCreate.Tables = true
				c.Traces.Table = "otel_spans"
				c.Logs.Table = "OTEL_SPANS_DEDUP"
			},
			wantErr: []string{"traces.table", "otel_spans_dedup", "logs.table", "OTEL_SPANS_DEDUP"},
		},
		{
			name: "metrics_table_collides_with_logs_dedup_mixed_case",
			mutate: func(c *Config) {
				c.AutoCreate.Tables = true
				c.Logs.Table = "custom_logs"
				c.Metrics.Table = "Custom_Logs_Dedup"
			},
			wantErr: []string{"logs.table", "custom_logs_dedup", "metrics.table"},
		},
		{
			name: "traces_table_collides_with_metrics_dedup",
			mutate: func(c *Config) {
				c.AutoCreate.Tables = true
				c.Metrics.Table = "custom_metrics"
				c.Traces.Table = "custom_metrics_dedup"
			},
			wantErr: []string{"metrics.table", "custom_metrics_dedup", "traces.table"},
		},
		{
			name: "quarantine_table_collides_with_traces_dedup_exact",
			mutate: func(c *Config) {
				c.AutoCreate.Tables = true
				c.Quarantine.Enabled = true
				c.Quarantine.Table = "otel_spans_dedup"
			},
			wantErr: []string{"traces.table", "otel_spans_dedup", "quarantine.table"},
		},
		{
			name: "quarantine_table_collides_with_logs_dedup_mixed_case",
			mutate: func(c *Config) {
				c.AutoCreate.Tables = true
				c.Quarantine.Enabled = true
				c.Quarantine.Table = "OTEL_LOGS_DEDUP"
			},
			wantErr: []string{"logs.table", "otel_logs_dedup", "quarantine.table", "OTEL_LOGS_DEDUP"},
		},
		{
			name: "quarantine_table_collides_with_metrics_dedup",
			mutate: func(c *Config) {
				c.AutoCreate.Tables = true
				c.Quarantine.Enabled = true
				c.Quarantine.Table = "otel_metrics_dedup"
			},
			wantErr: []string{"metrics.table", "otel_metrics_dedup", "quarantine.table"},
		},
		{
			name: "custom_quarantine_collides_with_custom_traces_dedup",
			mutate: func(c *Config) {
				c.AutoCreate.Tables = true
				c.Traces.Table = "Custom_Spans"
				c.Quarantine.Enabled = true
				c.Quarantine.Table = "custom_spans_DEDUP"
			},
			wantErr: []string{"traces.table", "Custom_Spans_dedup", "quarantine.table", "custom_spans_DEDUP"},
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			tc.mutate(cfg)
			err := cfg.Validate()
			require.Error(t, err)
			for _, sub := range tc.wantErr {
				assert.Contains(t, err.Error(), sub)
			}
		})
	}

	t.Run("allowed_when_auto_create_tables_disabled", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = false
		cfg.Logs.Table = "otel_spans_dedup"
		cfg.Quarantine.Enabled = true
		cfg.Quarantine.Table = "otel_metrics_dedup"
		require.NoError(t, cfg.Validate())
	})

	t.Run("allowed_when_quarantine_disabled", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.Quarantine.Enabled = false
		cfg.Quarantine.Table = "otel_spans_dedup"
		require.NoError(t, cfg.Validate())
	})

	t.Run("empty_signal_table_does_not_emit_spurious_dedup_collision", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.Traces.Table = ""
		cfg.Logs.Table = "_dedup"
		err := cfg.Validate()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "traces.table must not be empty")
		assert.NotContains(t, err.Error(), "auto-created dedup view")
	})

	t.Run("routed_cross_dataset_table_matching_default_dedup_is_allowed", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.Routing.FromResourceAttribute = "tenant.id"
		cfg.Routing.AllowedDestinations = []RoutingDestination{
			{
				Alias:       "tenant_b",
				Project:     cfg.Project,
				Dataset:     "other_dataset",
				TracesTable: "custom_spans",
				LogsTable:   "otel_spans_dedup",
			},
		}
		require.NoError(t, cfg.Validate())
	})
}

func TestConfigValidateAutoCreateCompanionViewCollisions(t *testing.T) {
	for _, viewName := range schemaOwnedCompanionViews(schema.ContractV1) {
		t.Run("traces_exact/"+viewName, func(t *testing.T) {
			cfg := validConfig()
			cfg.AutoCreate.Tables = true
			cfg.AutoCreate.CompanionViews = true
			cfg.Traces.Table = viewName
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "traces.table")
			assert.Contains(t, err.Error(), "companion view")
			assert.Contains(t, err.Error(), viewName)
		})

		t.Run("logs_upper/"+viewName, func(t *testing.T) {
			cfg := validConfig()
			cfg.AutoCreate.Tables = true
			cfg.AutoCreate.CompanionViews = true
			cfg.Logs.Table = strings.ToUpper(viewName)
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "logs.table")
			assert.Contains(t, err.Error(), "companion view")
			assert.Contains(t, err.Error(), viewName)
		})

		t.Run("metrics_exact/"+viewName, func(t *testing.T) {
			cfg := validConfig()
			cfg.AutoCreate.Tables = true
			cfg.AutoCreate.CompanionViews = true
			cfg.Metrics.Table = viewName
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "metrics.table")
			assert.Contains(t, err.Error(), "companion view")
			assert.Contains(t, err.Error(), viewName)
		})

		t.Run("quarantine_upper/"+viewName, func(t *testing.T) {
			cfg := validConfig()
			cfg.AutoCreate.Tables = true
			cfg.AutoCreate.CompanionViews = true
			cfg.Quarantine.Enabled = true
			cfg.Quarantine.Table = strings.ToUpper(viewName)
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "quarantine.table")
			assert.Contains(t, err.Error(), "companion view")
			assert.Contains(t, err.Error(), viewName)
		})
	}

	t.Run("allowed_when_companion_views_disabled", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.CompanionViews = false
		cfg.Traces.Table = schema.GenAISpansViewName
		cfg.Quarantine.Enabled = true
		cfg.Quarantine.Table = schema.SpansAsAllSpansViewName
		require.NoError(t, cfg.Validate())
	})

	t.Run("allowed_when_quarantine_disabled", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.CompanionViews = true
		cfg.Quarantine.Enabled = false
		cfg.Quarantine.Table = schema.GenAISpansViewName
		require.NoError(t, cfg.Validate())
	})

	t.Run("opt_in_non_auto_created_openinference_view_allowed", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.CompanionViews = true
		cfg.Traces.Table = schema.OpenInferenceGenAISpansViewName
		require.NoError(t, cfg.Validate())
	})

	t.Run("companion_views_without_tables_still_reports_collision", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = false
		cfg.AutoCreate.CompanionViews = true
		cfg.Traces.Table = schema.GenAISpansViewName
		err := cfg.Validate()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "auto_create.companion_views requires auto_create.tables")
		assert.Contains(t, err.Error(), "companion view")
		assert.Contains(t, err.Error(), schema.GenAISpansViewName)
	})
}

func TestConfigValidateAutoCreateCompanionTVFCollisions(t *testing.T) {
	for _, tvfName := range schemaOwnedCompanionTVFs(schema.ContractV1) {
		t.Run("traces_exact/"+tvfName, func(t *testing.T) {
			cfg := validConfig()
			cfg.AutoCreate.Tables = true
			cfg.AutoCreate.CompanionTVFs = true
			cfg.Traces.Table = tvfName
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "traces.table")
			assert.Contains(t, err.Error(), "companion TVF")
			assert.Contains(t, err.Error(), tvfName)
		})

		t.Run("logs_upper/"+tvfName, func(t *testing.T) {
			cfg := validConfig()
			cfg.AutoCreate.Tables = true
			cfg.AutoCreate.CompanionTVFs = true
			cfg.Logs.Table = strings.ToUpper(tvfName)
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "logs.table")
			assert.Contains(t, err.Error(), "companion TVF")
			assert.Contains(t, err.Error(), tvfName)
		})

		t.Run("metrics_exact/"+tvfName, func(t *testing.T) {
			cfg := validConfig()
			cfg.AutoCreate.Tables = true
			cfg.AutoCreate.CompanionTVFs = true
			cfg.Metrics.Table = tvfName
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "metrics.table")
			assert.Contains(t, err.Error(), "companion TVF")
			assert.Contains(t, err.Error(), tvfName)
		})

		t.Run("quarantine_upper/"+tvfName, func(t *testing.T) {
			cfg := validConfig()
			cfg.AutoCreate.Tables = true
			cfg.AutoCreate.CompanionTVFs = true
			cfg.Quarantine.Enabled = true
			cfg.Quarantine.Table = strings.ToUpper(tvfName)
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "quarantine.table")
			assert.Contains(t, err.Error(), "companion TVF")
			assert.Contains(t, err.Error(), tvfName)
		})
	}

	t.Run("allowed_when_companion_tvfs_disabled", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.CompanionTVFs = false
		cfg.Traces.Table = schema.GenAILogsTVFName
		cfg.Quarantine.Enabled = true
		cfg.Quarantine.Table = schema.GenAIAgentTrajectoryTVFName
		require.NoError(t, cfg.Validate())
	})

	t.Run("allowed_when_quarantine_disabled", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.CompanionTVFs = true
		cfg.Quarantine.Enabled = false
		cfg.Quarantine.Table = schema.GenAILogsTVFName
		require.NoError(t, cfg.Validate())
	})
}

func TestConfigValidateForContractAutoCreateCollisions(t *testing.T) {
	for _, tc := range []struct {
		name     string
		contract schema.Contract
	}{
		{"v1", schema.ContractV1},
		{"v1_1", schema.ContractV1_1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.AutoCreate.Tables = true
			cfg.AutoCreate.CompanionViews = true
			cfg.AutoCreate.CompanionTVFs = true
			cfg.Logs.Table = "OTEL_SPANS_DEDUP"
			cfg.Metrics.Table = strings.ToUpper(schema.GenAISpansViewName)
			cfg.Quarantine.Enabled = true
			cfg.Quarantine.Table = strings.ToUpper(schema.GenAILogsTVFName)

			err := cfg.ValidateForContract(tc.contract)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "auto-created dedup view")
			assert.Contains(t, err.Error(), "companion view")
			assert.Contains(t, err.Error(), "companion TVF")
		})
	}
}

func TestValidateAutoCreateObjectCollisionsWithDedupOwnedObject(t *testing.T) {
	t.Run("rejects_signal_dedup_view_colliding_with_owned_view", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.CompanionViews = true
		cfg.Traces.Table = "custom_spans"

		errs := cfg.validateAutoCreateObjectCollisionsWith([]string{"CUSTOM_SPANS_DEDUP"}, nil)
		require.Len(t, errs, 1)
		assert.Contains(t, errs[0].Error(), "traces.table")
		assert.Contains(t, errs[0].Error(), "custom_spans_dedup")
		assert.Contains(t, errs[0].Error(), "companion view")
		assert.Contains(t, errs[0].Error(), "CUSTOM_SPANS_DEDUP")
	})

	t.Run("skips_dedup_vs_owned_check_when_auto_create_tables_disabled", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = false
		cfg.AutoCreate.CompanionViews = true
		cfg.Traces.Table = "custom_spans"

		errs := cfg.validateAutoCreateObjectCollisionsWith([]string{"CUSTOM_SPANS_DEDUP"}, nil)
		assert.Empty(t, errs)
	})

	t.Run("skips_empty_signal_table_against_dedup_owned_object", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.CompanionTVFs = true
		cfg.Traces.Table = ""

		errs := cfg.validateAutoCreateObjectCollisionsWith(nil, []string{"_dedup"})
		assert.Empty(t, errs)
	})
}
