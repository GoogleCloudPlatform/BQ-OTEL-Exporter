// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/confmap"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

func TestCollectorIntegrationRedactionConfmapParityAndValidation(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)

	t.Run("CrossFragmentFlowClassAndSingleSepEndToEnd", func(t *testing.T) {
		t.Setenv("REVIEW_DOLLAR", "$")
		t.Setenv("REVIEW_WORD", "prefix")
		t.Setenv("REVIEW_FLOW_RX", "[;-<]")
		t.Setenv("AUTH_RX", "token: [A-Z0-9]+")
		t.Setenv("TICKET_RX", "#ticket-[0-9]+")
		t.Setenv("NULL_RX", "null")
		t.Setenv("TILDE_RX", "~")
		t.Setenv("DASH_RX", "---")
		t.Setenv("REVIEW_BOUNDARY_RX", `\bID-[0-9]+\b`)

		cfgPath := filepath.Join(t.TempDir(), "collector-confmap-parity-integration.yaml")
		const rawYAML = `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  attributes/redact_samples:
    actions:
      - key: sample.cross_match
        value: LprefixR
        action: upsert
      - key: sample.cross_nonmatch
        value: LprefixR_tail
        action: upsert
      - key: sample.flow_match
        value: "val;secret"
        action: upsert
      - key: sample.flow_nonmatch
        value: "val:safe"
        action: upsert
      - key: sample.mapping_match
        value: "header token: ABC456"
        action: upsert
      - key: sample.mapping_nonmatch
        value: "header other: ABC456"
        action: upsert
      - key: sample.ticket_match
        value: "see #ticket-42"
        action: upsert
      - key: sample.ticket_nonmatch
        value: "see #other-42"
        action: upsert
      - key: sample.null_match
        value: "val=null"
        action: upsert
      - key: sample.null_nonmatch
        value: "val=nil"
        action: upsert
      - key: sample.tilde_match
        value: "home=~"
        action: upsert
      - key: sample.dash_match
        value: "sep --- end"
        action: upsert
      - key: sample.dash_nonmatch
        value: "sep -- end"
        action: upsert
      - key: sample.esc_literal_match
        value: "label-$${literal"
        action: upsert
      - key: sample.esc_literal_nonmatch
        value: "label-other"
        action: upsert
      - key: sample.boundary_match
        value: pre ID-42 post
        action: upsert
      - key: sample.boundary_nonmatch
        value: XID-42
        action: upsert
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
    redaction:
      enabled: true
      blocked_value_patterns:
        - '^L${env:REVIEW_DOLLAR}{env:REVIEW_WORD}R$'
        - '${env:REVIEW_FLOW_RX}'
        - '${env:AUTH_RX}'
        - '${env:TICKET_RX}'
        - '${env:NULL_RX}'
        - '${env:TILDE_RX}'
        - '${env:DASH_RX}'
        - '^label-\$${literal'
        - '${env:REVIEW_BOUNDARY_RX}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/redact_samples, batch]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    collectorBin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			WorkloadProfile: WorkloadProfileAccessLogs,
			Redaction:       true,
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
			t.Fatalf("checkSignalResultLossless: %v", lossErr)
		}
		if res.MatchedRows != 4 || res.DeliveredRows != 4 || res.Telemetry.RedactedValuesTotal <= 0 {
			t.Fatalf("matched=%d delivered=%d redacted=%d, want 4/4/>0",
				res.MatchedRows, res.DeliveredRows, res.Telemetry.RedactedValuesTotal)
		}
		rows := fakeSrv.Rows("otel_logs")
		if len(rows) != 4 {
			t.Fatalf("len(otel_logs) = %d, want 4", len(rows))
		}
		rawAttrs, ok := rows[0]["attributes"].(string)
		if !ok || rawAttrs == "" {
			t.Fatalf("row[0] missing attributes JSON string: %+v", rows[0])
		}
		var attrs map[string]any
		if err := json.Unmarshal([]byte(rawAttrs), &attrs); err != nil {
			t.Fatalf("unmarshal row[0] attributes: %v (%s)", err, rawAttrs)
		}
		for attrKey, wantVal := range map[string]string{
			"sample.cross_match":          "[REDACTED]",
			"sample.cross_nonmatch":       "LprefixR_tail",
			"sample.flow_match":           "val[REDACTED]secret",
			"sample.flow_nonmatch":        "val:safe",
			"sample.mapping_match":        "header [REDACTED]",
			"sample.mapping_nonmatch":     "header other: ABC456",
			"sample.ticket_match":         "see [REDACTED]",
			"sample.ticket_nonmatch":      "see #other-42",
			"sample.null_match":           "val=[REDACTED]",
			"sample.null_nonmatch":        "val=nil",
			"sample.tilde_match":          "home=[REDACTED]",
			"sample.dash_match":           "sep [REDACTED] end",
			"sample.dash_nonmatch":        "sep -- end",
			"sample.esc_literal_match":    "[REDACTED]",
			"sample.esc_literal_nonmatch": "label-other",
			"sample.boundary_match":       "pre [REDACTED] post",
			"sample.boundary_nonmatch":    "XID-42",
		} {
			if got := attrs[attrKey]; got != wantVal {
				t.Fatalf("%s = %v, want %q", attrKey, got, wantVal)
			}
		}
	})

	t.Run("MultiDocAndNestedDefaultFailClosedWithCollectorBinary", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			patternsLine string
			envVars      map[string]string
			wantSubs     []string
			secrets      []string
		}{
			{
				name:         "MultiDocEnvYAML",
				patternsLine: "${env:BQ_INT_MULTIDOC_PATTERNS}",
				envVars: map[string]string{
					"BQ_INT_MULTIDOC_PATTERNS": "- '^FIRST_DOC_SECRET$'\n---\n- '^SECOND_DOC_SECRET$'",
				},
				wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
				secrets:  []string{"FIRST_DOC_SECRET", "SECOND_DOC_SECRET"},
			},
			{
				name:         "MultiDocDoc1InvalidColonSeparator",
				patternsLine: "${env:BQ_INT_MULTIDOC_BAD_DOC1}",
				envVars: map[string]string{
					"BQ_INT_MULTIDOC_BAD_DOC1": ":\n---\nsecond_INT_SECRET",
				},
				wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
				secrets:  []string{"second_INT_SECRET"},
			},
			{
				name:         "NestedInvalidSchemeOuterWhenOuterSet",
				patternsLine: "${env:REVIEW_POLICY:-${unregistered:review_secret}}",
				envVars: map[string]string{
					"REVIEW_POLICY": `["^MARKER_INT_SECRET_[0-9]+$"]`,
				},
				wantSubs: []string{"redaction.blocked_value_patterns", "unsupported collector config provider (only env is supported)"},
				secrets:  []string{"MARKER_INT_SECRET", "review_secret", "unregistered"},
			},
			{
				name:         "NestedInvalidSchemeElementWhenOuterSet",
				patternsLine: `["^L${env:REVIEW_POLICY:-${unregistered:review_secret}}R$"]`,
				envVars: map[string]string{
					"REVIEW_POLICY": "MARKER_ELEM_SECRET",
				},
				wantSubs: []string{"redaction.blocked_value_patterns", "unsupported collector config provider (only env is supported)"},
				secrets:  []string{"MARKER_ELEM_SECRET", "review_secret", "unregistered"},
			},
			{
				name:         "SensitiveProviderSchemeNeverEchoed",
				patternsLine: `["${env:P}"]`,
				envVars: map[string]string{
					"P": `${SENSITIVEMARKER:secret_int_value}`,
				},
				wantSubs: []string{"redaction.blocked_value_patterns", "unsupported collector config provider (only env is supported)"},
				secrets:  []string{"SENSITIVEMARKER", "secret_int_value"},
			},
			{
				name:         "UnclosedEnvRefRejected",
				patternsLine: `["^label-${env:REVIEW_SUFFIX"]`,
				wantSubs:     []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
				secrets:      []string{"REVIEW_SUFFIX", "^label-"},
			},
			{
				name:         "OuterEnvSequenceMapElementNeverLeaks",
				patternsLine: "${env:POLICY}",
				envVars: map[string]string{
					"POLICY": `[{"secret::key": "secret_policy_val"}]`,
				},
				wantSubs: []string{"blocked_value_patterns[0]", "expected string, got map"},
				secrets:  []string{"secret::key", "secret_policy_val", "::"},
			},
			{
				name:         "MultiDocUnicodeLineSeparator",
				patternsLine: "${env:BQ_INT_MULTIDOC_LS}",
				envVars: map[string]string{
					"BQ_INT_MULTIDOC_LS": ":\u2028---\u2028second_LS_INT_SECRET",
				},
				wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
				secrets:  []string{"second_LS_INT_SECRET"},
			},
			{
				name:         "UnclosedSingleUnicodeDollarInEnvList",
				patternsLine: "${env:REVIEW_UNCLOSED}",
				envVars: map[string]string{
					"REVIEW_UNCLOSED": `["\\Q\u0024{SECRET_INT_UNCLOSED\\E"]`,
				},
				wantSubs: []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
				secrets:  []string{"SECRET_INT_UNCLOSED", `\Q`},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for k, v := range tc.envVars {
					t.Setenv(k, v)
				}
				cfgPath := filepath.Join(t.TempDir(), "collector-confmap-fail-closed.yaml")
				rawYAML := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
    redaction:
      enabled: true
      blocked_value_patterns: %s
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, tc.patternsLine)
				if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
				fakeSrv := bqfake.NewServer(t)
				fakeSrv.SetDiscardRows(false)

				cfg := RunnerConfig{
					Mode:            ModeCollector,
					CollectorBin:    collectorBin,
					CollectorConfig: cfgPath,
					Signals:         []string{"logs"},
					WorkloadProfile: WorkloadProfileAccessLogs,
					Redaction:       true,
					Workers:         1,
					BatchSize:       2,
					maxBatches:      1,
					Duration:        5 * time.Second,
				}
				if err := cfg.Normalize(); err != nil {
					t.Fatalf("Normalize: %v", err)
				}

				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				if preErr := validateRunConfig(ctx, &cfg, nil); preErr == nil {
					t.Fatalf("validateRunConfig(%s) succeeded, want fail-closed error", tc.name)
				} else {
					for _, want := range tc.wantSubs {
						if !strings.Contains(preErr.Error(), want) {
							t.Fatalf("validateRunConfig(%s) = %q, want %q", tc.name, preErr.Error(), want)
						}
					}
					for _, secret := range tc.secrets {
						if strings.Contains(preErr.Error(), secret) {
							t.Fatalf("validateRunConfig(%s) leaked secret %q: %q", tc.name, secret, preErr.Error())
						}
					}
				}
				_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
				if hardErr == nil {
					t.Fatalf("runCollectorSingleSignalWithFake(%s) succeeded, want error", tc.name)
				}
				for _, want := range tc.wantSubs {
					if !strings.Contains(hardErr.Error(), want) {
						t.Fatalf("runCollectorSingleSignalWithFake(%s) = %q, want %q", tc.name, hardErr.Error(), want)
					}
				}
				for _, secret := range tc.secrets {
					if strings.Contains(hardErr.Error(), secret) {
						t.Fatalf("runCollectorSingleSignalWithFake(%s) leaked secret %q: %q", tc.name, secret, hardErr.Error())
					}
				}
				if rows := fakeSrv.Rows("otel_logs"); len(rows) != 0 {
					t.Fatalf("fakeSrv received %d rows on fail-closed config, want 0", len(rows))
				}
			})
		}
	})

	t.Run("SyntheticUnicodeDollarAndDoubleSubstParity", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			envVars         map[string]string
			patternsYAML    string
			sampleMatchKey  string
			sampleMatchAttr string
			sampleSafeKey   string
			sampleSafeAttr  string
			wantMatchMasked string
			wantSafeVal     string
		}{
			{
				name: "EnvYAMLUnicodeDoubleDollar",
				envVars: map[string]string{
					"REVIEW_SYNTHETIC_POLICY": `["\\Q\u0024\u0024{item}\\E"]`,
				},
				patternsYAML:    "${env:REVIEW_SYNTHETIC_POLICY}",
				sampleMatchKey:  "sample.u0024_match",
				sampleMatchAttr: "prefix $${item} suffix",
				sampleSafeKey:   "sample.u0024_safe",
				sampleSafeAttr:  "prefix {item} suffix",
				wantMatchMasked: "prefix [REDACTED] suffix",
				wantSafeVal:     "prefix {item} suffix",
			},
			{
				name: "TwoSingleDollarSubstitutions",
				envVars: map[string]string{
					"REVIEW_A": "$",
					"REVIEW_B": "$",
				},
				patternsYAML:    "\n        - '\\Q${env:REVIEW_A}${env:REVIEW_B}{item}\\E'",
				sampleMatchKey:  "sample.double_subst_match",
				sampleMatchAttr: "prefix $${env:REVIEW_B}{item} suffix",
				sampleSafeKey:   "sample.double_subst_safe",
				sampleSafeAttr:  "prefix {item} suffix",
				wantMatchMasked: "prefix [REDACTED] suffix",
				wantSafeVal:     "prefix {item} suffix",
			},
		} {
			for _, redactionFlag := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/redaction=%t", tc.name, redactionFlag), func(t *testing.T) {
					for k, v := range tc.envVars {
						t.Setenv(k, v)
					}
					cfgPath := filepath.Join(t.TempDir(), "collector-unicode-dollar-parity.yaml")
					rawYAML := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  attributes/redact_samples:
    actions:
      - key: %s
        value: %q
        action: upsert
      - key: %s
        value: %q
        action: upsert
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
    redaction:
      enabled: true
      blocked_value_patterns: %s
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/redact_samples, batch]
      exporters: [bigquery]
`, tc.sampleMatchKey, tc.sampleMatchAttr, tc.sampleSafeKey, tc.sampleSafeAttr, tc.patternsYAML)
					if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
						t.Fatalf("write config: %v", err)
					}

					ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
					defer cancel()

					// 1. Real Collector `validate` accepts the exact config & env.
					cmd := exec.CommandContext(ctx, collectorBin, "validate", "--config="+cfgPath)
					if out, vErr := cmd.CombinedOutput(); vErr != nil {
						t.Fatalf("otelcol-bq validate failed (%v):\n%s", vErr, out)
					}

					// 2. Testbench preflight accepts the exact config under both -redaction=true and false.
					cfg := RunnerConfig{
						Mode:            ModeCollector,
						CollectorBin:    collectorBin,
						CollectorConfig: cfgPath,
						Signals:         []string{"logs"},
						WorkloadProfile: WorkloadProfileAccessLogs,
						Redaction:       redactionFlag,
						Workers:         1,
						BatchSize:       4,
						maxBatches:      1,
						Duration:        5 * time.Second,
					}
					if err := cfg.Normalize(); err != nil {
						t.Fatalf("Normalize: %v", err)
					}
					if err := validateRunConfig(ctx, &cfg, nil); err != nil {
						t.Fatalf("validateRunConfig(redaction=%t): %v", redactionFlag, err)
					}

					// 3. End-to-end soak with real otelcol-bq enforces the pattern identically.
					fakeSrv := bqfake.NewServer(t)
					fakeSrv.SetDiscardRows(false)
					res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
					if hardErr != nil || softErr != nil {
						t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
					}
					if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
						t.Fatalf("checkSignalResultLossless: %v", lossErr)
					}
					if res.MatchedRows != 4 || res.DeliveredRows != 4 || res.Telemetry.RedactedValuesTotal <= 0 {
						t.Fatalf("matched=%d delivered=%d redacted=%d, want 4/4/>0",
							res.MatchedRows, res.DeliveredRows, res.Telemetry.RedactedValuesTotal)
					}
					rows := fakeSrv.Rows("otel_logs")
					if len(rows) != 4 {
						t.Fatalf("len(otel_logs) = %d, want 4", len(rows))
					}
					rawAttrs, ok := rows[0]["attributes"].(string)
					if !ok || rawAttrs == "" {
						t.Fatalf("row[0] missing attributes JSON string: %+v", rows[0])
					}
					var attrs map[string]any
					if err := json.Unmarshal([]byte(rawAttrs), &attrs); err != nil {
						t.Fatalf("unmarshal row[0] attributes: %v (%s)", err, rawAttrs)
					}
					if got := attrs[tc.sampleMatchKey]; got != tc.wantMatchMasked {
						t.Fatalf("%s = %v, want %q", tc.sampleMatchKey, got, tc.wantMatchMasked)
					}
					if got := attrs[tc.sampleSafeKey]; got != tc.wantSafeVal {
						t.Fatalf("%s = %v, want %q", tc.sampleSafeKey, got, tc.wantSafeVal)
					}
				})
			}
		}
	})

	t.Run("BalancedEscapedPlaceholderDefaultAndSpaceComponentIDParity", func(t *testing.T) {
		t.Run("BalancedEscapedPlaceholderDefaultValidatePrintAndSoak", func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "balanced-escaped-placeholder-parity.yaml")
			const balancedYAML = `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  attributes/redact_samples:
    actions:
      - key: sample.match_balanced
        value: "prefix $${env:REVIEW_FALLBACK:-$${item}} suffix"
        action: upsert
      - key: sample.match_brace_class
        value: "prefix $${env:LABEL:-$${item}{} suffix"
        action: upsert
      - key: sample.safe_balanced
        value: "prefix REVIEW_FALLBACK suffix"
        action: upsert
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
    redaction:
      enabled: true
      blocked_value_patterns:
        - '\Q${env:REVIEW_FALLBACK:-$${item}}\E'
        - '\Q${env:LABEL:-$${item}\E[{]\Q}\E'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/redact_samples, batch]
      exporters: [bigquery]
`
			if wErr := os.WriteFile(cfgPath, []byte(balancedYAML), 0o600); wErr != nil {
				t.Fatalf("write config: %v", wErr)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()

			validateCmd := exec.CommandContext(ctx, collectorBin, "validate", "--config="+cfgPath)
			if out, vErr := validateCmd.CombinedOutput(); vErr != nil {
				t.Fatalf("otelcol-bq validate failed (%v):\n%s", vErr, out)
			}
			printCmd := exec.CommandContext(ctx, collectorBin, "print-config", "--mode=redacted", "--config="+cfgPath)
			printOut, pErr := printCmd.CombinedOutput()
			if pErr != nil {
				t.Fatalf("otelcol-bq print-config failed (%v):\n%s", pErr, printOut)
			}
			for _, wantPattern := range []string{
				`\Q${env:REVIEW_FALLBACK:-${item}}\E`,
				`\Q${env:LABEL:-${item}\E[{]\Q}\E`,
			} {
				if !strings.Contains(string(printOut), wantPattern) {
					t.Fatalf("otelcol-bq print-config output missing unescaped pattern %q:\n%s", wantPattern, printOut)
				}
			}

			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    collectorBin,
				CollectorConfig: cfgPath,
				Signals:         []string{"logs"},
				WorkloadProfile: WorkloadProfileAccessLogs,
				Redaction:       true,
				Workers:         1,
				BatchSize:       4,
				maxBatches:      1,
				Duration:        5 * time.Second,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			if err := validateRunConfig(ctx, &cfg, nil); err != nil {
				t.Fatalf("validateRunConfig(balanced escaped placeholder): %v", err)
			}

			fakeSrv := bqfake.NewServer(t)
			fakeSrv.SetDiscardRows(false)
			res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			if hardErr != nil || softErr != nil {
				t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
			}
			if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
				t.Fatalf("checkSignalResultLossless: %v", lossErr)
			}
			rows := fakeSrv.Rows("otel_logs")
			if len(rows) != 4 {
				t.Fatalf("len(otel_logs) = %d, want 4", len(rows))
			}
			rawAttrs, _ := rows[0]["attributes"].(string)
			var attrs map[string]any
			if err := json.Unmarshal([]byte(rawAttrs), &attrs); err != nil {
				t.Fatalf("unmarshal row[0] attributes: %v (%s)", err, rawAttrs)
			}
			if got := attrs["sample.match_balanced"]; got != "prefix [REDACTED] suffix" {
				t.Fatalf("sample.match_balanced = %v, want %q", got, "prefix [REDACTED] suffix")
			}
			if got := attrs["sample.match_brace_class"]; got != "prefix [REDACTED] suffix" {
				t.Fatalf("sample.match_brace_class = %v, want %q", got, "prefix [REDACTED] suffix")
			}
			if got := attrs["sample.safe_balanced"]; got != "prefix REVIEW_FALLBACK suffix" {
				t.Fatalf("sample.safe_balanced = %v, want %q", got, "prefix REVIEW_FALLBACK suffix")
			}

			// Truncated variants must still fail closed in preflight without secret leak.
			for _, truncCase := range []struct {
				name string
				from string
				to   string
			}{
				{
					name: "truncated_nested_default",
					from: `'\Q${env:REVIEW_FALLBACK:-$${item}}\E'`,
					to:   `'\Q${env:REVIEW_FALLBACK:-$${item}\E'`,
				},
				{
					name: "truncated_with_literal_brace_class",
					from: `'\Q${env:LABEL:-$${item}\E[{]\Q}\E'`,
					to:   `'\Q${env:LABEL:-$${item}\E[{'`,
				},
			} {
				truncPath := filepath.Join(t.TempDir(), truncCase.name+".yaml")
				truncYAML := strings.ReplaceAll(balancedYAML, truncCase.from, truncCase.to)
				if wErr := os.WriteFile(truncPath, []byte(truncYAML), 0o600); wErr != nil {
					t.Fatalf("write truncated config: %v", wErr)
				}
				truncCfg := cfg
				truncCfg.CollectorConfig = truncPath
				if preErr := validateRunConfig(ctx, &truncCfg, nil); preErr == nil || !strings.Contains(preErr.Error(), "unclosed collector config reference") {
					t.Fatalf("validateRunConfig(%s) = %v, want unclosed collector config reference", truncCase.name, preErr)
				}
			}
		})

		for _, tc := range []struct {
			name     string
			yaml     string
			wantPass bool
			wantSubs []string
			secrets  []string
			env      map[string]string
		}{
			{
				name:     "UnusedSpacedBigQueryComponentIDWithMapPatternsRejectedParity",
				wantPass: false,
				wantSubs: []string{"exporters.bigquery/west.redaction.blocked_value_patterns", "expected YAML sequence of strings, got map"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "bigquery /west":
    redaction:
      enabled: true
      blocked_value_patterns:
        mode: strict
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ActiveNonCanonicalBigQueryExporterKeyRejectedParity",
				wantPass: false,
				wantSubs: []string{`"bigquery /west"`, `"bigquery/west"`},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  "bigquery /west":
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery /west"]
`,
			},
			{
				name:     "UnusedNonCanonicalValidBigQueryExporterKeyRejectedParity",
				wantPass: false,
				wantSubs: []string{`"bigquery /west"`, `"bigquery/west"`},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "bigquery /west":
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "UnusedDuplicateCanonicalBigQueryExportersRejectedParity",
				wantPass: false,
				wantSubs: []string{"duplicate exporters", `"bigquery/west"`},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
  "bigquery /west":
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "UnusedDuplicateCanonicalNonBigQueryExportersRejectedParity",
				wantPass: false,
				wantSubs: []string{"duplicate exporters", `"debug/a"`},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: {}
  "debug /a": {}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "UnusedNonCanonicalFileExporterWithPathRejectedParity",
				wantPass: false,
				wantSubs: []string{`"file /audit"`, `"file/audit"`},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "file /audit":
    path: /tmp/audit.json
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "UnusedNonCanonicalDebugAndActiveSpacedPipelineReferenceParity",
				wantPass: true,
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
  "debug /a": {}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery /west"]
`,
			},
			{
				name:     "CanonicalExportersWithActiveSpacedPipelineReferenceParity",
				wantPass: true,
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery /west"]
`,
			},
			{
				name:     "PipelineEnvExpandedBigQueryReferenceParity",
				wantPass: true,
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery /${env:TEST_PIPE_EXP_LANE}"]
`,
			},
			{
				name:     "PipelineEnvExpandedDefaultBigQueryReferenceParity",
				wantPass: true,
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery /${env:TEST_PIPE_EXP_UNSET_LANE:-west}"]
`,
			},
			{
				name:     "PipelineEnvSetWithLiteralDefaultNormalizedParity",
				wantPass: true,
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery/${env:TEST_PIPE_EXP_LANE:-east}"]
`,
			},
			{
				name:     "PipelineEnvSetUnusedDefaultDollarDollarRejectedParity",
				wantPass: false,
				wantSubs: []string{"resolving exporter", "unsupported '$' character"},
				secrets:  []string{"TEST_PIPE_EXP_LANE", "west", "$$"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery/${env:TEST_PIPE_EXP_LANE:-$$}"]
`,
			},
			{
				name:     "PipelineEnvUnsetDefaultDollarDollarRejectedParity",
				wantPass: false,
				wantSubs: []string{"resolving exporter", "unsupported '$' character"},
				secrets:  []string{"TEST_PIPE_EXP_UNSET_LANE", "$$"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery/${env:TEST_PIPE_EXP_UNSET_LANE:-$$}"]
`,
			},
			{
				name:     "PipelineEnvSetUnusedDefaultOpaqueDollarRejectedParity",
				wantPass: false,
				wantSubs: []string{"resolving exporter", "unsupported '$' character"},
				secrets:  []string{"TEST_PIPE_EXP_LANE", "west", "unused"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery/${env:TEST_PIPE_EXP_LANE:-$unused}"]
`,
			},
			{
				name:     "PipelineEnvUnsetDefaultOpaqueDollarRejectedParity",
				wantPass: false,
				wantSubs: []string{"resolving exporter", "unsupported '$' character"},
				secrets:  []string{"TEST_PIPE_EXP_UNSET_LANE", "unused"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery/${env:TEST_PIPE_EXP_UNSET_LANE:-$unused}"]
`,
			},
			{
				name:     "PipelineEnvSetEscapedBracesDefaultRejectedParity",
				wantPass: false,
				wantSubs: []string{"unsupported or invalid bigquery exporter"},
				secrets:  []string{"TEST_PIPE_EXP_LANE", "west", "SECRET_X"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery/${env:TEST_PIPE_EXP_LANE:-$${SECRET_X}}"]
`,
			},
			{
				name:     "PipelineEnvUnsetEscapedBracesDefaultRejectedParity",
				wantPass: false,
				wantSubs: []string{"unsupported or invalid bigquery exporter"},
				secrets:  []string{"TEST_PIPE_EXP_UNSET_LANE", "SECRET_X"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery/${env:TEST_PIPE_EXP_UNSET_LANE:-$${SECRET_X}}"]
`,
			},
			{
				name:     "PipelineEnvUnclosedRejectedParity",
				wantPass: false,
				wantSubs: []string{"resolving exporter", "unclosed ${...} reference"},
				secrets:  []string{"SECRET_UNCLOSED_PIPE"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery /${env:SECRET_UNCLOSED_PIPE"]
`,
			},
			{
				name:     "PipelineEnvStandaloneCoercedIntRejectedParity",
				wantPass: false,
				wantSubs: []string{"resolving exporter", "expected string, got number"},
				secrets:  []string{"987654", "TEST_PIPE_EXP_INT"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["${env:TEST_PIPE_EXP_INT}"]
`,
			},
			{
				name:     "UnusedNonCanonicalDebugNullBodyAcceptedParity",
				wantPass: true,
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
  "debug /audit": null
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/west]
`,
			},
			{
				name:     "UnusedNonCanonicalDebugBoolTrueRejectedParity",
				wantPass: false,
				wantSubs: []string{`"debug /audit"`, "YAML map or null", "boolean"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
  "debug /audit": true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/west]
`,
			},
			{
				name:     "UnusedNonCanonicalDebugEmptySliceRejectedParity",
				wantPass: false,
				wantSubs: []string{`"debug /audit"`, "YAML map or null", "sequence"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
  "debug /audit": []
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/west]
`,
			},
			{
				name:     "UnusedNonCanonicalDebugIntSliceRejectedParity",
				wantPass: false,
				wantSubs: []string{`"debug /audit"`, "YAML map or null", "sequence"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
  "debug /audit": [1, 2]
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/west]
`,
			},
			{
				name:     "PipelineEnvWholeListBigQueryAcceptedParity",
				wantPass: true,
				env:      map[string]string{"TEST_PIPE_EXP_LIST": `[bigquery/west]`},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: '${env:TEST_PIPE_EXP_LIST}'
`,
			},
			{
				name:     "PipelineEnvWholeListSpacedBigQueryAcceptedParity",
				wantPass: true,
				env:      map[string]string{"TEST_PIPE_EXP_LIST": `["bigquery /west"]`},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: '${env:TEST_PIPE_EXP_LIST}'
`,
			},
			{
				name:     "PipelineEnvWholeListUnsetRejectedParity",
				wantPass: false,
				wantSubs: []string{"got 0"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: '${env:TEST_PIPE_EXP_UNSET_LIST}'
`,
			},
			{
				name:     "PipelineEnvWholeListMapRejectedParity",
				wantPass: false,
				wantSubs: []string{"expected YAML sequence of strings"},
				env:      map[string]string{"TEST_PIPE_EXP_LIST": `{SECRET_K: SECRET_V}`},
				secrets:  []string{"SECRET_K", "SECRET_V"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: '${env:TEST_PIPE_EXP_LIST}'
`,
			},
			{
				name:     "ExporterBodyEnvMapAcceptedParity",
				wantPass: true,
				env:      map[string]string{"TEST_EXP_BODY": "{verbosity: basic}"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: '${env:TEST_EXP_BODY}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ExporterBodyEnvNullAcceptedParity",
				wantPass: true,
				env:      map[string]string{"TEST_EXP_BODY": "null"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: '${env:TEST_EXP_BODY}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ExporterBodyEnvUnsetAcceptedParity",
				wantPass: true,
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: '${env:TEST_EXP_BODY_UNSET}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ExporterBodyEnvBoolRejectedParity",
				wantPass: false,
				wantSubs: []string{"YAML map or null", "boolean"},
				env:      map[string]string{"TEST_EXP_BODY": "true"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: '${env:TEST_EXP_BODY}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ExporterBodyEnvSliceRejectedParity",
				wantPass: false,
				wantSubs: []string{"YAML map or null", "sequence"},
				env:      map[string]string{"TEST_EXP_BODY": "[SECRET_A, SECRET_B]"},
				secrets:  []string{"SECRET_A", "SECRET_B"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: '${env:TEST_EXP_BODY}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ExporterBodyEnvStringRejectedParity",
				wantPass: false,
				wantSubs: []string{"YAML map or null", "string"},
				env:      map[string]string{"TEST_EXP_BODY": "SECRET_PLAIN"},
				secrets:  []string{"SECRET_PLAIN"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: '${env:TEST_EXP_BODY}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "NonCanonicalDebugAcceptedParity",
				wantPass: true,
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "debug /audit": {}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "NonCanonicalCustomRejectedParity",
				wantPass: false,
				wantSubs: []string{"must use canonical component ID"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "custom /a": {}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "NonCanonicalKafkaRejectedParity",
				wantPass: false,
				wantSubs: []string{"must use canonical component ID"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "kafka /a": {}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ExporterBodyValidDoc1BOMTrailingCommentParity",
				wantPass: true,
				env:      map[string]string{"TEST_EXP_BODY": "verbosity: basic\n...\n\uFEFF# trailing comment"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: '${env:TEST_EXP_BODY}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "BlockedPatternsValidDoc1BOMTrailingCommentParity",
				wantPass: true,
				env:      map[string]string{"TEST_PAT_BOM": "secret_pat\n...\n\uFEFF# trailing comment"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: true
      blocked_value_patterns:
        - '${env:TEST_PAT_BOM}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "BlockedPatternsValidDoc1BOMTrailingBlankParity",
				wantPass: true,
				env:      map[string]string{"TEST_PAT_BOM": "---\n...\n\uFEFF   "},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: true
      blocked_value_patterns:
        - '${env:TEST_PAT_BOM}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ExporterBodyValidDoc1SpaceBOMTrailingCommentParity",
				wantPass: true,
				env:      map[string]string{"TEST_EXP_BODY_SPACE_BOM": "verbosity: basic\n...\n  \uFEFF# trailing comment"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: '${env:TEST_EXP_BODY_SPACE_BOM}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "BlockedPatternsValidDoc1RepeatedBOMTrailingCommentParity",
				wantPass: true,
				env:      map[string]string{"TEST_PAT_REPEATED_BOM": "secret_pat\n...\n\uFEFF\uFEFF# trailing comment"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: true
      blocked_value_patterns:
        - '${env:TEST_PAT_REPEATED_BOM}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "BlockedPatternsValidDoc1TabSpaceBOMTrailingBlankParity",
				wantPass: true,
				env:      map[string]string{"TEST_PAT_TAB_BOM": "---\n...\n\t \uFEFF  # comment\n  \uFEFF   "},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: true
      blocked_value_patterns:
        - '${env:TEST_PAT_TAB_BOM}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "LimitsBatchLabelsAndClusteringRedactionParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_LIM":     "-77",
					"PARITY_BMIN":    "-5",
					"PARITY_LBL":     "{PARITY_BAD_LBL_K: PARITY_BAD_LBL_V}",
					"PARITY_CLUST":   "[pc1, pc2, pc3, pc4, pc5]",
					"PARITY_LOG_EL2": "PARITY_LOG_SEC",
				},
				wantSubs: []string{
					"limits.max_attribute_count must be positive, got [REDACTED]",
					"min_size value must be greater than or equal to 0",
					"labels key [REDACTED]",
					"traces.clustering supports at most 4 columns, got 5 ([REDACTED])",
					"logs.clustering supports at most 4 columns, got 5 ([timestamp [REDACTED] trace_id span_id severity_text])",
				},
				secrets: []string{
					"-77", "found -5",
					"PARITY_BAD_LBL_K", "PARITY_BAD_LBL_V",
					"pc1", "pc2", "pc3", "pc4", "pc5",
					"PARITY_LOG_SEC",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    limits:
      max_attribute_count: '${env:PARITY_LIM}'
    sending_queue:
      batch:
        min_size: '${env:PARITY_BMIN}'
    labels: '${env:PARITY_LBL}'
    traces:
      clustering: '${env:PARITY_CLUST}'
    logs:
      clustering: ["timestamp", '${env:PARITY_LOG_EL2}', "trace_id", "span_id", "severity_text"]
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "SendingQueueEnabledMapAndIntDecodeParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_SQ_MAP":  "{sec_parity_k: sec_parity_v}",
					"PARITY_BEN_INT": "987654",
				},
				wantSubs: []string{
					"got '[REDACTED]' value expected 'true' or 'false'",
				},
				secrets: []string{
					"sec_parity_k", "sec_parity_v", "987654",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:PARITY_SQ_MAP}'
      batch:
        enabled: '${env:PARITY_BEN_INT}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "LimitsFloatAndFlushTimeoutNsRedactionParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_LIM_FLT": "-98.765",
					"PARITY_FT_NEG":  "-10ms",
				},
				wantSubs: []string{
					"limits.max_attribute_count must be positive, got [REDACTED]",
					"flush_timeout value must be greater than 0",
				},
				secrets: []string{
					"-98", "-98.765", "-10000000", "-10ms",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    limits:
      max_attribute_count: '${env:PARITY_LIM_FLT}'
    sending_queue:
      batch:
        flush_timeout: '${env:PARITY_FT_NEG}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "RawNestedMapAndIntKeyedSliceDecodeParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_SQ_RAW_MAP":   "sec_parity_deep_v",
					"PARITY_SQ_INT_SLICE": "sec_parity_42",
					"PARITY_SQ_OUTER_INT": "{outer: {42: sec_o42, 7: sec_o7}}",
				},
				wantSubs: []string{
					"got '[REDACTED]' value expected 'true' or 'false'",
				},
				secrets: []string{
					"sec_parity_deep_v", "sec_parity_42", "sec_o42", "sec_o7",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        top_k:
          sub_k: '${env:PARITY_SQ_RAW_MAP}'
      batch:
        enabled: '${env:PARITY_SQ_OUTER_INT}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "SliceOfIntKeyedMapEnvExpansionParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_IN_INT_SLICE": "sec_slice_42",
				},
				wantSubs: []string{
					"got '[REDACTED]' value expected 'true' or 'false'",
				},
				secrets: []string{
					"sec_slice_42", "PARITY_IN_INT_SLICE",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        - 42: '${env:PARITY_IN_INT_SLICE}'
          7: lit7
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "TimeTimeNilParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_SQ_TS": "2026-11-23T15:04:05Z",
				},
				wantSubs: []string{
					"got '[REDACTED]' value expected 'true' or 'false'",
				},
				secrets: []string{
					"2026-11-23", "15:04:05",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:PARITY_SQ_TS}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "CollidingKeyRejectionParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_SQ_COLLIDE": "{1: sec_parity_int1, 1.0: sec_parity_flt1}",
				},
				wantSubs: []string{
					"ambiguous duplicate map keys",
				},
				secrets: []string{
					"sec_parity_int1", "sec_parity_flt1",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        enabled: '${env:PARITY_SQ_COLLIDE}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "NanCollidingKeysRejectionParity",
				wantPass: false,
				wantSubs: []string{
					"ambiguous duplicate map keys",
				},
				secrets: []string{
					"sec_nan_1", "sec_nan_2",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        .nan: sec_nan_1
        .NaN: sec_nan_2
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "MultilineScalarSendingQueueParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_MULTILINE_SQ": "sec_ml_line1\nsec_ml_line2",
				},
				wantSubs: []string{
					"got '[REDACTED]' value expected 'true' or 'false'",
				},
				secrets: []string{
					"sec_ml_line1", "sec_ml_line2",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:PARITY_MULTILINE_SQ}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "MultilineMapSendingQueueParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_MULTILINE_MAP_VAL": "sec_ml_map1\nsec_ml_map2",
				},
				wantSubs: []string{
					"got '[REDACTED]' value expected 'true' or 'false'",
				},
				secrets: []string{
					"sec_ml_map1", "sec_ml_map2",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        1: '${env:PARITY_MULTILINE_MAP_VAL}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "InactiveEnvFileExporterEmptyRejectedParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_FILE_EXP": "{}",
				},
				wantSubs: []string{
					"path must be non-empty",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused: '${env:PARITY_FILE_EXP}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "InactiveEnvFileExporterValidAcceptedParity",
				wantPass: true,
				env: map[string]string{
					"PARITY_FILE_EXP": "{path: /tmp/otelcol-parity.json, format: json, compression: zstd}",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused: '${env:PARITY_FILE_EXP}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "InactiveEnvDebugExporterBadVerbosityRejectedParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_DBG_EXP": "{verbosity: sec_bad_verb}",
				},
				wantSubs: []string{
					"unknown metrics level [REDACTED]",
				},
				secrets: []string{
					"sec_bad_verb",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/unused: '${env:PARITY_DBG_EXP}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ActiveBigQueryExporterFromEnvAcceptedParity",
				wantPass: true,
				env: map[string]string{
					"PARITY_ACTIVE_BQ": "{project: bench-project, dataset: otel_bench, location: US, logs: {table: custom_env_logs}, write: {compression: gzip}}",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery: '${env:PARITY_ACTIVE_BQ}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ActiveBigQueryExporterFromEnvInvalidWriteRejectedParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_ACTIVE_BQ": "{project: bench-project, dataset: otel_bench, location: US, write: {compression: sec_bad_codec}}",
				},
				wantSubs: []string{
					`write.compression must be empty or "gzip"`,
				},
				secrets: []string{
					"sec_bad_codec",
				},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery: '${env:PARITY_ACTIVE_BQ}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ActiveEnvBQBadRedactionBoolParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_ACTIVE_BQ_RED": "{project: bench-project, dataset: otel_bench, location: US, redaction: {enabled: sec_red_bool}}",
				},
				wantSubs: []string{"redaction.enabled boolean: invalid syntax"},
				secrets:  []string{"sec_red_bool"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery: '${env:PARITY_ACTIVE_BQ_RED}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "ActiveEnvBQDelimiterKeyParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_ACTIVE_BQ_DELIM": "{project: bench-project, dataset: otel_bench, location: US, sec_bq_delim::k: 1}",
				},
				wantSubs: []string{`unsupported confmap path delimiter "::"`},
				secrets:  []string{"sec_bq_delim", "::k"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery: '${env:PARITY_ACTIVE_BQ_DELIM}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "InactiveEnvFileDelimiterKeyParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_FILE_DELIM": "{path: /tmp/a.json, sec_file_delim::k: 1}",
				},
				wantSubs: []string{`unsupported confmap path delimiter "::"`},
				secrets:  []string{"sec_file_delim", "::k"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused: '${env:PARITY_FILE_DELIM}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "MultilineDurationFlushTimeoutParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_DUR": "line1_sec\nline2_sec",
				},
				wantSubs: []string{"redacted interpolated value"},
				secrets:  []string{"line1_sec", "line2_sec"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: true
      batch:
        flush_timeout: '${env:PARITY_DUR}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "MultilineFileFlushIntervalParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_DUR": "line1_sec\nline2_sec",
				},
				wantSubs: []string{"redacted interpolated value"},
				secrets:  []string{"line1_sec", "line2_sec"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused:
    path: /tmp/a.json
    flush_interval: '${env:PARITY_DUR}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "DurationEscapedQuoteSpacedTimeoutParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_DUR_ESC": `bad"SECRET_TAIL SECRET_END`,
				},
				wantSubs: []string{"redacted interpolated value"},
				secrets:  []string{"bad", "SECRET_TAIL", "SECRET_END"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    timeout: '${env:PARITY_DUR_ESC}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "DurationEscapedBackslashQuoteTimeoutParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_DUR_ESC": `bad\"SECRET_TAIL SECRET_END`,
				},
				wantSubs: []string{"redacted interpolated value"},
				secrets:  []string{"bad", "SECRET_TAIL", "SECRET_END"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    timeout: '${env:PARITY_DUR_ESC}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "DurationDoubleBackslashQuoteTimeoutParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_DUR_ESC": `bad\\"SECRET_TAIL SECRET_END`,
				},
				wantSubs: []string{"redacted interpolated value"},
				secrets:  []string{"bad", "SECRET_TAIL", "SECRET_END"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    timeout: '${env:PARITY_DUR_ESC}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "DurationMultilineEscapedQuoteFlushTimeoutParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_DUR_ESC": "line1_sec\"tail\nline2_sec",
				},
				wantSubs: []string{"redacted interpolated value"},
				secrets:  []string{"line1_sec", "tail", "line2_sec"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: true
      batch:
        flush_timeout: '${env:PARITY_DUR_ESC}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "DurationEscapedQuoteRetryInitialIntervalParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_DUR_ESC": "line1_sec\"tail\nline2_sec",
				},
				wantSubs: []string{"redacted interpolated value"},
				secrets:  []string{"line1_sec", "tail", "line2_sec"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    retry_on_failure:
      enabled: true
      initial_interval: '${env:PARITY_DUR_ESC}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "InactiveFileFlushIntervalEscapedQuoteParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_DUR_ESC": "line1_sec\"tail\nline2_sec",
				},
				wantSubs: []string{"redacted interpolated value"},
				secrets:  []string{"line1_sec", "tail", "line2_sec"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused:
    path: /tmp/a.json
    flush_interval: '${env:PARITY_DUR_ESC}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "InactiveDebugFlushTimeoutEscapedQuoteParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_DUR_ESC": "line1_sec\"tail\nline2_sec",
				},
				wantSubs: []string{"redacted interpolated value"},
				secrets:  []string{"line1_sec", "tail", "line2_sec"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/unused:
    sending_queue:
      enabled: true
      batch:
        flush_timeout: '${env:PARITY_DUR_ESC}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "LiteralDurationWithQuoteNotRedactedParity",
				wantPass: false,
				wantSubs: []string{`time: invalid duration "literal_bad\"KEEP`},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    timeout: 'literal_bad"KEEP end'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "MaxStalenessTracesUnknownUnitParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_STALE": "10secret_unit",
				},
				wantSubs: []string{"time: unknown unit [REDACTED] in duration [REDACTED]"},
				secrets:  []string{"10secret_unit", "secret_unit"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      max_staleness: '${env:PARITY_STALE}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "MaxStalenessTracesUnknownUnitQuoteParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_STALE": `10bad"SECRET_TAIL`,
				},
				wantSubs: []string{"time: unknown unit [REDACTED] in duration [REDACTED]"},
				secrets:  []string{"10bad", "SECRET_TAIL"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      max_staleness: '${env:PARITY_STALE}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "MaxStalenessTracesUnknownUnitEscapedQuoteParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_STALE": `10bad\"SECRET_TAIL`,
				},
				wantSubs: []string{"time: unknown unit [REDACTED] in duration [REDACTED]"},
				secrets:  []string{"10bad", "SECRET_TAIL"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      max_staleness: '${env:PARITY_STALE}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "MaxStalenessTracesUnknownUnitMultilineParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_STALE": "10sec_u1\nsec_u2",
				},
				wantSubs: []string{"time: unknown unit [REDACTED] in duration [REDACTED]"},
				secrets:  []string{"10sec_u1", "sec_u", "sec_u2"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      max_staleness: '${env:PARITY_STALE}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "MaxStalenessQuarantineUnknownUnitParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_STALE": `10bad"SECRET_Q`,
				},
				wantSubs: []string{"time: unknown unit [REDACTED] in duration [REDACTED]"},
				secrets:  []string{"10bad", "SECRET_Q"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    quarantine:
      max_staleness: '${env:PARITY_STALE}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "MaxStalenessLiteralUnknownUnitPreservedParity",
				wantPass: false,
				wantSubs: []string{`time: unknown unit "literal_unit" in duration "10literal_unit"`},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      max_staleness: "10literal_unit"
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "TimeoutUnknownUnitParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_STALE": "10secret_unit",
				},
				wantSubs: []string{"time: unknown unit"},
				secrets:  []string{"10secret_unit", "secret_unit"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    timeout: '${env:PARITY_STALE}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "SpoofedDurationIn5ElemClusteringParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_CLUST": `x time: unknown unit "a" in duration "10a" SECRET_AFTER`,
				},
				wantSubs: []string{"[REDACTED]"},
				secrets:  []string{"SECRET_AFTER", "time: unknown unit", `in duration "10a"`},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      clustering: [span_id, trace_id, service_name, status_code, '${env:PARITY_CLUST}']
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "SpoofedGotExpectedInQuarantineTableParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_QTBL": `x for 'table': got 'a' value expected SECRET_QTBL`,
				},
				wantSubs: []string{"quarantine.table [REDACTED]"},
				secrets:  []string{"SECRET_QTBL", "got 'a'"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    quarantine:
      table: '${env:PARITY_QTBL}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "SpoofedGotExpectedInKMSKeyNameParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_KMS": `x for 'kms_key_name': got 'a' value expected SECRET_KMS`,
				},
				wantSubs: []string{"kms_key_name [REDACTED]"},
				secrets:  []string{"SECRET_KMS", "got 'a'"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    kms_key_name: '${env:PARITY_KMS}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "SpoofedGotExpectedInLabelsParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_LBL": `x for 'envk': got 'a' value expected SECRET_LBL`,
				},
				wantSubs: []string{`labels["envk"] value [REDACTED]`},
				secrets:  []string{"SECRET_LBL", "got 'a'"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    labels:
      envk: '${env:PARITY_LBL}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "SpoofedGotExpectedInLogsInsertIDParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_IID": `x for 'insert_id_attribute': got 'a' value expected secret_iid`,
				},
				wantSubs: []string{"logs.insert_id_attribute [REDACTED]"},
				secrets:  []string{"secret_iid", "got 'a'"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: true
      blocked_keys: ['${env:PARITY_IID}']
    logs:
      insert_id_attribute: '${env:PARITY_IID}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "LiteralQuarantineSpoofedGotExpectedPreservedParity",
				wantPass: false,
				wantSubs: []string{`quarantine.table "x for 'table': got 'a' value expected KEEP_LITERAL"`},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    quarantine:
      table: "x for 'table': got 'a' value expected KEEP_LITERAL"
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "SpoofedBoundaryColonAndTopSectionSendingQueueParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_SPOOF": "line1_sec' value expected 'bogus\nlocation: SECRET_AFTER_TOPSEC",
				},
				wantSubs: []string{"[REDACTED]"},
				secrets:  []string{"line1_sec", "bogus", "location: ", "SECRET_AFTER_TOPSEC"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:PARITY_SPOOF}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "FileFlushIntervalZeroAcceptedParity",
				wantPass: true,
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused:
    path: /tmp/a.json
    flush_interval: 0s
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "FileRotationNegativeRejectedParity",
				wantPass: false,
				wantSubs: []string{"rotation max_megabytes, max_days and max_backups must not be negative"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused:
    path: /tmp/a.json
    rotation:
      max_backups: -1
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "FileDirPermInvalidBitsRejectedParity",
				wantPass: false,
				wantSubs: []string{"directory_permissions contain invalid bits for file access"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused:
    path: /tmp/a.json
    create_directory: true
    directory_permissions: "7777"
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "FileGroupByLeadingStarRejectedParity",
				wantPass: false,
				wantSubs: []string{"path must not start with * when group_by is enabled"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused:
    path: "*.json"
    group_by:
      enabled: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "FileEncodingBadSyntaxScrubbedParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_BAD_ENC": "bad sec",
				},
				wantSubs: []string{"[REDACTED]"},
				secrets:  []string{"bad sec"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused:
    path: /tmp/a.json
    encoding: '${env:PARITY_BAD_ENC}'
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "FileEncodingValidIDSyntaxAcceptedParity",
				wantPass: true,
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused:
    path: /tmp/a.json
    encoding: "bad/sec_enc_id"
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "DebugEmptyOutputPathsFalseRejectedParity",
				wantPass: false,
				wantSubs: []string{"output_paths must not be empty when use_internal_logger is false"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/unused:
    use_internal_logger: false
    output_paths: []
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			},
			{
				name:     "PipelineEscapedDollarLiteralParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_LIT_EXP": "SHOULD_NOT_EXPAND",
				},
				wantSubs: []string{"${env:PARITY_LIT_EXP}"},
				secrets:  []string{"SHOULD_NOT_EXPAND"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery/$${env:PARITY_LIT_EXP}"]
`,
			},
			{
				name:     "PipelineOddDollarInterpolatedParity",
				wantPass: false,
				env: map[string]string{
					"PARITY_ODD_EXP": "SECRET_ODD_VAL",
				},
				wantSubs: []string{"unsupported or invalid bigquery exporter"},
				secrets:  []string{"PARITY_ODD_EXP", "SECRET_ODD_VAL"},
				yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery/$$${env:PARITY_ODD_EXP}"]
`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("TEST_PIPE_EXP_LANE", "west")
				t.Setenv("TEST_PIPE_EXP_UNSET_LANE", "")
				_ = os.Unsetenv("TEST_PIPE_EXP_UNSET_LANE")
				t.Setenv("TEST_PIPE_EXP_UNSET_LIST", "")
				_ = os.Unsetenv("TEST_PIPE_EXP_UNSET_LIST")
				t.Setenv("TEST_PIPE_EXP_INT", "987654")
				t.Setenv("TEST_EXP_BODY_UNSET", "")
				_ = os.Unsetenv("TEST_EXP_BODY_UNSET")
				for k, v := range tc.env {
					t.Setenv(k, v)
				}
				cfgPath := filepath.Join(t.TempDir(), tc.name+".yaml")
				if wErr := os.WriteFile(cfgPath, []byte(tc.yaml), 0o600); wErr != nil {
					t.Fatalf("write config: %v", wErr)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()

				validateCmd := exec.CommandContext(ctx, collectorBin, "validate", "--config="+cfgPath)
				out, vErr := validateCmd.CombinedOutput()
				if tc.wantPass && vErr != nil {
					t.Fatalf("otelcol-bq validate failed (%v):\n%s", vErr, out)
				}
				if !tc.wantPass && vErr == nil {
					t.Fatalf("otelcol-bq validate succeeded unexpectedly:\n%s", out)
				}

				cfg := RunnerConfig{
					Mode:            ModeCollector,
					CollectorBin:    collectorBin,
					CollectorConfig: cfgPath,
					Signals:         []string{"logs"},
					WorkloadProfile: WorkloadProfileAccessLogs,
					Workers:         1,
					BatchSize:       2,
					maxBatches:      1,
					Duration:        5 * time.Second,
				}
				if err := cfg.Normalize(); err != nil {
					t.Fatalf("Normalize: %v", err)
				}
				preErr := validateRunConfig(ctx, &cfg, nil)
				if tc.wantPass {
					if preErr != nil {
						t.Fatalf("validateRunConfig = %v, want nil", preErr)
					}
					return
				}
				if preErr == nil {
					t.Fatalf("validateRunConfig succeeded unexpectedly, want %v", tc.wantSubs)
				}
				for _, sub := range tc.wantSubs {
					if !strings.Contains(preErr.Error(), sub) {
						t.Fatalf("validateRunConfig = %q, want %q", preErr.Error(), sub)
					}
				}
				for _, secret := range tc.secrets {
					if strings.Contains(preErr.Error(), secret) {
						t.Fatalf("validateRunConfig leaked %q: %q", secret, preErr.Error())
					}
				}
			})
		}

		t.Run("RealCollectorStartupFailureRedactsInterpolatedExporterID", func(t *testing.T) {
			for _, form := range []struct {
				name     string
				pipeExpr string
				routes   []string
				setEnv   func(t *testing.T, route string)
			}{
				{
					name:     "element_env",
					pipeExpr: `["bigquery/${env:REAL_STARTUP_ROUTE}"]`,
					routes:   []string{"route-east", "route-west", `route"q`, `route\b`},
					setEnv: func(t *testing.T, route string) {
						t.Helper()
						t.Setenv("REAL_STARTUP_ROUTE", route)
					},
				},
				{
					name:     "whole_list_env",
					pipeExpr: `'${env:REAL_STARTUP_EXPORTERS}'`,
					routes:   []string{"route-east", "route-west", `route"q`, `route\b`, ""},
					setEnv: func(t *testing.T, route string) {
						t.Helper()
						id := "bigquery"
						if route != "" {
							id = "bigquery/" + route
						}
						t.Setenv("REAL_STARTUP_EXPORTERS", "["+strconv.Quote(id)+"]")
					},
				},
			} {
				t.Run(form.name, func(t *testing.T) {
					yml := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        auth:
          authenticator: missingauth
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  bigquery/route-east:
    project: bench-project
    dataset: otel_bench
    location: US
  bigquery/route-west:
    project: bench-project
    dataset: otel_bench
    location: US
  'bigquery/route"q':
    project: bench-project
    dataset: otel_bench
    location: US
  'bigquery/route\b':
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: %s
`, form.pipeExpr)
					cfgPath := filepath.Join(t.TempDir(), "real-startup-fail.yaml")
					if wErr := os.WriteFile(cfgPath, []byte(yml), 0o600); wErr != nil {
						t.Fatalf("write config: %v", wErr)
					}
					for _, route := range form.routes {
						form.setEnv(t, route)
						c := RunnerConfig{
							Mode:            ModeCollector,
							CollectorBin:    collectorBin,
							CollectorConfig: cfgPath,
							Signals:         []string{"logs"},
							Workers:         1,
							BatchSize:       2,
							maxBatches:      1,
							Duration:        5 * time.Second,
						}
						if err := c.Normalize(); err != nil {
							t.Fatalf("Normalize(%s): %v", route, err)
						}
						ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
						fakeSrv := bqfake.NewServer(t)
						_, _, hardErr := runCollectorSingleSignalWithFake(ctx, c, "logs", fakeSrv)
						cancel()
						if hardErr == nil {
							t.Fatalf("route=%s succeeded unexpectedly, want startup error", route)
						}
						msg := hardErr.Error()
						if !strings.Contains(msg, `"otelcol.component.id": "<interpolated-exporter>"`) {
							t.Fatalf("route=%q err = %q, want redacted otelcol.component.id", route, msg)
						}
						for _, leaked := range []string{
							"bigquery/route-east", "bigquery/route-west",
							`bigquery/route"q`, `bigquery/route\"q`,
							`bigquery/route\b`, `bigquery/route\\b`,
							"route-east", "route-west", `route"q`, `route\"q`, `route\b`, `route\\b`,
						} {
							if strings.Contains(msg, leaked) {
								t.Fatalf("route=%q leaked %q in %q", route, leaked, msg)
							}
						}
					}
				})
			}
		})
	})
}

func TestCollectorIssue156DiagnosticAndPreflightHardening(t *testing.T) {
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
		dryRun:      true,
	}
	baseCfg := func(tb *testing.T, cfgPath string) RunnerConfig {
		tb.Helper()
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    os.Args[0],
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			WorkloadProfile: WorkloadProfileAccessLogs,
			Workers:         1,
			BatchSize:       2,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			tb.Fatalf("Normalize: %v", err)
		}
		return cfg
	}

	t.Run("colliding_yaml_keys_200_run_determinism_and_no_silent_collapse", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			yml     string
			env     map[string]string
			secrets []string
		}{
			{
				name: "raw_mixed_interpolated_and_literal_1_and_1f",
				yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        1: '${env:SECRET_DATA}'
        1.0: literal_1f_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env:     map[string]string{"SECRET_DATA": "sec_data_1"},
				secrets: []string{"sec_data_1", "literal_1f_val"},
			},
			{
				name: "raw_literal_1_and_1f",
				yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        1: lit_a
        1.0: lit_b
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				secrets: []string{"lit_a", "lit_b"},
			},
			{
				name: "raw_nan_and_NaN",
				yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        .nan: '${env:SECRET_NAN1}'
        .NaN: '${env:SECRET_NAN2}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env:     map[string]string{"SECRET_NAN1": "sec_nan_a", "SECRET_NAN2": "sec_nan_b"},
				secrets: []string{"sec_nan_a", "sec_nan_b"},
			},
			{
				name: "env_nan_and_NaN",
				yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:ENV_NAN_MAP}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env:     map[string]string{"ENV_NAN_MAP": "{.nan: sec_env_n1, .NaN: sec_env_n2}"},
				secrets: []string{"sec_env_n1", "sec_env_n2"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for k, v := range tc.env {
					t.Setenv(k, v)
				}
				p := filepath.Join(t.TempDir(), tc.name+".yaml")
				if wErr := os.WriteFile(p, []byte(tc.yml), 0o600); wErr != nil {
					t.Fatalf("write config: %v", wErr)
				}
				cfg := baseCfg(t, p)
				var firstRW, firstPre string
				for iter := range 200 {
					_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(tc.yml), cfg, "logs", ep)
					preErr := validateRunConfig(t.Context(), &cfg, nil)
					if rwErr == nil || preErr == nil {
						t.Fatalf("iter %d: expected rejection, got rwErr=%v preErr=%v", iter, rwErr, preErr)
					}
					if iter == 0 {
						firstRW = rwErr.Error()
						firstPre = preErr.Error()
					} else if rwErr.Error() != firstRW || preErr.Error() != firstPre {
						t.Fatalf("iter %d: non-deterministic output:\nfirstRW=%q\ngotRW=%q\nfirstPre=%q\ngotPre=%q", iter, firstRW, rwErr.Error(), firstPre, preErr.Error())
					}
					for _, errStr := range []string{firstRW, firstPre} {
						if !strings.Contains(errStr, "ambiguous duplicate map keys") {
							t.Fatalf("iter %d: error = %q, want ambiguous duplicate map keys", iter, errStr)
						}
						for _, sec := range tc.secrets {
							if strings.Contains(errStr, sec) {
								t.Fatalf("iter %d: leaked %q in %q", iter, sec, errStr)
							}
						}
					}
				}
			})
		}

		t.Run("normalization_helpers_never_silently_collapse", func(t *testing.T) {
			colliding := map[any]any{
				int(1):       "${env:DATA}",
				float64(1.0): "literal_sibling",
			}
			if m, ok := normalizeMapStringAny(colliding); ok || m != nil {
				t.Fatalf("normalizeMapStringAny(colliding) = (%v, %v), want (nil, false)", m, ok)
			}
			if norm, err := normalizeNestedMapsToStringKeys(colliding); err == nil {
				t.Fatalf("normalizeNestedMapsToStringKeys(colliding) = (%v, nil), want error", norm)
			}
			rawMixed := map[string]any{
				"sending_queue": map[string]any{
					"enabled": colliding,
				},
			}
			resMixed := map[string]any{
				"sending_queue": map[string]any{
					"enabled": map[any]any{
						int(1):       "secret_env_v",
						float64(1.0): "literal_sibling",
					},
				},
			}
			for iter := range 200 {
				var msg string
				if iter%2 == 0 {
					msg = "'sending_queue' unexpected type map[interface {}]interface {} for 'enabled': got 'map[1:secret_env_v 1:literal_sibling]' value expected 'true' or 'false'\nsending_queue.enabled invalid \"secret_env_v\" and \"literal_sibling\""
				} else {
					msg = "'sending_queue' unexpected type map[interface {}]interface {} for 'enabled': got 'map[1:literal_sibling 1:secret_env_v]' value expected 'true' or 'false'\nsending_queue.enabled invalid \"literal_sibling\" and \"secret_env_v\""
				}
				scrubbed := scrubInterpolatedError(rawMixed, resMixed, errors.New(msg)).Error()
				for _, sec := range []string{"secret_env_v", "literal_sibling"} {
					if strings.Contains(scrubbed, sec) {
						t.Fatalf("iter %d: scrubInterpolatedError leaked %q in %q", iter, sec, scrubbed)
					}
				}
			}
		})
	})

	t.Run("multiline_operands_scrubbed_with_section_scope", func(t *testing.T) {
		rawNode := map[string]any{
			"sending_queue": map[string]any{
				"enabled": "${env:MULTILINE}",
				"batch": map[string]any{
					"enabled": map[any]any{1: "${env:MULTILINE_MAP}"},
				},
			},
			"write": map[string]any{
				"compression": "literal_write_keep\nline2",
			},
		}
		resNode := map[string]any{
			"sending_queue": map[string]any{
				"enabled": "sec_ml_1\nsec_ml_2",
				"batch": map[string]any{
					"enabled": map[string]any{"1": "sec_map_1\nsec_map_2"},
				},
			},
			"write": map[string]any{
				"compression": "literal_write_keep\nline2",
			},
		}
		rawErr := errors.New(
			"'sending_queue' unexpected type string for 'enabled': got 'sec_ml_1\nsec_ml_2' value expected 'true' or 'false'\n" +
				"'sending_queue' unexpected type int for 'queue_size': got 'lit_qs_keep' value expected 'int'\n" +
				"'sending_queue' decoding failed due to the following error(s):\n" +
				"'batch' unexpected type map[string]interface {} for 'enabled': got 'map[1:sec_map_1\nsec_map_2]' value expected 'true' or 'false'\n" +
				"'write' unexpected value for 'compression': got 'literal_write_keep\nline2' value expected 'gzip'",
		)
		scrubbed := scrubInterpolatedError(rawNode, resNode, rawErr).Error()
		for _, sec := range []string{"sec_ml_1", "sec_ml_2", "sec_map_1", "sec_map_2"} {
			if strings.Contains(scrubbed, sec) {
				t.Fatalf("multiline scrub leaked %q in %q", sec, scrubbed)
			}
		}
		for _, keep := range []string{"lit_qs_keep", "literal_write_keep\nline2"} {
			if !strings.Contains(scrubbed, keep) {
				t.Fatalf("multiline scrub over-redacted literal %q in %q", keep, scrubbed)
			}
		}

		// Crafted env value containing "' value expected " across lines and unclosed boundary fail closed.
		crafted := scrubInterpolatedError(
			map[string]any{"sending_queue": map[string]any{"enabled": "${env:ML}"}},
			map[string]any{"sending_queue": map[string]any{"enabled": "a' value expected 'b\nsec_crafted_2"}},
			errors.New("'sending_queue' unexpected type string for 'enabled': got 'a' value expected 'b\nsec_crafted_2' value expected 'true' or 'false'"),
		).Error()
		if strings.Contains(crafted, "sec_crafted_2") || !strings.Contains(crafted, "got '[REDACTED]' value expected 'true' or 'false'") {
			t.Fatalf("crafted multiline got-expected = %q", crafted)
		}

		unclosed := scrubInterpolatedError(
			map[string]any{"sending_queue": map[string]any{"enabled": "${env:ML}"}},
			map[string]any{"sending_queue": map[string]any{"enabled": "sec_unclosed_1\nsec_unclosed_2"}},
			errors.New("'sending_queue' unexpected type string for 'enabled': got 'sec_unclosed_1\nsec_unclosed_2"),
		).Error()
		if strings.Contains(unclosed, "sec_unclosed_1") || strings.Contains(unclosed, "sec_unclosed_2") {
			t.Fatalf("unclosed multiline leaked secret in %q", unclosed)
		}
	})

	t.Run("strict_post_doc_end_waiver_in_validateSingleDocEnvYAML", func(t *testing.T) {
		for _, acceptVal := range []string{
			"secret_pat\n...\n\uFEFF# trailing comment",
			"secret_pat\n...\n  \uFEFF   ",
			"secret_pat\n...\t  # tab comment\n\uFEFF  # another",
			"---\nproject: bench-project\ndataset: otel_bench\n...\n",
			"%YAML 1.2\n---\nproject: bench-project\n...\n# c",
			"---\n...\n# empty doc closed by ...",
		} {
			if err := validateSingleDocEnvYAML(acceptVal); err != nil {
				t.Fatalf("validateSingleDocEnvYAML(%q) = %v, want nil", acceptVal, err)
			}
		}
		for _, rejectVal := range []string{
			"[first]\n... [second]",
			"secret_pat\n...\n[second]",
			"secret_pat\n...\n---\nother",
			"secret_pat\n...\n\uFEFF[second]",
			"{project: bench-project, dataset: otel_bench, location: US}\nredaction:\n  enabled: true\n...",
			"{project: bench-project, dataset: otel_bench, location: US}\nredaction: {enabled: false}\n...",
			"{project: bench-project, dataset: otel_bench, location: US}\nredaction: {enabled: [malformed}\n...",
			"{project: bench-project}\n# c\nredaction:\n  enabled: true\n...\n# trailing",
		} {
			err := validateSingleDocEnvYAML(rejectVal)
			if err == nil || !strings.Contains(err.Error(), "multi-document YAML") {
				t.Fatalf("validateSingleDocEnvYAML(%q) = %v, want multi-document YAML error", rejectVal, err)
			}
			for _, sec := range []string{"secret_pat", "first", "second"} {
				if strings.Contains(err.Error(), sec) {
					t.Fatalf("validateSingleDocEnvYAML(%q) leaked %q in %q", rejectVal, sec, err.Error())
				}
			}
		}
	})

	t.Run("unescaped_interpolation_syntax_preserves_bare_dollar_literals", func(t *testing.T) {
		if hasUnescapedConfmapInterpolation("invoice$usd") || hasUnescapedConfmapInterpolation("$${env:LIT}") {
			t.Fatal("hasUnescapedConfmapInterpolation falsely flagged literal/escaped expression")
		}
		if !hasUnescapedConfmapInterpolation("$$${env:VAR}") || !hasUnescapedConfmapInterpolation("${env:UNCLOSED") {
			t.Fatal("hasUnescapedConfmapInterpolation missed odd/unclosed ${")
		}

		// Bare $ in logs.table preserves 'invoice$usd'.
		tblYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: 'invoice$usd'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		tblPath := filepath.Join(t.TempDir(), "invoice-table.yaml")
		if err := os.WriteFile(tblPath, []byte(tblYAML), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(tblYAML), baseCfg(t, tblPath), "logs", ep)
		if rwErr == nil || !strings.Contains(rwErr.Error(), "invoice$usd") {
			t.Fatalf("logs.table='invoice$usd' err = %v, want 'invoice$usd' preserved", rwErr)
		}

		// Bare $ in write.compression preserves "bad$codec".
		compYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      compression: 'bad$codec'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		compPath := filepath.Join(t.TempDir(), "bad-codec.yaml")
		if err := os.WriteFile(compPath, []byte(compYAML), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		preErr := validateRunConfig(t.Context(), func() *RunnerConfig { c := baseCfg(t, compPath); return &c }(), nil)
		if preErr == nil || !strings.Contains(preErr.Error(), "bad$codec") {
			t.Fatalf("write.compression='bad$codec' err = %v, want 'bad$codec' preserved", preErr)
		}

		// Odd triple-dollar $$${env:SEC_TBL} MUST still suppress the resolved value.
		t.Setenv("SEC_TBL", "sec-bad-tbl!")
		oddYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: '$$${env:SEC_TBL}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		oddPath := filepath.Join(t.TempDir(), "odd-dollar.yaml")
		if err := os.WriteFile(oddPath, []byte(oddYAML), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		_, _, oddErr := rewriteCollectorLoopbackConfig([]byte(oddYAML), baseCfg(t, oddPath), "logs", ep)
		if oddErr == nil || strings.Contains(oddErr.Error(), "sec-bad-tbl!") {
			t.Fatalf("odd dollar interpolation err = %v, want rejection without sec-bad-tbl!", oddErr)
		}
	})

	t.Run("active_bigquery_exporter_body_from_env_and_bundled_file_debug_validation", func(t *testing.T) {
		t.Setenv("BQ_BODY_OK", "{logs: {table: custom_env_logs}, write: {compression: gzip}}")
		okYAML := `
receivers:
  otlp: {}
exporters:
  bigquery: '${env:BQ_BODY_OK}'
  file/audit:
    path: /tmp/audit.json
  debug/audit:
    verbosity: detailed
    use_internal_logger: false
    output_paths: [stdout]
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		okPath := filepath.Join(t.TempDir(), "bq-body-ok.yaml")
		if err := os.WriteFile(okPath, []byte(okYAML), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		cfg := baseCfg(t, okPath)
		rwYAML, meta, rwErr := rewriteCollectorLoopbackConfig([]byte(okYAML), cfg, "logs", ep)
		if rwErr != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(BQ_BODY_OK) = %v, want nil", rwErr)
		}
		if !meta.activeExporterBodyEnvSourced || meta.effectiveTable != "custom_env_logs" {
			t.Fatalf("meta = %+v, want activeExporterBodyEnvSourced=true effectiveTable=custom_env_logs", meta)
		}
		if err := validateRunConfig(t.Context(), &cfg, nil); err != nil {
			t.Fatalf("validateRunConfig(BQ_BODY_OK) = %v, want nil", err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(rwYAML, &doc); err != nil {
			t.Fatalf("unmarshal rewritten: %v", err)
		}
		exps, _ := doc["exporters"].(map[string]any)
		if len(exps) != 1 || exps["bigquery"] == nil {
			t.Fatalf("rewritten exporters = %+v, want only pruned bigquery", exps)
		}

		// Escaped $${...} inside BQ_BODY must not double-expand in rewritten YAML.
		t.Setenv("DOUBLE_EXP_SECRET", "SHOULD_NOT_EXPAND")
		t.Setenv("BQ_BODY_LIT", `{redaction: {enabled: true, blocked_value_patterns: ['prefix-$${env:DOUBLE_EXP_SECRET}']}}`)
		litYAML := `
receivers:
  otlp: {}
exporters:
  bigquery: '${env:BQ_BODY_LIT}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		litPath := filepath.Join(t.TempDir(), "bq-body-lit.yaml")
		if err := os.WriteFile(litPath, []byte(litYAML), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		rwLit, _, litErr := rewriteCollectorLoopbackConfig([]byte(litYAML), baseCfg(t, litPath), "logs", ep)
		if litErr != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(BQ_BODY_LIT) = %v", litErr)
		}
		if strings.Contains(string(rwLit), "SHOULD_NOT_EXPAND") || !strings.Contains(string(rwLit), "$${env:DOUBLE_EXP_SECRET}") {
			t.Fatalf("rewritten YAML double-expanded or lost $$ escaping: %s", string(rwLit))
		}

		// Invalid fields inside active BQ_BODY must scrub all secrets.
		for _, badActive := range []struct {
			name      string
			body      string
			allowLive bool
			secrets   []string
		}{
			{
				name:    "invalid_logs_table",
				body:    "{logs: {table: sec_bad_tbl!}}",
				secrets: []string{"sec_bad_tbl!"},
			},
			{
				name:    "invalid_write_compression",
				body:    "{write: {compression: sec_bad_codec}}",
				secrets: []string{"sec_bad_codec"},
			},
			{
				name:    "invalid_sending_queue",
				body:    "{sending_queue: {enabled: sec_bad_sq}}",
				secrets: []string{"sec_bad_sq"},
			},
			{
				name:    "unknown_field",
				body:    "{sec_unknown_k: sec_unknown_v}",
				secrets: []string{"sec_unknown_k", "sec_unknown_v"},
			},
			{
				name:      "invalid_credentials_key",
				body:      "{credentials: {sec_cred_k: sec_cred_v}}",
				allowLive: true,
				secrets:   []string{"sec_cred_k", "sec_cred_v"},
			},
			{
				name:      "invalid_endpoint_key",
				body:      "{endpoint: {sec_ep_k: sec_ep_v}}",
				allowLive: true,
				secrets:   []string{"sec_ep_k", "sec_ep_v"},
			},
			{
				name:    "invalid_labels_value",
				body:    "{labels: {sec_lbl_k: SEC_LBL_VAL!}}",
				secrets: []string{"sec_lbl_k", "SEC_LBL_VAL!"},
			},
		} {
			t.Run("active_"+badActive.name, func(t *testing.T) {
				t.Setenv("BQ_BODY_BAD", badActive.body)
				y := `
receivers:
  otlp: {}
exporters:
  bigquery: '${env:BQ_BODY_BAD}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
				p := filepath.Join(t.TempDir(), badActive.name+".yaml")
				if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				c := baseCfg(t, p)
				c.CollectorAllowLive = badActive.allowLive
				preErr := validateRunConfig(t.Context(), &c, nil)
				if preErr == nil {
					t.Fatalf("validateRunConfig(%s) succeeded unexpectedly", badActive.name)
				}
				for _, sec := range badActive.secrets {
					if strings.Contains(preErr.Error(), sec) {
						t.Fatalf("validateRunConfig(%s) leaked %q in %q", badActive.name, sec, preErr.Error())
					}
				}
			})
		}

		// Invalid bundled inactive file/debug configs fail preflight without leaking env values.
		for _, badInactive := range []struct {
			name     string
			expBlock string
			env      map[string]string
			wantSub  string
			secrets  []string
		}{
			{
				name:     "file_empty_null",
				expBlock: "  file/unused: null",
				wantSub:  "path must be non-empty",
			},
			{
				name:     "file_append_and_rotation",
				expBlock: "  file/unused:\n    path: /tmp/a.json\n    append: true\n    rotation:\n      max_megabytes: 5",
				wantSub:  "append and rotation enabled",
			},
			{
				name:     "file_dir_perm_without_create_dir",
				expBlock: "  file/unused:\n    path: /tmp/a.json\n    directory_permissions: '0750'",
				wantSub:  "create_directory to be true",
			},
			{
				name:     "file_env_unknown_key_scrubbed",
				expBlock: "  file/unused: '${env:FILE_ENV_BAD}'",
				env:      map[string]string{"FILE_ENV_BAD": "{path: /tmp/a.json, sec_file_k: sec_file_v}"},
				wantSub:  "has invalid keys: [REDACTED]",
				secrets:  []string{"sec_file_k", "sec_file_v"},
			},
			{
				name:     "debug_none_verbosity",
				expBlock: "  debug/unused:\n    verbosity: none",
				wantSub:  `verbosity level "None" is not supported`,
			},
			{
				name:     "debug_output_paths_with_internal_logger",
				expBlock: "  debug/unused:\n    output_paths: [stdout]",
				wantSub:  "output_paths is not supported",
			},
			{
				name:     "debug_bad_sending_queue",
				expBlock: "  debug/unused:\n    sending_queue:\n      enabled: true\n      queue_size: -1",
				wantSub:  "queue_size",
			},
			{
				name:     "debug_env_bad_verbosity_scrubbed",
				expBlock: "  debug/unused: '${env:DBG_ENV_BAD}'",
				env:      map[string]string{"DBG_ENV_BAD": "{verbosity: sec_dbg_verb}"},
				wantSub:  "unknown metrics level [REDACTED]",
				secrets:  []string{"sec_dbg_verb"},
			},
		} {
			t.Run("inactive_"+badInactive.name, func(t *testing.T) {
				for k, v := range badInactive.env {
					t.Setenv(k, v)
				}
				y := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n%s\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n", badInactive.expBlock)
				p := filepath.Join(t.TempDir(), badInactive.name+".yaml")
				if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				c := baseCfg(t, p)
				err := validateRunConfig(t.Context(), &c, nil)
				if err == nil {
					t.Fatalf("validateRunConfig(%s) succeeded unexpectedly", badInactive.name)
				}
				if !strings.Contains(err.Error(), badInactive.wantSub) {
					t.Fatalf("validateRunConfig(%s) = %q, want %q", badInactive.name, err.Error(), badInactive.wantSub)
				}
				for _, sec := range badInactive.secrets {
					if strings.Contains(err.Error(), sec) {
						t.Fatalf("validateRunConfig(%s) leaked %q in %q", badInactive.name, sec, err.Error())
					}
				}
			})
		}
	})

	t.Run("active_env_bool_delimiter_multiline_spoof_and_bundled_parity_hardening", func(t *testing.T) {
		t.Run("active_env_bigquery_bool_fields_redact_bad_values", func(t *testing.T) {
			for _, boolTC := range []struct {
				name    string
				ymlBody string
				env     map[string]string
				secret  string
			}{
				{
					name: "whole_body_redaction_enabled",
					ymlBody: `
  bigquery: '${env:BQ_BOOL_BODY}'`,
					env:    map[string]string{"BQ_BOOL_BODY": `{redaction: {enabled: sec_red_bool}}`},
					secret: "sec_red_bool",
				},
				{
					name: "whole_body_offload_enabled",
					ymlBody: `
  bigquery: '${env:BQ_BOOL_BODY}'`,
					env:    map[string]string{"BQ_BOOL_BODY": `{offload: {enabled: sec_off_bool}}`},
					secret: "sec_off_bool",
				},
				{
					name: "whole_body_quarantine_enabled",
					ymlBody: `
  bigquery: '${env:BQ_BOOL_BODY}'`,
					env:    map[string]string{"BQ_BOOL_BODY": `{quarantine: {enabled: sec_quar_bool}}`},
					secret: "sec_quar_bool",
				},
				{
					name: "inline_field_redaction_enabled",
					ymlBody: `
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: '${env:SEC_RED_B}'`,
					env:    map[string]string{"SEC_RED_B": "sec_inline_red"},
					secret: "sec_inline_red",
				},
				{
					name: "inline_field_offload_enabled",
					ymlBody: `
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    offload:
      enabled: '${env:SEC_OFF_B}'`,
					env:    map[string]string{"SEC_OFF_B": "sec_inline_off"},
					secret: "sec_inline_off",
				},
				{
					name: "inline_field_quarantine_enabled",
					ymlBody: `
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    quarantine:
      enabled: '${env:SEC_Q_B}'`,
					env:    map[string]string{"SEC_Q_B": "sec_inline_q"},
					secret: "sec_inline_q",
				},
			} {
				t.Run(boolTC.name, func(t *testing.T) {
					for k, v := range boolTC.env {
						t.Setenv(k, v)
					}
					y := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:%s\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n", boolTC.ymlBody)
					p := filepath.Join(t.TempDir(), boolTC.name+".yaml")
					if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					preErr := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
					if preErr == nil {
						t.Fatalf("validateRunConfig(%s) succeeded unexpectedly", boolTC.name)
					}
					if strings.Contains(preErr.Error(), boolTC.secret) {
						t.Fatalf("validateRunConfig(%s) leaked %q in %q", boolTC.name, boolTC.secret, preErr.Error())
					}
					if !strings.Contains(preErr.Error(), "invalid syntax") {
						t.Fatalf("validateRunConfig(%s) = %q, want invalid syntax", boolTC.name, preErr.Error())
					}
				})
			}
		})

		t.Run("env_sourced_delimiter_keys_redacted_everywhere", func(t *testing.T) {
			for _, delimTC := range []struct {
				name     string
				pipeExp  string
				expsYAML string
				env      map[string]string
				secrets  []string
			}{
				{
					name:     "active_bq_top_level_delim_and_route",
					pipeExp:  `["bigquery/${env:ROUTE_SEC}"]`,
					expsYAML: "  bigquery/ROUTE_SEC_VAL: '${env:BQ_DELIM_BODY}'",
					env: map[string]string{
						"ROUTE_SEC":     "ROUTE_SEC_VAL",
						"BQ_DELIM_BODY": "{project: bench-project, dataset: otel_bench, location: US, sec_delim_k::sub: 1}",
					},
					secrets: []string{"ROUTE_SEC_VAL", "sec_delim_k", "::sub"},
				},
				{
					name:     "active_bq_redaction_delim",
					pipeExp:  `["bigquery"]`,
					expsYAML: "  bigquery: '${env:BQ_DELIM_BODY}'",
					env: map[string]string{
						"BQ_DELIM_BODY": "{project: bench-project, dataset: otel_bench, location: US, redaction: {sec_delim_red::sub: 1}}",
					},
					secrets: []string{"sec_delim_red", "::sub"},
				},
				{
					name:     "active_bq_write_delim",
					pipeExp:  `["bigquery"]`,
					expsYAML: "  bigquery: '${env:BQ_DELIM_BODY}'",
					env: map[string]string{
						"BQ_DELIM_BODY": "{project: bench-project, dataset: otel_bench, location: US, write: {sec_delim_wr::sub: 1}}",
					},
					secrets: []string{"sec_delim_wr", "::sub"},
				},
				{
					name:     "active_bq_ancestor_parent_delim",
					pipeExp:  `["bigquery"]`,
					expsYAML: "  bigquery: '${env:BQ_DELIM_BODY}'",
					env: map[string]string{
						"BQ_DELIM_BODY": "{project: bench-project, dataset: otel_bench, location: US, sec_delim_parent: {sec_delim_child::sub: 1}}",
					},
					secrets: []string{"sec_delim_parent", "sec_delim_child", "::sub"},
				},
				{
					name:     "inactive_file_whole_body_delim",
					pipeExp:  `["bigquery"]`,
					expsYAML: "  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n  file/unused: '${env:FILE_DELIM_BODY}'",
					env: map[string]string{
						"FILE_DELIM_BODY": "{path: /tmp/a.json, sec_file_delim::sub: 1}",
					},
					secrets: []string{"sec_file_delim", "::sub"},
				},
				{
					name:     "inactive_file_nested_rotation_delim",
					pipeExp:  `["bigquery"]`,
					expsYAML: "  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n  file/unused:\n    path: /tmp/a.json\n    rotation: '${env:FILE_ROT_DELIM}'",
					env: map[string]string{
						"FILE_ROT_DELIM": "{sec_rot_delim::sub: 1}",
					},
					secrets: []string{"sec_rot_delim", "::sub"},
				},
				{
					name:     "inactive_debug_sending_queue_delim",
					pipeExp:  `["bigquery"]`,
					expsYAML: "  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n  debug/unused:\n    sending_queue: '${env:DBG_SQ_DELIM}'",
					env: map[string]string{
						"DBG_SQ_DELIM": "{sec_dbg_sq_delim::sub: 1}",
					},
					secrets: []string{"sec_dbg_sq_delim", "::sub"},
				},
			} {
				t.Run(delimTC.name, func(t *testing.T) {
					for k, v := range delimTC.env {
						t.Setenv(k, v)
					}
					y := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:\n%s\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: %s\n", delimTC.expsYAML, delimTC.pipeExp)
					p := filepath.Join(t.TempDir(), delimTC.name+".yaml")
					if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					c := baseCfg(t, p)
					_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(y), c, "logs", ep)
					preErr := validateRunConfig(t.Context(), &c, nil)
					if rwErr == nil && preErr == nil {
						t.Fatalf("expected error for %s, got nil", delimTC.name)
					}
					for _, err := range []error{rwErr, preErr} {
						if err == nil {
							continue
						}
						for _, sec := range delimTC.secrets {
							if strings.Contains(err.Error(), sec) {
								t.Fatalf("%s leaked %q in %q", delimTC.name, sec, err.Error())
							}
						}
						if !strings.Contains(err.Error(), `unsupported confmap path delimiter "::"`) {
							t.Fatalf("%s = %q, want unsupported confmap path delimiter \"::\"", delimTC.name, err.Error())
						}
					}
				})
			}

			t.Run("direct_confmap_invalid_keys_split_segments_redacted", func(t *testing.T) {
				cfg := bigqueryexporter.NewFactory().CreateDefaultConfig()
				uErr := confmap.NewFromStringMap(map[string]any{"secret_top::sub": "secret_val"}).Unmarshal(cfg)
				if uErr == nil {
					t.Fatal("expected confmap Unmarshal error for secret_top::sub")
				}
				for _, form := range []struct {
					label    string
					raw      any
					forceAll bool
				}{
					{label: "interp_key", raw: map[string]any{"${env:SECRET_KEY_ENV}": "secret_val"}, forceAll: false},
					{label: "env_body_force_all", raw: map[string]any{}, forceAll: true},
				} {
					scrubbed := scrubInterpolatedErrorWithScopeAndForce(
						nil,
						form.raw,
						map[string]any{"secret_top::sub": "secret_val"},
						uErr,
						form.forceAll,
					)
					if scrubbed == nil {
						t.Fatalf("%s: scrubbed error is nil", form.label)
					}
					for _, sec := range []string{"secret_top", "sub", "secret_val"} {
						if strings.Contains(scrubbed.Error(), sec) {
							t.Fatalf("%s: scrubbed confmap invalid keys error leaked %q in %q", form.label, sec, scrubbed.Error())
						}
					}
					if !strings.Contains(scrubbed.Error(), "[REDACTED]") {
						t.Fatalf("%s: scrubbed = %q, want [REDACTED]", form.label, scrubbed.Error())
					}
				}

				cfgNested := bigqueryexporter.NewFactory().CreateDefaultConfig()
				nestedErr := confmap.NewFromStringMap(map[string]any{
					"write": map[string]any{"secret_nest::sub": "secret_val"},
					"logs":  map[string]any{"literal_bad_key": "ok"},
				}).Unmarshal(cfgNested)
				if nestedErr == nil {
					t.Fatal("expected confmap Unmarshal error for write.secret_nest::sub")
				}
				for _, form := range []struct {
					label    string
					raw      any
					forceAll bool
				}{
					{label: "nested_interp_key", raw: map[string]any{"write": map[string]any{"${env:SECRET_NEST_ENV}": "secret_val"}}, forceAll: false},
					{label: "nested_env_body_force_all", raw: map[string]any{"write": map[string]any{}}, forceAll: true},
				} {
					scrubbedNested := scrubInterpolatedErrorWithScopeAndForce(
						nil,
						form.raw,
						map[string]any{"write": map[string]any{"secret_nest::sub": "secret_val"}},
						nestedErr,
						form.forceAll,
					)
					if scrubbedNested == nil {
						t.Fatalf("%s: scrubbed nested error is nil", form.label)
					}
					for _, sec := range []string{"secret_nest", "sub", "secret_val"} {
						if strings.Contains(scrubbedNested.Error(), sec) {
							t.Fatalf("%s: scrubbed nested confmap invalid keys error leaked %q in %q", form.label, sec, scrubbedNested.Error())
						}
					}
					if !strings.Contains(scrubbedNested.Error(), "literal_bad_key") {
						t.Fatalf("%s: over-redacted sibling section literal key: %q", form.label, scrubbedNested.Error())
					}
					if !strings.Contains(scrubbedNested.Error(), "[REDACTED]") {
						t.Fatalf("%s: scrubbed nested = %q, want [REDACTED]", form.label, scrubbedNested.Error())
					}
				}
			})
		})

		t.Run("multiline_duration_and_spoofed_got_expected_spans", func(t *testing.T) {
			t.Setenv("DUR_MULTI", "line1_sec\nline2_sec")
			for _, durTC := range []struct {
				name     string
				expsYAML string
				wantSub  string
				secrets  []string
			}{
				{
					name: "sending_queue_batch_flush_timeout",
					expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: true
      batch:
        flush_timeout: '${env:DUR_MULTI}'`,
					wantSub: "redacted interpolated value",
					secrets: []string{"line1_sec", "line2_sec"},
				},
				{
					name: "retry_on_failure_initial_interval",
					expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    retry_on_failure:
      enabled: true
      initial_interval: '${env:DUR_MULTI}'`,
					wantSub: "redacted interpolated value",
					secrets: []string{"line1_sec", "line2_sec"},
				},
				{
					name: "exporter_timeout",
					expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    timeout: '${env:DUR_MULTI}'`,
					wantSub: "redacted interpolated value",
					secrets: []string{"line1_sec", "line2_sec"},
				},
				{
					name: "inactive_file_flush_interval",
					expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused:
    path: /tmp/a.json
    flush_interval: '${env:DUR_MULTI}'`,
					wantSub: "redacted interpolated value",
					secrets: []string{"line1_sec", "line2_sec"},
				},
				{
					name: "inactive_file_encoding_multiline",
					expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused:
    path: /tmp/a.json
    encoding: '${env:DUR_MULTI}'`,
					wantSub: "[REDACTED]",
					secrets: []string{"line1_sec", "line2_sec"},
				},
			} {
				t.Run(durTC.name, func(t *testing.T) {
					y := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:\n%s\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n", durTC.expsYAML)
					p := filepath.Join(t.TempDir(), durTC.name+".yaml")
					if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					preErr := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
					if preErr == nil {
						t.Fatalf("validateRunConfig(%s) succeeded unexpectedly", durTC.name)
					}
					for _, sec := range durTC.secrets {
						if strings.Contains(preErr.Error(), sec) {
							t.Fatalf("validateRunConfig(%s) leaked %q in %q", durTC.name, sec, preErr.Error())
						}
					}
					if !strings.Contains(preErr.Error(), durTC.wantSub) {
						t.Fatalf("validateRunConfig(%s) = %q, want %q", durTC.name, preErr.Error(), durTC.wantSub)
					}
				})
			}

			for _, spoofTC := range []struct {
				name    string
				val     string
				secrets []string
			}{
				{
					name:    "spoof_arbitrary_colon",
					val:     "line1_sec' value expected 'bogus\nfoo: SECRET_AFTER_COLON",
					secrets: []string{"line1_sec", "bogus", "foo: ", "SECRET_AFTER_COLON"},
				},
				{
					name:    "spoof_top_section_location",
					val:     "line1_sec' value expected 'bogus\nlocation: SECRET_AFTER_TOPSEC",
					secrets: []string{"line1_sec", "bogus", "location: ", "SECRET_AFTER_TOPSEC"},
				},
				{
					name:    "spoof_single_quoted_write_header",
					val:     "line1_sec' value expected 'bogus\n'write' decoding failed:\nSECRET_AFTER_QUOTE",
					secrets: []string{"line1_sec", "bogus", "'write' decoding failed", "SECRET_AFTER_QUOTE"},
				},
			} {
				t.Run(spoofTC.name, func(t *testing.T) {
					t.Setenv("SPOOF_MULTI", spoofTC.val)
					for _, host := range []struct {
						label    string
						expsYAML string
					}{
						{
							label: "active_bq",
							expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SPOOF_MULTI}'`,
						},
						{
							label: "inactive_debug",
							expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/unused:
    sending_queue:
      enabled: '${env:SPOOF_MULTI}'`,
						},
					} {
						y := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:\n%s\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n", host.expsYAML)
						p := filepath.Join(t.TempDir(), spoofTC.name+"_"+host.label+".yaml")
						if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
							t.Fatalf("write: %v", err)
						}
						preErr := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
						if preErr == nil {
							t.Fatalf("validateRunConfig(%s/%s) succeeded unexpectedly", spoofTC.name, host.label)
						}
						for _, sec := range spoofTC.secrets {
							if strings.Contains(preErr.Error(), sec) {
								t.Fatalf("validateRunConfig(%s/%s) leaked %q in %q", spoofTC.name, host.label, sec, preErr.Error())
							}
						}
						if !strings.Contains(preErr.Error(), "[REDACTED]") {
							t.Fatalf("validateRunConfig(%s/%s) = %q, want [REDACTED]", spoofTC.name, host.label, preErr.Error())
						}
					}
				})
			}

			t.Run("direct_scrub_spoofed_span_preserves_literal_sibling", func(t *testing.T) {
				spoofVal := "line1_sec' value expected 'bogus\nlocation: SECRET_AFTER_TOPSEC\nfoo: SECRET_AFTER_COLON"
				synthetic := fmt.Errorf(
					"decoding failed due to the following error(s):\n\n"+
						"'sending_queue' decoding failed due to the following error(s):\n\n"+
						"'enabled' expected type 'bool', got unconvertible type 'string', value: '%s' value expected 'true' or 'false'\n"+
						"'write' decoding failed due to the following error(s):\n\n"+
						"'compression' invalid literal compression\nfoo: LITERAL_OK_VALUE",
					spoofVal,
				)
				scrubbed := scrubInterpolatedErrorWithScopeAndForce(
					[]string{"sending_queue"},
					map[string]any{
						"sending_queue": map[string]any{"enabled": "${env:SPOOF_MULTI}"},
						"write":         map[string]any{"compression": "literal"},
					},
					map[string]any{
						"sending_queue": map[string]any{"enabled": spoofVal},
						"write":         map[string]any{"compression": "literal"},
					},
					synthetic,
					false,
				)
				if scrubbed == nil {
					t.Fatal("scrubbed error is nil")
				}
				for _, sec := range []string{"line1_sec", "bogus", "SECRET_AFTER_TOPSEC", "SECRET_AFTER_COLON", "location: "} {
					if strings.Contains(scrubbed.Error(), sec) {
						t.Fatalf("scrubbed leaked %q in %q", sec, scrubbed.Error())
					}
				}
				if !strings.Contains(scrubbed.Error(), "LITERAL_OK_VALUE") {
					t.Fatalf("scrubbed over-redacted literal sibling error: %q", scrubbed.Error())
				}
			})

			t.Run("direct_numeric_map_container_multiline_duration_and_spoof", func(t *testing.T) {
				rawNorm, err := normalizeNestedMapsToStringKeys(map[any]any{
					"sending_queue": map[any]any{
						"enabled": map[any]any{1: "${env:WRAP_VAL}"},
						"batch":   map[any]any{"flush_timeout": "${env:DUR_WRAP}"},
					},
				})
				if err != nil {
					t.Fatalf("normalizeNestedMapsToStringKeys(raw) = %v", err)
				}
				spoof := "line1_sec' value expected 'bogus\nlocation: SECRET_WRAP"
				dur := "line1_dur\nline2_dur"
				resNorm, err := normalizeNestedMapsToStringKeys(map[any]any{
					"sending_queue": map[any]any{
						"enabled": map[any]any{1: spoof},
						"batch":   map[any]any{"flush_timeout": dur},
					},
				})
				if err != nil {
					t.Fatalf("normalizeNestedMapsToStringKeys(res) = %v", err)
				}
				cfg := bigqueryexporter.NewFactory().CreateDefaultConfig()
				realErr := confmap.NewFromStringMap(resNorm.(map[string]any)).Unmarshal(cfg)
				if realErr == nil {
					t.Fatal("expected real confmap Unmarshal error for numeric-keyed enabled + multiline flush_timeout")
				}
				scrubbedReal := scrubInterpolatedError(rawNorm, resNorm, realErr)
				for _, sec := range []string{"line1_sec", "bogus", "SECRET_WRAP", "line1_dur", "line2_dur"} {
					if strings.Contains(scrubbedReal.Error(), sec) {
						t.Fatalf("real confmap scrub leaked %q in %q", sec, scrubbedReal.Error())
					}
				}

				synthetic := fmt.Errorf(
					"'sending_queue' decoding failed due to the following error(s):\n\n"+
						"'enabled' decoding failed due to the following error(s):\n\n"+
						"unexpected type map[string]any for '1': got '%s' value expected 'bool'\n"+
						"'batch' decoding failed due to the following error(s):\n\n"+
						"'flush_timeout' time: invalid duration %q\n"+
						"'flush_timeout' time: invalid duration \"%s\"",
					spoof, dur, dur,
				)
				scrubbed := scrubInterpolatedError(rawNorm, resNorm, synthetic)
				for _, sec := range []string{"line1_sec", "bogus", "SECRET_WRAP", "line1_dur", "line2_dur"} {
					if strings.Contains(scrubbed.Error(), sec) {
						t.Fatalf("scrubbed leaked %q in %q", sec, scrubbed.Error())
					}
				}
				if !strings.Contains(scrubbed.Error(), "[REDACTED]") {
					t.Fatalf("scrubbed = %q, want [REDACTED]", scrubbed.Error())
				}
			})

			t.Run("duration_escaped_quotes_backslash_parity_and_truncation_hardening", func(t *testing.T) {
				t.Run("findClosingDoubleQuote_backslash_parity", func(t *testing.T) {
					for _, qtc := range []struct {
						in   string
						want int
					}{
						{in: `plain"rest`, want: 5},
						{in: `bad\"SECRET_TAIL`, want: -1},
						{in: `bad\\\"SECRET_TAIL`, want: -1},
						{in: `bad\\"rest`, want: 5},
						{in: `bad\\\\"rest`, want: 7},
						{in: `escaped\"then"after`, want: 13},
						{in: ``, want: -1},
					} {
						if got := diagredact.FindClosingDoubleQuote(qtc.in); got != qtc.want {
							t.Fatalf("diagredact.FindClosingDoubleQuote(%q) = %d, want %d", qtc.in, got, qtc.want)
						}
					}
				})

				t.Run("redactConfmapDurationLines_escapes_missing_unit_and_cross_line_isolation", func(t *testing.T) {
					if col, extra, matched, ambig := redactConfmapDurationLines([]string{`'timeout' time: invalid duration "bad\"SECRET_TAIL`}, 0); !matched || !ambig || extra != 0 || strings.Contains(col, "SECRET_TAIL") {
						t.Fatalf("truncated escaped-quote duration = (%q, %d, %v, %v), want matched&ambig without tail leak", col, extra, matched, ambig)
					}
					if col, extra, matched, ambig := redactConfmapDurationLines([]string{`'timeout' time: invalid duration "ok\\"(suffix)`}, 0); !matched || ambig || extra != 0 || col != `'timeout' time: invalid duration [REDACTED](suffix)` {
						t.Fatalf("even-backslash duration = (%q, %d, %v, %v), want clean [REDACTED](suffix)", col, extra, matched, ambig)
					}
					if col, extra, matched, ambig := redactConfmapDurationLines([]string{`'timeout' time: missing unit in duration "123.45"`}, 0); !matched || ambig || extra != 0 || col != `'timeout' time: missing unit in duration [REDACTED]` {
						t.Fatalf("missing unit realistic duration = (%q, %d, %v, %v), want clean [REDACTED]", col, extra, matched, ambig)
					}
					if col, extra, matched, ambig := redactConfmapDurationLines([]string{`'timeout' time: missing unit in duration "123`, `45"`}, 0); !matched || !ambig || extra != 0 || strings.Contains(col, "123") {
						t.Fatalf("missing unit truncated duration = (%q, %d, %v, %v), want matched&ambig without digit leak", col, extra, matched, ambig)
					}
					if col, extra, matched, ambig := redactConfmapDurationLines([]string{`traces.max_staleness "10u" is not a valid duration: time: unknown unit "sec\"u" in duration "10sec\"u"`}, 0); !matched || ambig || extra != 0 || !strings.Contains(col, "time: unknown unit [REDACTED] in duration [REDACTED]") || strings.Contains(col, "sec") {
						t.Fatalf("unknown unit escaped quote = (%q, %d, %v, %v), want redacted unit & duration", col, extra, matched, ambig)
					}
					if _, _, matched, ambig := redactConfmapDurationLines([]string{`traces.max_staleness "10x" is not a valid duration: time: unknown unit "sec\"u`, `sec2" in duration "10x"`}, 0); !matched || !ambig {
						t.Fatalf("unknown unit unclosed unit = (%v, %v), want matched&ambig", matched, ambig)
					}
					if _, _, matched, ambig := redactConfmapDurationLines([]string{`traces.max_staleness "10x" is not a valid duration: time: unknown unit "u" bogus "10x"`}, 0); !matched || !ambig {
						t.Fatalf("unknown unit missing in duration = (%v, %v), want matched&ambig", matched, ambig)
					}
					if _, _, matched, ambig := redactConfmapDurationLines([]string{`traces.max_staleness "10x" is not a valid duration: time: unknown unit "u" in duration "10bad\"TAIL`}, 0); !matched || !ambig {
						t.Fatalf("unknown unit unclosed orig = (%v, %v), want matched&ambig", matched, ambig)
					}
					if _, _, matched, ambig := redactConfmapDurationLines([]string{`'timeout' time: invalid duration "time: unknown unit \"y`}, 0); !matched || !ambig {
						t.Fatalf("earliest outer duration clause with nested unknown unit = (%v, %v), want matched&ambig", matched, ambig)
					}
					// Adjacent sibling field errors must never allow quote-stealing across lines.
					adjLines := []string{
						`'initial_interval' time: invalid duration "bad1\"SECRET1`,
						`'max_interval' time: invalid duration "bad2\"SECRET2`,
					}
					if _, _, matched, ambig := redactConfmapDurationLines(adjLines, 0); !matched || !ambig {
						t.Fatalf("adjacent duration lines = (matched=%v, ambig=%v), want matched=true, ambig=true", matched, ambig)
					}
				})

				for _, durPayload := range []struct {
					label   string
					val     string
					secrets []string
				}{
					{
						label:   "raw_quote_and_space",
						val:     `bad"SECRET_TAIL SECRET_END`,
						secrets: []string{"bad", "SECRET_TAIL", "SECRET_END"},
					},
					{
						label:   "escaped_quote_and_space",
						val:     `bad\"SECRET_TAIL SECRET_END`,
						secrets: []string{"bad", "SECRET_TAIL", "SECRET_END"},
					},
					{
						label:   "double_backslash_quote_and_space",
						val:     `bad\\"SECRET_TAIL SECRET_END`,
						secrets: []string{"bad", "SECRET_TAIL", "SECRET_END"},
					},
					{
						label:   "multiline_folded_quote",
						val:     "line1_sec\"tail\nline2_sec",
						secrets: []string{"line1_sec", "tail", "line2_sec"},
					},
				} {
					for _, target := range []struct {
						name     string
						expsYAML string
					}{
						{
							name: "bigquery_timeout",
							expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    timeout: '${env:DUR_ESC_SEC}'`,
						},
						{
							name: "bigquery_sending_queue_batch_flush_timeout",
							expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: true
      batch:
        flush_timeout: '${env:DUR_ESC_SEC}'`,
						},
						{
							name: "bigquery_retry_on_failure_initial_interval",
							expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    retry_on_failure:
      enabled: true
      initial_interval: '${env:DUR_ESC_SEC}'`,
						},
						{
							name: "inactive_file_flush_interval",
							expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/unused:
    path: /tmp/a.json
    flush_interval: '${env:DUR_ESC_SEC}'`,
						},
						{
							name: "inactive_debug_sending_queue_batch_flush_timeout",
							expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/unused:
    sending_queue:
      enabled: true
      batch:
        flush_timeout: '${env:DUR_ESC_SEC}'`,
						},
					} {
						t.Run(target.name+"/"+durPayload.label, func(t *testing.T) {
							t.Setenv("DUR_ESC_SEC", durPayload.val)
							y := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:\n%s\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n", target.expsYAML)
							p := filepath.Join(t.TempDir(), target.name+"_"+durPayload.label+".yaml")
							if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
								t.Fatalf("write: %v", err)
							}
							preErr := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
							if preErr == nil {
								t.Fatalf("validateRunConfig(%s/%s) succeeded unexpectedly", target.name, durPayload.label)
							}
							for _, sec := range durPayload.secrets {
								if strings.Contains(preErr.Error(), sec) {
									t.Fatalf("validateRunConfig(%s/%s) leaked %q in %q", target.name, durPayload.label, sec, preErr.Error())
								}
							}
							if !strings.Contains(preErr.Error(), "redacted interpolated value") {
								t.Fatalf("validateRunConfig(%s/%s) = %q, want redacted interpolated value", target.name, durPayload.label, preErr.Error())
							}
						})
					}
				}

				t.Run("whole_body_env_bigquery_and_adjacent_retry_intervals", func(t *testing.T) {
					t.Setenv("DUR_ESC_BODY", "{project: bench-project, dataset: otel_bench, location: US, timeout: \"bad\\\"SECRET_BODY SECRET_END\"}")
					yBody := `receivers:
  otlp: {}
exporters:
  bigquery: '${env:DUR_ESC_BODY}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
					pBody := filepath.Join(t.TempDir(), "whole_body_dur_esc.yaml")
					if err := os.WriteFile(pBody, []byte(yBody), 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					bodyErr := validateRunConfig(t.Context(), new(baseCfg(t, pBody)), nil)
					if bodyErr == nil || !strings.Contains(bodyErr.Error(), "redacted interpolated value") {
						t.Fatalf("whole-body env timeout error = %v, want redacted interpolated value", bodyErr)
					}
					for _, sec := range []string{"bad", "SECRET_BODY", "SECRET_END"} {
						if strings.Contains(bodyErr.Error(), sec) {
							t.Fatalf("whole-body env timeout leaked %q in %q", sec, bodyErr.Error())
						}
					}

					t.Setenv("DUR_ADJ_1", `bad1"SECRET_ONE SECRET_END`)
					t.Setenv("DUR_ADJ_2", `bad2"SECRET_TWO SECRET_END`)
					yAdj := `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    retry_on_failure:
      enabled: true
      initial_interval: '${env:DUR_ADJ_1}'
      max_interval: '${env:DUR_ADJ_2}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
					pAdj := filepath.Join(t.TempDir(), "adj_retry_dur_esc.yaml")
					if err := os.WriteFile(pAdj, []byte(yAdj), 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					adjErr := validateRunConfig(t.Context(), new(baseCfg(t, pAdj)), nil)
					if adjErr == nil {
						t.Fatal("validateRunConfig(adjacent retry durations) succeeded unexpectedly")
					}
					for _, sec := range []string{"bad1", "SECRET_ONE", "bad2", "SECRET_TWO"} {
						if strings.Contains(adjErr.Error(), sec) {
							t.Fatalf("adjacent retry durations leaked %q in %q", sec, adjErr.Error())
						}
					}
				})

				t.Run("literal_non_interpolated_quoted_duration_preserved", func(t *testing.T) {
					yLit := `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    timeout: 'literal_bad"KEEP end'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
					pLit := filepath.Join(t.TempDir(), "literal_dur_quote.yaml")
					if err := os.WriteFile(pLit, []byte(yLit), 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					litErr := validateRunConfig(t.Context(), new(baseCfg(t, pLit)), nil)
					if litErr == nil || !strings.Contains(litErr.Error(), `time: invalid duration "literal_bad\"KEEP`) {
						t.Fatalf("validateRunConfig(literal quoted duration) = %v, want verbatim duration diagnostic", litErr)
					}
					if strings.Contains(litErr.Error(), "redacted") {
						t.Fatalf("validateRunConfig(literal quoted duration) over-redacted non-interpolated error: %q", litErr.Error())
					}
				})

				t.Run("max_staleness_unknown_unit_and_direct_parse_duration_redaction", func(t *testing.T) {
					for _, fieldPrefix := range []string{"traces", "logs", "metrics", "quarantine"} {
						for _, tc := range []struct {
							label   string
							val     string
							secrets []string
						}{
							{label: "digit_prefix_unit", val: "10secret_unit", secrets: []string{"10secret_unit", "secret_unit"}},
							{label: "digit_prefix_quote", val: `10bad"SECRET_TAIL`, secrets: []string{"10bad", "SECRET_TAIL"}},
							{label: "digit_prefix_escaped_quote", val: `10bad\"SECRET_TAIL`, secrets: []string{"10bad", "SECRET_TAIL"}},
							{label: "digit_prefix_multiline", val: "10sec_u1\nsec_u2", secrets: []string{"10sec_u1", "sec_u", "sec_u2"}},
							{label: "digit_prefix_utf8", val: "10sec_π_unit", secrets: []string{"10sec_", "sec_π_unit", "sec_"}},
						} {
							t.Run(fieldPrefix+"/"+tc.label, func(t *testing.T) {
								t.Setenv("STALE_SEC", tc.val)
								y := fmt.Sprintf(`receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    %s:
      max_staleness: '${env:STALE_SEC}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, fieldPrefix)
								p := filepath.Join(t.TempDir(), fieldPrefix+"_"+tc.label+".yaml")
								if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
									t.Fatalf("write: %v", err)
								}
								preErr := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
								if preErr == nil {
									t.Fatalf("validateRunConfig(%s/%s) succeeded unexpectedly", fieldPrefix, tc.label)
								}
								for _, sec := range tc.secrets {
									if strings.Contains(preErr.Error(), sec) {
										t.Fatalf("validateRunConfig(%s/%s) leaked %q in %q", fieldPrefix, tc.label, sec, preErr.Error())
									}
								}
								if !strings.Contains(preErr.Error(), "time: unknown unit [REDACTED] in duration [REDACTED]") {
									t.Fatalf("validateRunConfig(%s/%s) = %q, want redacted unknown unit clause", fieldPrefix, tc.label, preErr.Error())
								}
							})
						}
					}

					t.Run("timeout_unknown_unit_and_mixed_multiline_variants", func(t *testing.T) {
						for _, tc := range []struct {
							label   string
							val     string
							secrets []string
						}{
							{label: "timeout_10secret_unit", val: "10secret_unit", secrets: []string{"10secret_unit", "secret_unit"}},
							{label: "timeout_10bad_quote_end", val: `10bad"SECRET_TAIL SECRET_END`, secrets: []string{"10bad", "SECRET_TAIL", "SECRET_END"}},
							{label: "timeout_10bad_esc_quote_end", val: `10bad\"SECRET_TAIL SECRET_END`, secrets: []string{"10bad", "SECRET_TAIL", "SECRET_END"}},
							{label: "timeout_10multiline_quote", val: "10line1_sec\"tail\nline2_sec", secrets: []string{"10line1_sec", "tail", "line2_sec"}},
						} {
							t.Run(tc.label, func(t *testing.T) {
								t.Setenv("TO_UNIT_SEC", tc.val)
								y := `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    timeout: '${env:TO_UNIT_SEC}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
								p := filepath.Join(t.TempDir(), tc.label+".yaml")
								if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
									t.Fatalf("write: %v", err)
								}
								preErr := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
								if preErr == nil {
									t.Fatalf("validateRunConfig(%s) succeeded unexpectedly", tc.label)
								}
								for _, sec := range tc.secrets {
									if strings.Contains(preErr.Error(), sec) {
										t.Fatalf("validateRunConfig(%s) leaked %q in %q", tc.label, sec, preErr.Error())
									}
								}
							})
						}
					})

					t.Run("whole_body_env_max_staleness_and_literal_sibling_preservation", func(t *testing.T) {
						t.Setenv("STALE_WHOLE_BODY", "{project: bench-project, dataset: otel_bench, location: US, traces: {max_staleness: '10secret_body_u'}}")
						yBody := `receivers:
  otlp: {}
exporters:
  bigquery: '${env:STALE_WHOLE_BODY}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
						pBody := filepath.Join(t.TempDir(), "whole_body_stale.yaml")
						if err := os.WriteFile(pBody, []byte(yBody), 0o600); err != nil {
							t.Fatalf("write: %v", err)
						}
						bodyErr := validateRunConfig(t.Context(), new(baseCfg(t, pBody)), nil)
						if bodyErr == nil || !strings.Contains(bodyErr.Error(), "time: unknown unit [REDACTED] in duration [REDACTED]") {
							t.Fatalf("whole-body env max_staleness = %v, want redacted unknown unit", bodyErr)
						}
						if strings.Contains(bodyErr.Error(), "secret_body_u") {
							t.Fatalf("whole-body env max_staleness leaked secret_body_u: %q", bodyErr.Error())
						}

						// Mixed interpolated traces.max_staleness + literal logs.max_staleness:
						// only traces.max_staleness is redacted while logs.max_staleness stays intact.
						t.Setenv("STALE_MIX", "10secret_mix_u")
						yMix := `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      max_staleness: '${env:STALE_MIX}'
    logs:
      max_staleness: "10literal_keep_u"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
						pMix := filepath.Join(t.TempDir(), "mixed_stale.yaml")
						if err := os.WriteFile(pMix, []byte(yMix), 0o600); err != nil {
							t.Fatalf("write: %v", err)
						}
						mixErr := validateRunConfig(t.Context(), new(baseCfg(t, pMix)), nil)
						if mixErr == nil {
							t.Fatal("validateRunConfig(mixed max_staleness) succeeded unexpectedly")
						}
						if strings.Contains(mixErr.Error(), "secret_mix_u") {
							t.Fatalf("mixed max_staleness leaked secret_mix_u: %q", mixErr.Error())
						}
						if !strings.Contains(mixErr.Error(), `traces.max_staleness [REDACTED] is not a valid duration: time: unknown unit [REDACTED] in duration [REDACTED]`) {
							t.Fatalf("mixed max_staleness missing traces redaction: %q", mixErr.Error())
						}
						if !strings.Contains(mixErr.Error(), `logs.max_staleness "10literal_keep_u" is not a valid duration: time: unknown unit "literal_keep_u" in duration "10literal_keep_u"`) {
							t.Fatalf("mixed max_staleness over-redacted literal sibling: %q", mixErr.Error())
						}

						// Standalone literal traces.max_staleness: "10literal_unit" preserved verbatim.
						yLit := `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      max_staleness: "10literal_unit"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
						pLit := filepath.Join(t.TempDir(), "literal_stale.yaml")
						if err := os.WriteFile(pLit, []byte(yLit), 0o600); err != nil {
							t.Fatalf("write: %v", err)
						}
						litErr := validateRunConfig(t.Context(), new(baseCfg(t, pLit)), nil)
						if litErr == nil || !strings.Contains(litErr.Error(), `time: unknown unit "literal_unit" in duration "10literal_unit"`) {
							t.Fatalf("literal max_staleness = %v, want verbatim unknown unit diagnostic", litErr)
						}
						if strings.Contains(litErr.Error(), "redacted") || strings.Contains(litErr.Error(), "[REDACTED]") {
							t.Fatalf("literal max_staleness over-redacted: %q", litErr.Error())
						}
					})
				})

				t.Run("single_line_pairs_precede_structural_span_redactors", func(t *testing.T) {
					t.Run("redactConfmapDurationLines_with_pre_redacted_unit_or_duration", func(t *testing.T) {
						if col, extra, matched, ambig := redactConfmapDurationLines([]string{`traces.max_staleness [REDACTED] is not a valid duration: time: unknown unit "secret_unit" in duration [REDACTED]`}, 0); !matched || ambig || extra != 0 || col != `traces.max_staleness [REDACTED] is not a valid duration: time: unknown unit [REDACTED] in duration [REDACTED]` {
							t.Fatalf("unknown unit with [REDACTED] orig = (%q, %d, %v, %v)", col, extra, matched, ambig)
						}
						if col, extra, matched, ambig := redactConfmapDurationLines([]string{`traces.max_staleness [REDACTED] is not a valid duration: time: unknown unit "bad\" in duration [REDACTED]" in duration [REDACTED]`}, 0); !matched || ambig || extra != 0 || col != `traces.max_staleness [REDACTED] is not a valid duration: time: unknown unit [REDACTED] in duration [REDACTED]` {
							t.Fatalf("unknown unit with escaped quote & spoofed suffix = (%q, %d, %v, %v)", col, extra, matched, ambig)
						}
						if col, extra, matched, ambig := redactConfmapDurationLines([]string{`traces.max_staleness [REDACTED] is not a valid duration: time: unknown unit [REDACTED] in duration "10secret_unit"`}, 0); !matched || ambig || extra != 0 || col != `traces.max_staleness [REDACTED] is not a valid duration: time: unknown unit [REDACTED] in duration [REDACTED]` {
							t.Fatalf("unknown unit with [REDACTED] unit & unredacted orig = (%q, %d, %v, %v)", col, extra, matched, ambig)
						}
						if _, _, matched, ambig := redactConfmapDurationLines([]string{`traces.max_staleness [REDACTED] is not a valid duration: time: unknown unit [REDACTED] in duration "10bad\"TAIL`}, 0); !matched || !ambig {
							t.Fatalf("unknown unit [REDACTED] with unclosed orig = (%v, %v), want matched&ambig", matched, ambig)
						}
						scrubTwoEnv := scrubInterpolatedError(
							map[string]any{
								"traces": map[string]any{"max_staleness": "${env:ENV_DUR}"},
								"write":  map[string]any{"compression": "${env:ENV_UNIT}"},
							},
							map[string]any{
								"traces": map[string]any{"max_staleness": "10sec_u"},
								"write":  map[string]any{"compression": "secret_unit"},
							},
							errors.New("traces.max_staleness \"10sec_u\" is not a valid duration: time: unknown unit \"secret_unit\" in duration \"10sec_u_extra\"\nwrite.compression \"secret_unit\" must be empty or \"gzip\""),
						)
						// Exact match scrubs <orig> when matching; check separate unit env scrub when <unit> already matched another path:
						scrubSplit := scrubInterpolatedError(
							map[string]any{
								"traces": map[string]any{"max_staleness": "10${env:ENV_UNIT}"},
							},
							map[string]any{
								"traces": map[string]any{"max_staleness": "10secret_unit"},
							},
							errors.New("traces.max_staleness \"10secret_unit\" is not a valid duration: time: unknown unit [REDACTED] in duration \"10secret_unit\""),
						)
						if scrubTwoEnv == nil || strings.Contains(scrubTwoEnv.Error(), "secret_unit") {
							t.Fatalf("scrubTwoEnv leaked: %v", scrubTwoEnv)
						}
						if scrubSplit == nil || strings.Contains(scrubSplit.Error(), "secret_unit") || !strings.Contains(scrubSplit.Error(), "time: unknown unit [REDACTED] in duration [REDACTED]") {
							t.Fatalf("scrubSplit = %v, want fully redacted unknown unit", scrubSplit)
						}
					})

					t.Run("five_element_clustering_spoofed_duration_clauses", func(t *testing.T) {
						for _, sig := range []struct {
							name string
							cols []string
						}{
							{name: "traces", cols: []string{"span_id", "trace_id", "service_name", "status_code"}},
							{name: "logs", cols: []string{"timestamp", "trace_id", "span_id", "severity_text"}},
							{name: "metrics", cols: []string{"metric_name", "timestamp", "metric_type", "unit"}},
						} {
							for _, spoofTC := range []struct {
								label   string
								val     string
								secrets []string
							}{
								{
									label:   "unknown_unit",
									val:     `x time: unknown unit "a" in duration "10a" SECRET_AFTER`,
									secrets: []string{"SECRET_AFTER", "time: unknown unit", `in duration "10a"`},
								},
								{
									label:   "invalid_duration",
									val:     `x time: invalid duration "a" SECRET_AFTER`,
									secrets: []string{"SECRET_AFTER", "time: invalid duration"},
								},
								{
									label:   "missing_unit",
									val:     `x time: missing unit in duration "1" SECRET_AFTER`,
									secrets: []string{"SECRET_AFTER", "time: missing unit"},
								},
							} {
								t.Run(sig.name+"/"+spoofTC.label, func(t *testing.T) {
									t.Setenv("CLUST_SPOOF", spoofTC.val)
									y := fmt.Sprintf(`receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    %s:
      clustering: [%s, '${env:CLUST_SPOOF}']
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, sig.name, strings.Join(sig.cols, ", "))
									p := filepath.Join(t.TempDir(), sig.name+"_5elem_"+spoofTC.label+".yaml")
									if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
										t.Fatalf("write: %v", err)
									}
									err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
									if err == nil {
										t.Fatalf("validateRunConfig(%s/%s) succeeded unexpectedly", sig.name, spoofTC.label)
									}
									for _, sec := range spoofTC.secrets {
										if strings.Contains(err.Error(), sec) {
											t.Fatalf("validateRunConfig(%s/%s) leaked %q in %q", sig.name, spoofTC.label, sec, err.Error())
										}
									}
									if !strings.Contains(err.Error(), "[REDACTED]") {
										t.Fatalf("validateRunConfig(%s/%s) = %q, want [REDACTED]", sig.name, spoofTC.label, err.Error())
									}
								})
							}
						}
					})

					t.Run("spoofed_got_expected_across_validate_fields_and_literal_preservation", func(t *testing.T) {
						for _, fieldTC := range []struct {
							name     string
							envVal   string
							expsYAML string
							secrets  []string
							wantSub  string
						}{
							{
								name:   "quarantine_table",
								envVal: `x for 'table': got 'a' value expected SECRET_QTBL`,
								expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    quarantine:
      table: '${env:SPOOF_FIELD}'`,
								secrets: []string{"SECRET_QTBL", "got 'a'"},
								wantSub: "quarantine.table [REDACTED]",
							},
							{
								name:   "kms_key_name",
								envVal: `x for 'kms_key_name': got 'a' value expected SECRET_KMS`,
								expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    kms_key_name: '${env:SPOOF_FIELD}'`,
								secrets: []string{"SECRET_KMS", "got 'a'"},
								wantSub: "kms_key_name [REDACTED]",
							},
							{
								name:   "labels_envk",
								envVal: `x for 'envk': got 'a' value expected SECRET_LBL`,
								expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    labels:
      envk: '${env:SPOOF_FIELD}'`,
								secrets: []string{"SECRET_LBL", "got 'a'"},
								wantSub: `labels["envk"] value [REDACTED]`,
							},
							{
								name:   "traces_labels_envk",
								envVal: `x for 'envk': got 'a' value expected SECRET_TLBL`,
								expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      labels:
        envk: '${env:SPOOF_FIELD}'`,
								secrets: []string{"SECRET_TLBL", "got 'a'"},
								wantSub: `traces.labels["envk"] value [REDACTED]`,
							},
							{
								name:   "logs_insert_id_attribute",
								envVal: `x for 'insert_id_attribute': got 'a' value expected secret_id`,
								expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: true
      blocked_keys: ['${env:SPOOF_FIELD}']
    logs:
      insert_id_attribute: '${env:SPOOF_FIELD}'`,
								secrets: []string{"secret_id", "got 'a'"},
								wantSub: "logs.insert_id_attribute [REDACTED]",
							},
							{
								name:   "traces_clustering_1_elem",
								envVal: `x for 'clustering': got 'a' value expected SECRET_CL1`,
								expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      clustering: ['${env:SPOOF_FIELD}']`,
								secrets: []string{"SECRET_CL1", "got 'a'"},
								wantSub: "traces.clustering column [REDACTED]",
							},
							{
								name:   "traces_clustering_5_elem_got_expected",
								envVal: `x for 'clustering': got 'a' value expected SECRET_CL5`,
								expsYAML: `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      clustering: [span_id, trace_id, service_name, status_code, '${env:SPOOF_FIELD}']`,
								secrets: []string{"SECRET_CL5", "got 'a'"},
								wantSub: "[span_id trace_id service_name status_code [REDACTED]]",
							},
						} {
							t.Run(fieldTC.name, func(t *testing.T) {
								t.Setenv("SPOOF_FIELD", fieldTC.envVal)
								y := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:\n%s\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n", fieldTC.expsYAML)
								p := filepath.Join(t.TempDir(), fieldTC.name+".yaml")
								if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
									t.Fatalf("write: %v", err)
								}
								err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
								if err == nil {
									t.Fatalf("validateRunConfig(%s) succeeded unexpectedly", fieldTC.name)
								}
								for _, sec := range fieldTC.secrets {
									if strings.Contains(err.Error(), sec) {
										t.Fatalf("validateRunConfig(%s) leaked %q in %q", fieldTC.name, sec, err.Error())
									}
								}
								if !strings.Contains(err.Error(), fieldTC.wantSub) {
									t.Fatalf("validateRunConfig(%s) = %q, want %q", fieldTC.name, err.Error(), fieldTC.wantSub)
								}
							})
						}

						// Exact non-ambiguous max_staleness format and literal sibling preservation.
						t.Setenv("STALE_EXACT", "10secret_unit")
						yExact := `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      max_staleness: '${env:STALE_EXACT}'
    quarantine:
      table: "x for 'table': got 'a' value expected KEEP_LITERAL"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
						pExact := filepath.Join(t.TempDir(), "exact_max_staleness_and_lit_quarantine.yaml")
						if err := os.WriteFile(pExact, []byte(yExact), 0o600); err != nil {
							t.Fatalf("write: %v", err)
						}
						exactErr := validateRunConfig(t.Context(), new(baseCfg(t, pExact)), nil)
						if exactErr == nil {
							t.Fatal("validateRunConfig(exact max_staleness + literal quarantine) succeeded unexpectedly")
						}
						if !strings.Contains(exactErr.Error(), "traces.max_staleness [REDACTED] is not a valid duration: time: unknown unit [REDACTED] in duration [REDACTED]") {
							t.Fatalf("max_staleness fell back or mismatched exact redaction: %q", exactErr.Error())
						}
						if !strings.Contains(exactErr.Error(), `quarantine.table "x for 'table': got 'a' value expected KEEP_LITERAL"`) {
							t.Fatalf("literal sibling quarantine.table was over-redacted: %q", exactErr.Error())
						}
					})
				})
			})
		})

		t.Run("bundled_file_and_debug_validation_parity_rules", func(t *testing.T) {
			for _, goodCase := range []struct {
				name     string
				expBlock string
			}{
				{
					name:     "file_flush_interval_zero",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    flush_interval: 0s",
				},
				{
					name:     "file_group_by_mid_star_with_defaults",
					expBlock: "  file/unused:\n    path: /tmp/*.json\n    group_by:\n      enabled: true",
				},
				{
					name:     "file_dir_perm_0750",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    create_directory: true\n    directory_permissions: '0750'",
				},
				{
					name:     "file_env_dir_perm_750",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    create_directory: true\n    directory_permissions: '${env:FILE_MODE_750}'",
				},
				{
					name:     "file_env_dir_perm_0750",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    create_directory: true\n    directory_permissions: '${env:FILE_MODE_0750}'",
				},
				{
					name:     "file_env_body_dir_perm_750",
					expBlock: "  file/unused: '${env:FILE_ENV_BODY_MODE}'",
				},
				{
					name:     "file_encoding_valid_id_syntax",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    encoding: bad/sec_enc_id",
				},
				{
					name:     "debug_use_internal_logger_false_default_output_paths",
					expBlock: "  debug/unused:\n    use_internal_logger: false",
				},
				{
					name:     "debug_verbosity_null",
					expBlock: "  debug/unused:\n    verbosity: null",
				},
				{
					name:     "debug_verbosity_empty_yaml",
					expBlock: "  debug/unused:\n    verbosity:",
				},
				{
					name:     "debug_env_body_verbosity_null",
					expBlock: "  debug/unused: '${env:DBG_BODY_NULL}'",
				},
				{
					name:     "debug_verbosity_numeric_0",
					expBlock: "  debug/unused:\n    verbosity: 0",
				},
				{
					name:     "debug_verbosity_numeric_1",
					expBlock: "  debug/unused:\n    verbosity: 1",
				},
				{
					name:     "debug_verbosity_numeric_2",
					expBlock: "  debug/unused:\n    verbosity: 2",
				},
			} {
				t.Run("ok_"+goodCase.name, func(t *testing.T) {
					t.Setenv("FILE_MODE_750", "750")
					t.Setenv("FILE_MODE_0750", "0750")
					t.Setenv("FILE_ENV_BODY_MODE", "path: /tmp/a.json\ncreate_directory: true\ndirectory_permissions: '${env:FILE_MODE_750}'")
					t.Setenv("DBG_BODY_NULL", "{verbosity: null}")
					y := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n%s\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n", goodCase.expBlock)
					p := filepath.Join(t.TempDir(), goodCase.name+".yaml")
					if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					if err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil); err != nil {
						t.Fatalf("validateRunConfig(%s) = %v, want nil", goodCase.name, err)
					}
				})
			}

			for _, badCase := range []struct {
				name     string
				expBlock string
				env      map[string]string
				wantSub  string
				secrets  []string
			}{
				{
					name:     "debug_verbosity_neg1_none",
					expBlock: "  debug/unused:\n    verbosity: -1",
					wantSub:  `verbosity level "None" is not supported`,
				},
				{
					name:     "debug_verbosity_3_unsupported",
					expBlock: "  debug/unused:\n    verbosity: 3",
					wantSub:  `verbosity level "" is not supported`,
				},
				{
					name:     "debug_verbosity_empty_string_rejected",
					expBlock: "  debug/unused:\n    verbosity: \"\"",
					wantSub:  `unknown metrics level ""`,
				},
				{
					name:     "debug_env_verbosity_upper_bad_scrubbed",
					expBlock: "  debug/unused:\n    verbosity: '${env:BAD_DBG_UPPER}'",
					env:      map[string]string{"BAD_DBG_UPPER": "SECRET_UPPER_BAD"},
					wantSub:  "unknown metrics level [REDACTED]",
					secrets:  []string{"SECRET_UPPER_BAD", "secret_upper_bad"},
				},
				{
					name:     "file_inline_dir_perm_int_rejected",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    create_directory: true\n    directory_permissions: 750",
					wantSub:  "expected type 'string', got unconvertible type 'int'",
				},
				{
					name:     "file_env_encoding_slash_route_scrubbed",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    encoding: '${env:BAD_FILE_ENC_ROUTE}'",
					env:      map[string]string{"BAD_FILE_ENC_ROUTE": "codec/route alpha"},
					wantSub:  `in [REDACTED] id: invalid character(s) in name [REDACTED]`,
					secrets:  []string{"codec", "route alpha"},
				},
				{
					name:     "file_env_encoding_bad_type_slash_scrubbed",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    encoding: '${env:BAD_FILE_ENC_TYPE}'",
					env:      map[string]string{"BAD_FILE_ENC_TYPE": "bad type/routealpha"},
					wantSub:  `[REDACTED]`,
					secrets:  []string{"bad type", "routealpha"},
				},
				{
					name:     "file_neg_rot_megabytes",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    rotation:\n      max_megabytes: -1",
					wantSub:  "rotation max_megabytes, max_days and max_backups must not be negative",
				},
				{
					name:     "file_neg_rot_days",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    rotation:\n      max_days: -1",
					wantSub:  "rotation max_megabytes, max_days and max_backups must not be negative",
				},
				{
					name:     "file_neg_rot_backups",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    rotation:\n      max_backups: -1",
					wantSub:  "rotation max_megabytes, max_days and max_backups must not be negative",
				},
				{
					name:     "file_dir_perm_negative",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    create_directory: true\n    directory_permissions: '-0755'",
					wantSub:  "directory_permissions contain invalid bits for file access",
				},
				{
					name:     "file_dir_perm_7777",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    create_directory: true\n    directory_permissions: '7777'",
					wantSub:  "directory_permissions contain invalid bits for file access",
				},
				{
					name:     "file_group_by_leading_star",
					expBlock: "  file/unused:\n    path: '*.json'\n    group_by:\n      enabled: true",
					wantSub:  "path must not start with * when group_by is enabled",
				},
				{
					name:     "file_env_encoding_bad_syntax_scrubbed",
					expBlock: "  file/unused:\n    path: /tmp/a.json\n    encoding: '${env:BAD_FILE_ENC}'",
					env:      map[string]string{"BAD_FILE_ENC": "bad sec"},
					wantSub:  "[REDACTED]",
					secrets:  []string{"bad sec"},
				},
				{
					name:     "debug_empty_output_paths_false",
					expBlock: "  debug/unused:\n    use_internal_logger: false\n    output_paths: []",
					wantSub:  "output_paths must not be empty when use_internal_logger is false",
				},
				{
					name:     "debug_empty_output_paths_true",
					expBlock: "  debug/unused:\n    use_internal_logger: true\n    output_paths: []",
					wantSub:  "output_paths is not supported when use_internal_logger is true",
				},
			} {
				t.Run("bad_"+badCase.name, func(t *testing.T) {
					for k, v := range badCase.env {
						t.Setenv(k, v)
					}
					y := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n%s\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n", badCase.expBlock)
					p := filepath.Join(t.TempDir(), badCase.name+".yaml")
					if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
					if err == nil || !strings.Contains(err.Error(), badCase.wantSub) {
						t.Fatalf("validateRunConfig(%s) = %v, want %q", badCase.name, err, badCase.wantSub)
					}
					for _, sec := range badCase.secrets {
						if strings.Contains(err.Error(), sec) {
							t.Fatalf("validateRunConfig(%s) leaked %q in %q", badCase.name, sec, err.Error())
						}
					}
				})
			}

			dbgUnit := debugExporterConfig{Verbosity: debugLevelBasic, SamplingInitial: 2, SamplingThereafter: 1, UseInternalLogger: true}
			if err := dbgUnit.Validate(); err != nil {
				t.Fatalf("debugExporterConfig default validate = %v, want nil", err)
			}

			t.Run("pr159_env_leaks_nested_body_trailing_doc_end_complexity_and_determinism", func(t *testing.T) {
				// 1. Nested env refs inside whole-body bigquery exporter config (Item 5).
				t.Setenv("PR159_FLAG_TRUE", "true")
				t.Setenv("PR159_FLAG_BAD", "badboolalpha")
				t.Setenv("PR159_MODE_NUM", "750")
				t.Setenv("PR159_BODY_NESTED_OK", "project: bench-project\ndataset: otel_bench\nlocation: US\nlabels:\n  k: '${env:PR159_MODE_NUM}'\nredaction:\n  enabled: '${env:PR159_FLAG_TRUE}'\noffload:\n  enabled: '${env:PR159_OFF}'\nquarantine:\n  enabled: '${env:PR159_OFF}'")
				t.Setenv("PR159_OFF", "false")
				t.Setenv("PR159_BODY_NESTED_BAD", "project: bench-project\ndataset: otel_bench\nlocation: US\nredaction:\n  enabled: '${env:PR159_FLAG_BAD}'")
				t.Setenv("PR159_RED_SECTION", "enabled: '${env:PR159_FLAG_TRUE}'")
				t.Setenv("PR159_BODY_MULTI_NEST", "project: bench-project\ndataset: otel_bench\nlocation: US\nredaction: '${env:PR159_RED_SECTION}'")

				nestedYAML := "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:PR159_BODY_NESTED_OK}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n"
				nestedPath := filepath.Join(t.TempDir(), "nested-ok.yaml")
				if err := os.WriteFile(nestedPath, []byte(nestedYAML), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				rwNested, rwMeta, rwErr := rewriteCollectorLoopbackConfig([]byte(nestedYAML), baseCfg(t, nestedPath), "logs", ep)
				if rwErr != nil {
					t.Fatalf("rewriteCollectorLoopbackConfig(nested ok) = %v, want nil", rwErr)
				}
				if !rwMeta.effectiveRedaction {
					t.Fatal("expected effectiveRedaction = true from nested env bool")
				}
				var rwDoc map[string]any
				if err := yaml.Unmarshal(rwNested, &rwDoc); err != nil {
					t.Fatalf("unmarshal rewritten: %v", err)
				}
				bqOut, _ := rwDoc["exporters"].(map[string]any)["bigquery"].(map[string]any)
				if lblMap, _ := bqOut["labels"].(map[string]any); lblMap["k"] != "750" {
					t.Fatalf("rewritten labels.k = %#v (%T), want string \"750\"", lblMap["k"], lblMap["k"])
				}
				if err := validateRunConfig(t.Context(), new(baseCfg(t, nestedPath)), nil); err != nil {
					t.Fatalf("validateRunConfig(nested ok) = %v, want nil", err)
				}

				multiNestYAML := "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:PR159_BODY_MULTI_NEST}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n"
				multiNestPath := filepath.Join(t.TempDir(), "nested-multi.yaml")
				if err := os.WriteFile(multiNestPath, []byte(multiNestYAML), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				_, multiMeta, multiErr := rewriteCollectorLoopbackConfig([]byte(multiNestYAML), baseCfg(t, multiNestPath), "logs", ep)
				if multiErr != nil || !multiMeta.effectiveRedaction {
					t.Fatalf("rewriteCollectorLoopbackConfig(2-level nested body) = (%v, effectiveRedaction=%v)", multiErr, multiMeta.effectiveRedaction)
				}

				nestedBadYAML := "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:PR159_BODY_NESTED_BAD}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n"
				nestedBadPath := filepath.Join(t.TempDir(), "nested-bad.yaml")
				if err := os.WriteFile(nestedBadPath, []byte(nestedBadYAML), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				badErr := validateRunConfig(t.Context(), new(baseCfg(t, nestedBadPath)), nil)
				if badErr == nil || !strings.Contains(badErr.Error(), "must be a") && !strings.Contains(badErr.Error(), "boolean") {
					t.Fatalf("validateRunConfig(nested bad bool) = %v", badErr)
				}
				if strings.Contains(badErr.Error(), "badboolalpha") || strings.Contains(badErr.Error(), "ExpandedValue") {
					t.Fatalf("validateRunConfig(nested bad bool) leaked value or internal type: %q", badErr.Error())
				}

				// 2. Trailing standalone "..." in active bigquery body fails closed (Item 3).
				for _, badDotsName := range []struct {
					name string
					body string
				}{
					{
						name: "newline_mapping_before_dots",
						body: "{project: bench-project, dataset: otel_bench, location: US}\nredaction:\n  enabled: true\n...",
					},
					{
						name: "same_line_mapping_before_dots",
						body: "{project: bench-project, dataset: otel_bench, location: US} redaction: {enabled: false}\n...",
					},
				} {
					t.Run("trailing_dots_"+badDotsName.name, func(t *testing.T) {
						t.Setenv("PR159_TRAILING_DOTS_BODY", badDotsName.body)
						dotsYAML := "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:PR159_TRAILING_DOTS_BODY}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n"
						dotsPath := filepath.Join(t.TempDir(), badDotsName.name+".yaml")
						if err := os.WriteFile(dotsPath, []byte(dotsYAML), 0o600); err != nil {
							t.Fatalf("write: %v", err)
						}
						if err := validateRunConfig(t.Context(), new(baseCfg(t, dotsPath)), nil); err == nil {
							t.Fatalf("validateRunConfig(%s) = nil, want rejection", badDotsName.name)
						}
					})
				}

				// 3. Env map keys in decoder field paths & padded/multiline unknown keys (Item 4b, 4c).
				t.Setenv("PR159_LKEY", "tenantalpha")
				t.Setenv("PR159_LKEY_NL", "tenantnl1\ntenantnl2")
				for _, leakTC := range []struct {
					name    string
					yml     string
					secrets []string
					wantSub string
				}{
					{
						name: "labels_map_key",
						yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    labels:
      '${env:PR159_LKEY}': true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
						secrets: []string{"tenantalpha"},
						wantSub: "labels[[REDACTED]]",
					},
					{
						name: "traces_labels_map_key",
						yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      labels:
        '${env:PR159_LKEY}':
          nested: 1
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
						secrets: []string{"tenantalpha"},
						wantSub: "traces.labels[[REDACTED]]",
					},
					{
						name: "labels_multiline_map_key",
						yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    labels:
      '${env:PR159_LKEY_NL}': true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
						secrets: []string{"tenantnl1", "tenantnl2"},
						wantSub: "labels[[REDACTED]]",
					},
					{
						name: "unknown_keys_spaces_tabs_nl_comma",
						yml: `receivers:
  otlp: {}
exporters:
  bigquery: '${env:PR159_BAD_KEYS_BODY}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
						secrets: []string{"secret_outer", "secret_tab", "nl_part1", "nl_part2", "blank_gap1", "blank_gap2", "comma_k1", "comma_k2", "trail_nl_sec"},
						wantSub: "has invalid keys: [REDACTED]",
					},
				} {
					t.Run(leakTC.name, func(t *testing.T) {
						t.Setenv("PR159_BAD_KEYS_BODY", "project: bench-project\ndataset: otel_bench\nlocation: US\n\"  secret_outer  \": 1\n\"\\tsecret_tab\\t\": 2\n\"nl_part1\\nnl_part2\": 3\n\"blank_gap1\\n\\nblank_gap2\": 4\n\"comma_k1, comma_k2\": 5\n\"trail_nl_sec\\n\": 6\n")
						p := filepath.Join(t.TempDir(), leakTC.name+".yaml")
						if err := os.WriteFile(p, []byte(leakTC.yml), 0o600); err != nil {
							t.Fatalf("write: %v", err)
						}
						err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
						if err == nil || !strings.Contains(err.Error(), leakTC.wantSub) {
							t.Fatalf("validateRunConfig(%s) = %v, want %q", leakTC.name, err, leakTC.wantSub)
						}
						for _, sec := range leakTC.secrets {
							if strings.Contains(err.Error(), sec) {
								t.Fatalf("validateRunConfig(%s) leaked %q in %q", leakTC.name, sec, err.Error())
							}
						}
					})
				}

				// 3b. Go %q-escaped control/backslash/quote map keys and invalid UTF-8 keys in Validate() errors.
				for _, escTC := range []struct {
					name    string
					envKey  string
					envVal  string
					yml     string
					wantSub string
					secrets []string
				}{
					{
						name:    "escaped_tab_label_key_whole_body",
						envKey:  "PR159_ESC_BQB",
						envVal:  "project: bench-project\ndataset: otel_bench\nlocation: US\nlabels:\n  \"sec\\tkey\": ok\n",
						yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:PR159_ESC_BQB}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
						wantSub: "labels key [REDACTED] must start with a lowercase letter",
						secrets: []string{"sec", "key\""},
					},
					{
						name:    "escaped_otel_schema_tab_label_key_whole_body",
						envKey:  "PR159_ESC_BQB",
						envVal:  "project: bench-project\ndataset: otel_bench\nlocation: US\nlabels:\n  \"otel_schema_bad\\tkey\": ok\n",
						yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:PR159_ESC_BQB}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
						wantSub: `labels key [REDACTED] uses reserved prefix "otel_schema_"`,
						secrets: []string{"otel_schema_bad"},
					},
					{
						name:    "escaped_backslash_label_key_whole_body",
						envKey:  "PR159_ESC_BQB",
						envVal:  "project: bench-project\ndataset: otel_bench\nlocation: US\nlabels:\n  \"sec\\\\key\": ok\n",
						yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:PR159_ESC_BQB}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
						wantSub: "labels key [REDACTED] must start with a lowercase letter",
						secrets: []string{"sec", "key\""},
					},
					{
						name:    "escaped_cr_label_key_whole_body",
						envKey:  "PR159_ESC_BQB",
						envVal:  "project: bench-project\ndataset: otel_bench\nlocation: US\nlabels:\n  \"sec\\rkey\": ok\n",
						yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:PR159_ESC_BQB}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
						wantSub: "labels key [REDACTED] must start with a lowercase letter",
						secrets: []string{"sec", "key\""},
					},
					{
						name:    "escaped_bel_label_key_whole_body",
						envKey:  "PR159_ESC_BQB",
						envVal:  "project: bench-project\ndataset: otel_bench\nlocation: US\nlabels:\n  \"sec\\u0007k\": ok\n",
						yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:PR159_ESC_BQB}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
						wantSub: "labels key [REDACTED] must start with a lowercase letter",
						secrets: []string{"sec"},
					},
					{
						name:    "escaped_dquote_label_key_whole_body",
						envKey:  "PR159_ESC_BQB",
						envVal:  "project: bench-project\ndataset: otel_bench\nlocation: US\nlabels:\n  \"sec\\\"key\": ok\n",
						yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:PR159_ESC_BQB}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
						wantSub: "labels key [REDACTED] must start with a lowercase letter",
						secrets: []string{"sec"},
					},
					{
						name:    "traces_labels_escaped_tab_key_inline_submap",
						envKey:  "PR159_ESC_TR_LBL",
						envVal:  `"otel_schema_bad\tkey": ok`,
						yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    traces:\n      labels: '${env:PR159_ESC_TR_LBL}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
						wantSub: `traces.labels key [REDACTED] uses reserved prefix "otel_schema_"`,
						secrets: []string{"otel_schema_bad"},
					},
					{
						name:    "traces_labels_escaped_tab_value_whole_body",
						envKey:  "PR159_ESC_BQB",
						envVal:  "project: bench-project\ndataset: otel_bench\nlocation: US\ntraces:\n  labels:\n    good_k: \"sec\\tsecretval\"\n",
						yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:PR159_ESC_BQB}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
						wantSub: "traces.labels[[REDACTED]] value [REDACTED] must contain at most 63 lowercase letters",
						secrets: []string{"good_k", "sec", "secretval"},
					},
				} {
					t.Run(escTC.name, func(t *testing.T) {
						t.Setenv(escTC.envKey, escTC.envVal)
						p := filepath.Join(t.TempDir(), escTC.name+".yaml")
						if err := os.WriteFile(p, []byte(escTC.yml), 0o600); err != nil {
							t.Fatalf("write: %v", err)
						}
						err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
						if err == nil || !strings.Contains(err.Error(), escTC.wantSub) {
							t.Fatalf("validateRunConfig(%s) = %v, want %q", escTC.name, err, escTC.wantSub)
						}
						for _, sec := range escTC.secrets {
							if strings.Contains(err.Error(), sec) {
								t.Fatalf("validateRunConfig(%s) leaked %q in %q", escTC.name, sec, err.Error())
							}
						}
					})
				}

				t.Run("invalid_utf8_label_key_fallback_scrubbed", func(t *testing.T) {
					badCfg := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
					badCfg.Project = "bench-project"
					badCfg.Dataset = "otel_bench"
					badCfg.Location = "US"
					badCfg.Labels = map[string]string{"\x80sec_bad": "ok"}
					vErr := badCfg.Validate()
					if vErr == nil {
						t.Fatal("expected Validate() error for invalid UTF-8 label key")
					}
					scrubbed := scrubInterpolatedErrorWithScopeAndForce(
						[]string{"exporters", "bigquery"},
						map[string]any{},
						map[string]any{"labels": map[string]any{"\x80sec_bad": "ok"}},
						vErr,
						true,
					)
					if scrubbed == nil || !strings.Contains(scrubbed.Error(), "labels key [REDACTED]") {
						t.Fatalf("scrubbed invalid UTF-8 key = %v, want redacted label key", scrubbed)
					}
					if strings.Contains(scrubbed.Error(), "sec_bad") || strings.Contains(scrubbed.Error(), `\x80`) {
						t.Fatalf("scrubbed invalid UTF-8 key leaked secret in %q", scrubbed.Error())
					}
				})

				// 4. O(K) scrubbing on unused/active exporter with thousands of invalid keys (Item 6b).
				const numInvalidKeys = 3000
				largeRaw := make(map[string]any, numInvalidKeys)
				for i := range numInvalidKeys {
					largeRaw[fmt.Sprintf("sec_k_%04d", i)] = i
				}
				largeRaw["  sec_padded  "] = 1
				largeRaw["sec_comma_a, sec_comma_b"] = 2
				largeErr := confmap.NewFromStringMap(largeRaw).Unmarshal(bigqueryexporter.NewFactory().CreateDefaultConfig())
				if largeErr == nil {
					t.Fatal("expected invalid keys error for 3000 unknown keys")
				}
				start := time.Now()
				scrubbedLarge := scrubInterpolatedErrorWithScopeAndForce(nil, map[string]any{}, largeRaw, largeErr, true)
				elapsed := time.Since(start)
				if elapsed > 2*time.Second {
					t.Fatalf("scrubInterpolatedErrorWithScopeAndForce(3000 keys) took %v, expected O(K) < 2s", elapsed)
				}
				msg := scrubbedLarge.Error()
				for _, sample := range []string{"sec_k_0000", "sec_k_1499", "sec_k_2999", "sec_padded", "sec_comma_a", "sec_comma_b"} {
					if strings.Contains(msg, sample) {
						t.Fatalf("scrubbedLarge leaked %q", sample)
					}
				}

				t.Run("linear_ok_scrub_3000_tab_escaped_keys", func(t *testing.T) {
					tabMap := make(map[string]any, numInvalidKeys)
					var errBuilder strings.Builder
					errBuilder.WriteString("labels keys ")
					for i := range numInvalidKeys {
						k := fmt.Sprintf("sec_tab\t%04d", i)
						tabMap[k] = "ok"
						if i > 0 {
							errBuilder.WriteString(", ")
						}
						errBuilder.WriteString(strconv.Quote(k))
					}
					tabLabels := map[string]any{"labels": tabMap}
					tabStart := time.Now()
					scrubbedTab := scrubInterpolatedErrorWithScopeAndForce(
						[]string{"exporters", "bigquery"},
						map[string]any{},
						tabLabels,
						errors.New(errBuilder.String()),
						true,
					)
					tabElapsed := time.Since(tabStart)
					if tabElapsed > 2*time.Second {
						t.Fatalf("scrubInterpolatedErrorWithScopeAndForce(3000 quoted tab keys) took %v, expected O(K) < 2s", tabElapsed)
					}
					if scrubbedTab == nil || strings.Contains(scrubbedTab.Error(), "sec_tab") {
						t.Fatalf("scrubbedTab leaked key in %v", scrubbedTab)
					}

					tabRootErr := confmap.NewFromStringMap(tabMap).Unmarshal(bigqueryexporter.NewFactory().CreateDefaultConfig())
					if tabRootErr == nil {
						t.Fatal("expected invalid keys error for 3000 tab root keys")
					}
					rootStart := time.Now()
					scrubbedRootTab := scrubInterpolatedErrorWithScopeAndForce(nil, map[string]any{}, tabMap, tabRootErr, true)
					rootElapsed := time.Since(rootStart)
					if rootElapsed > 2*time.Second {
						t.Fatalf("scrubInterpolatedErrorWithScopeAndForce(3000 tab root keys) took %v, expected O(K) < 2s", rootElapsed)
					}
					if scrubbedRootTab == nil || strings.Contains(scrubbedRootTab.Error(), "sec_tab") {
						t.Fatalf("scrubbedRootTab leaked key in %v", scrubbedRootTab)
					}

					bigNested := make(map[string]any, numInvalidKeys)
					for i := range numInvalidKeys {
						if i%2 == 0 {
							bigNested[fmt.Sprintf("sec_tr\t%04d", i)] = 1
						} else {
							bigNested[fmt.Sprintf(" sec_sp_%04d ", i)] = 1
						}
					}
					for _, nestedCase := range []struct {
						name     string
						raw      map[string]any
						resolved map[string]any
					}{
						{
							name:     "nested_traces_3000_keys",
							raw:      map[string]any{"traces": "${env:BIG_TRACES}"},
							resolved: map[string]any{"traces": bigNested},
						},
						{
							name:     "nested_sending_queue_batch_3000_keys",
							raw:      map[string]any{"sending_queue": map[string]any{"batch": "${env:BIG_BATCH}"}},
							resolved: map[string]any{"sending_queue": map[string]any{"batch": bigNested}},
						},
					} {
						t.Run(nestedCase.name, func(t *testing.T) {
							uErr := confmap.NewFromStringMap(nestedCase.resolved).Unmarshal(bigqueryexporter.NewFactory().CreateDefaultConfig())
							if uErr == nil {
								t.Fatalf("%s: expected invalid keys error", nestedCase.name)
							}
							tStart := time.Now()
							scrubbed := scrubInterpolatedErrorWithScopeAndForce(nil, nestedCase.raw, nestedCase.resolved, uErr, false)
							dt := time.Since(tStart)
							if dt > 2*time.Second {
								t.Fatalf("%s took %v, expected O(K) < 2s", nestedCase.name, dt)
							}
							if scrubbed == nil {
								t.Fatalf("%s: expected non-nil scrubbed error", nestedCase.name)
							}
							sMsg := scrubbed.Error()
							for _, leak := range []string{"sec_tr", "sec_sp"} {
								if strings.Contains(sMsg, leak) {
									t.Fatalf("%s leaked %q in %q", nestedCase.name, leak, sMsg)
								}
							}
						})
					}
				})

				t.Run("single_quoted_nested_paths_and_has_invalid_keys_lookup", func(t *testing.T) {
					seenTokens := make(map[string]struct{})
					sampleLine := "* 'traces.labels[tenantalpha]' expected type 'string'; 'labels[ sec_key ]' bad; 'traces.dataset' bad; \"labels[sec_double]\" bad; * 'traces' has invalid keys: sec\tkey,  sec_sp , sec key, sec\\key, sec\rkey"
					extractLineLookupTokens(sampleLine, func(tok string) {
						seenTokens[tok] = struct{}{}
					})
					for _, wantTok := range []string{
						"traces.labels", "traces", "labels", "tenantalpha",
						" sec_key ", "sec_key", "traces.dataset", "dataset",
						"sec_double", "sec\tkey", " sec_sp ", "sec_sp",
						"sec key", "sec\\key", "sec\rkey",
					} {
						if _, ok := seenTokens[wantTok]; !ok {
							t.Fatalf("extractLineLookupTokens missing %q in %v", wantTok, seenTokens)
						}
					}

					var sqBuilder strings.Builder
					for i := range numInvalidKeys {
						if i > 0 {
							sqBuilder.WriteByte(' ')
						}
						fmt.Fprintf(&sqBuilder, "'traces.labels[sq_%04d]'", i)
					}
					sqStart := time.Now()
					sqCount := 0
					extractLineLookupTokens(sqBuilder.String(), func(string) {
						sqCount++
					})
					if sqElapsed := time.Since(sqStart); sqElapsed > 2*time.Second || sqCount == 0 {
						t.Fatalf("extractLineLookupTokens(3000 single-quoted paths) took %v (count=%d), expected O(L) < 2s", sqElapsed, sqCount)
					}

					blankKey := "   "
					paddedSecKey := " sec_key "
					paddedSecSp := " sec_sp "
					for _, dCase := range []struct {
						name     string
						raw      map[string]any
						resolved map[string]any
						errMsg   string
						wantSub  string
						secrets  []string
					}{
						{
							name:     "single_quoted_traces_labels_comma_key",
							raw:      map[string]any{"traces": map[string]any{"labels": "${env:L}"}},
							resolved: map[string]any{"traces": map[string]any{"labels": map[string]any{"sec,comma": []any{"secret_val"}}}},
							errMsg:   "* 'traces.labels[sec,comma]' expected type 'string', got unconvertible type '[]interface {}'",
							wantSub:  "'traces.labels[[REDACTED]]'",
							secrets:  []string{"sec,comma", "sec"},
						},
						{
							name:     "single_quoted_labels_whitespace_only_key",
							raw:      map[string]any{"labels": "${env:L}"},
							resolved: map[string]any{"labels": map[string]any{blankKey: []any{"secret_val"}}},
							errMsg:   "* 'labels[   ]' expected type 'string', got unconvertible type '[]interface {}'",
							wantSub:  "'labels[[REDACTED]]'",
							secrets:  []string{"[   ]"},
						},
						{
							name:     "single_quoted_labels_outer_space_key",
							raw:      map[string]any{"labels": map[string]any{"${env:K}": []any{"secret_val"}}},
							resolved: map[string]any{"labels": map[string]any{paddedSecKey: []any{"secret_val"}}},
							errMsg:   "* 'labels[ sec_key ]' expected type 'string', got unconvertible type '[]interface {}'",
							wantSub:  "'labels[[REDACTED]]'",
							secrets:  []string{"sec_key"},
						},
						{
							name:     "single_quoted_traces_dataset",
							raw:      map[string]any{"traces": map[string]any{"dataset": "${env:DS}"}},
							resolved: map[string]any{"traces": map[string]any{"dataset": 999}},
							errMsg:   "* 'traces.dataset' expected type 'string', got unconvertible type 'int'",
							wantSub:  "'traces.dataset'",
						},
						{
							name:     "single_line_nested_traces_has_invalid_keys_group_scrub",
							raw:      map[string]any{"traces": "${env:TR_BODY}"},
							resolved: map[string]any{"traces": map[string]any{"sec\tkey": 1, paddedSecSp: 2, "sec key": 3, "sec\\key": 4, "sec\rkey": 5}},
							errMsg:   "* 'traces' has invalid keys: sec\tkey,  sec_sp , sec key, sec\\key, sec\rkey",
							wantSub:  "'traces' has invalid keys: [REDACTED], [REDACTED], [REDACTED], [REDACTED], [REDACTED]",
							secrets:  []string{"sec\tkey", "sec_sp", "sec key", "sec\\key", "sec\rkey"},
						},
						{
							name:     "sending_queue_batch_has_invalid_keys_and_trimmed_key",
							raw:      map[string]any{"sending_queue": map[string]any{"batch": map[string]any{"${env:K1}": 1, "${env:K2}": 2}}},
							resolved: map[string]any{"sending_queue": map[string]any{"batch": map[string]any{"sec\tkey": 1, paddedSecSp: 2}}},
							errMsg:   "* 'sending_queue' decoding failed due to the following error(s):\n* 'batch' decoding failed due to the following error(s):\n* 'queuebatch.BatchConfig' has invalid keys: sec\tkey,  sec_sp ",
							wantSub:  "'queuebatch.BatchConfig' has invalid keys: [REDACTED], [REDACTED]",
							secrets:  []string{"sec\tkey", "sec_sp"},
						},
						{
							name:     "bulleted_traces_empty_container_has_invalid_keys",
							raw:      map[string]any{"traces": "${env:TR_BODY}"},
							resolved: map[string]any{"traces": map[string]any{"sec\tkey": 1, paddedSecSp: 2, "sec key": 3}},
							errMsg:   "* 'traces' decoding failed due to the following error(s):\n* '' has invalid keys: sec\tkey,  sec_sp , sec key",
							wantSub:  "* '' has invalid keys: [REDACTED], [REDACTED], [REDACTED]",
							secrets:  []string{"sec\tkey", "sec_sp", "sec key"},
						},
						{
							name:     "bulleted_traces_nested_labels_bracket_key",
							raw:      map[string]any{"traces": map[string]any{"labels": "${env:L}"}},
							resolved: map[string]any{"traces": map[string]any{"labels": map[string]any{"tenantalpha": []any{"secret_val"}}}},
							errMsg:   "* 'traces' decoding failed due to the following error(s):\n* 'labels[tenantalpha]' expected type 'string', got unconvertible type '[]interface {}'",
							wantSub:  "* 'labels[[REDACTED]]'",
							secrets:  []string{"tenantalpha"},
						},
					} {
						t.Run(dCase.name, func(t *testing.T) {
							scrubbed := scrubInterpolatedErrorWithScopeAndForce(nil, dCase.raw, dCase.resolved, errors.New(dCase.errMsg), false)
							if scrubbed == nil || !strings.Contains(scrubbed.Error(), dCase.wantSub) {
								t.Fatalf("%s: scrubbed = %v, want %q", dCase.name, scrubbed, dCase.wantSub)
							}
							for _, sec := range dCase.secrets {
								if strings.Contains(scrubbed.Error(), sec) {
									t.Fatalf("%s leaked %q in %q", dCase.name, sec, scrubbed.Error())
								}
							}
						})
					}

					for _, vtc := range []struct {
						name    string
						yml     string
						env     map[string]string
						wantSub string
						secrets []string
					}{
						{
							name:    "validateRunConfig_traces_labels_inline_submap_array_value",
							yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    traces:\n      labels: '${env:PR159_S8_LBL}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
							env:     map[string]string{"PR159_S8_LBL": "tenantalpha: [secret_val]"},
							wantSub: "'traces.labels[[REDACTED]]'",
							secrets: []string{"tenantalpha", "secret_val"},
						},
						{
							name:    "validateRunConfig_labels_interp_key_array_value",
							yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    labels:\n      '${env:PR159_S8_KEY}': [secret_val]\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
							env:     map[string]string{"PR159_S8_KEY": "tenantalpha"},
							wantSub: "'labels[[REDACTED]]'",
							secrets: []string{"tenantalpha"},
						},
						{
							name:    "validateRunConfig_traces_env_invalid_keys",
							yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    traces: '${env:PR159_S8_TRACES}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
							env:     map[string]string{"PR159_S8_TRACES": "{\"sec\\tkey\": 1, \" sec_sp \": 2, \"sec key\": 3, \"sec\\\\key\": 4, \"sec\\rkey\": 5}"},
							wantSub: "'traces' has invalid keys: [REDACTED]",
							secrets: []string{"sec\tkey", "sec_sp", "sec key", "sec\\key", "sec\rkey", "sec"},
						},
						{
							name:    "validateRunConfig_sending_queue_batch_interp_invalid_keys",
							yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      batch:\n        '${env:PR159_S8_BKEY}': 1\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]",
							env:     map[string]string{"PR159_S8_BKEY": "sec\tbatch_k"},
							wantSub: "has invalid keys: [REDACTED]",
							secrets: []string{"sec\tbatch_k", "batch_k"},
						},
					} {
						t.Run(vtc.name, func(t *testing.T) {
							for k, v := range vtc.env {
								t.Setenv(k, v)
							}
							p := filepath.Join(t.TempDir(), vtc.name+".yaml")
							if err := os.WriteFile(p, []byte(vtc.yml), 0o600); err != nil {
								t.Fatalf("write: %v", err)
							}
							err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
							if err == nil || !strings.Contains(err.Error(), vtc.wantSub) {
								t.Fatalf("%s: validateRunConfig = %v, want %q", vtc.name, err, vtc.wantSub)
							}
							for _, sec := range vtc.secrets {
								if strings.Contains(err.Error(), sec) {
									t.Fatalf("%s leaked %q in %q", vtc.name, sec, err.Error())
								}
							}
						})
					}

					t.Run("keys_containing_has_invalid_keys_marker_do_not_truncate_lookup", func(t *testing.T) {
						spoofQuoted := `traces.labels key "sec_prefix has invalid keys: sec_suffix" must start with a lowercase letter`
						spoofBracketed := `* 'traces.labels[sec_prefix has invalid keys: sec_suffix]' expected type 'string', got unconvertible type '[]interface {}'`
						spoofSingleQuoted := `* 'traces.labels[sec' has invalid keys: sec_suffix]' expected type 'string', got unconvertible type '[]interface {}'`
						if idx := findUnquotedInvalidKeysMarker(spoofQuoted); idx >= 0 {
							t.Fatalf("findUnquotedInvalidKeysMarker(%q) = %d, want -1", spoofQuoted, idx)
						}
						if idx := findUnquotedInvalidKeysMarker(spoofBracketed); idx >= 0 {
							t.Fatalf("findUnquotedInvalidKeysMarker(%q) = %d, want -1", spoofBracketed, idx)
						}
						if idx := findUnquotedInvalidKeysMarker(spoofSingleQuoted); idx >= 0 {
							t.Fatalf("findUnquotedInvalidKeysMarker(%q) = %d, want -1", spoofSingleQuoted, idx)
						}
						if idx := findUnquotedInvalidKeysMarker(`* 'traces' has invalid keys: a, b`); idx < 0 {
							t.Fatal("findUnquotedInvalidKeysMarker(real marker) = -1, want >= 0")
						}

						for _, tokCase := range []struct {
							name string
							line string
							want string
						}{
							{name: "double_quoted_marker_key", line: spoofQuoted, want: "sec_prefix has invalid keys: sec_suffix"},
							{name: "bracketed_marker_key", line: spoofBracketed, want: "sec_prefix has invalid keys: sec_suffix"},
						} {
							t.Run("extractLineLookupTokens/"+tokCase.name, func(t *testing.T) {
								toks := make(map[string]struct{})
								extractLineLookupTokens(tokCase.line, func(tok string) {
									toks[tok] = struct{}{}
								})
								if _, ok := toks[tokCase.want]; !ok {
									t.Fatalf("extractLineLookupTokens(%q) missed %q in %v", tokCase.line, tokCase.want, toks)
								}
							})
						}

						for _, target := range []string{"labels", "traces:\n      labels"} {
							prefix := "labels"
							if strings.Contains(target, "traces") {
								prefix = "traces.labels"
							}
							for _, ktc := range []struct {
								name    string
								envVal  string
								wantSub string
								secrets []string
							}{
								{
									name:    "validate_marker_in_key",
									envVal:  `"sec_prefix has invalid keys: sec_suffix": ok`,
									wantSub: prefix + ` key [REDACTED] must start with a lowercase letter`,
									secrets: []string{"sec_prefix", "sec_suffix"},
								},
								{
									name:    "validate_sq_marker_in_key",
									envVal:  `"sec' has invalid keys: sec_suffix": ok`,
									wantSub: prefix + ` key [REDACTED] must start with a lowercase letter`,
									secrets: []string{"sec'", "sec_suffix"},
								},
								{
									name:    "confmap_marker_in_key",
									envVal:  `"sec_prefix has invalid keys: sec_suffix": [secret_val]`,
									wantSub: `'` + prefix + `[[REDACTED]]'`,
									secrets: []string{"sec_prefix", "sec_suffix"},
								},
								{
									name:    "confmap_sq_marker_in_key",
									envVal:  `"sec' has invalid keys: sec_suffix": [secret_val]`,
									wantSub: `'` + prefix + `[[REDACTED]]'`,
									secrets: []string{"sec'", "sec_suffix"},
								},
								{
									name:    "validate_marker_collision_with_sibling_key",
									envVal:  "\"sec_prefix has invalid keys: a, foo, b\": ok\n\"foo\": ok",
									wantSub: prefix + ` key [REDACTED] must start with a lowercase letter`,
									secrets: []string{"sec_prefix", "foo"},
								},
								{
									name:    "confmap_marker_collision_with_sibling_key",
									envVal:  "\"sec_prefix has invalid keys: a, foo, b\": [secret_val]\n\"foo\": [secret_val]",
									wantSub: `'` + prefix + `[[REDACTED]]'`,
									secrets: []string{"sec_prefix", "foo"},
								},
							} {
								t.Run(strings.ReplaceAll(prefix, ".", "_")+"/"+ktc.name, func(t *testing.T) {
									t.Setenv("PR159_S9_KEY", ktc.envVal)
									yml := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    %s: '${env:PR159_S9_KEY}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]", target)
									p := filepath.Join(t.TempDir(), ktc.name+".yaml")
									if err := os.WriteFile(p, []byte(yml), 0o600); err != nil {
										t.Fatalf("write: %v", err)
									}
									err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
									if err == nil || !strings.Contains(err.Error(), ktc.wantSub) {
										t.Fatalf("validateRunConfig = %v, want %q", err, ktc.wantSub)
									}
									for _, sec := range ktc.secrets {
										if strings.Contains(err.Error(), sec) {
											t.Fatalf("validateRunConfig leaked %q in %q", sec, err.Error())
										}
									}
								})
							}
						}
					})
				})

				// 4b. Inline YAML submap nested env string preservation & interpolated map-key child paths.
				t.Run("inline_yaml_submap_nested_env_string_preservation", func(t *testing.T) {
					resolvedMapVal, resErr := resolveCollectorEnvYAMLValueWithOptions(
						map[any]any{"${env:PR159_KEY_ENV}": "${env:PR159_NUM_ENV}"},
						"exporters.bigquery.labels",
						func(name string) (string, bool) {
							switch name {
							case "PR159_KEY_ENV":
								return "k", true
							case "PR159_NUM_ENV":
								return "750", true
							default:
								return "", false
							}
						},
						true,
					)
					if resErr != nil {
						t.Fatalf("resolveCollectorEnvYAMLValueWithOptions(map[any]any) = %v, want nil", resErr)
					}
					if mAny, ok := resolvedMapVal.(map[any]any); !ok || mAny["${env:PR159_KEY_ENV}"] != "750" {
						t.Fatalf("resolved map[any]any interpolated key value = %#v (%T), want string \"750\"", resolvedMapVal, resolvedMapVal)
					}

					for _, itc := range []struct {
						name    string
						yml     string
						env     map[string]string
						wantOK  bool
						wantSub string
						secrets []string
					}{
						{
							name:   "labels_nested_env_string_750",
							yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    labels: '${env:PR159_SUB_LBL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
							env:    map[string]string{"PR159_SUB_LBL": "k: ${env:PR159_SUB_NUM}", "PR159_SUB_NUM": "750"},
							wantOK: true,
						},
						{
							name:   "labels_nested_env_indirection_750",
							yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    labels: '${env:PR159_SUB_LBL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
							env:    map[string]string{"PR159_SUB_LBL": "${env:PR159_SUB_INNER}", "PR159_SUB_INNER": "k: ${env:PR159_SUB_NUM}", "PR159_SUB_NUM": "750"},
							wantOK: true,
						},
						{
							name:    "labels_literal_int_750_err",
							yml:     "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    labels: '${env:PR159_SUB_LBL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
							env:     map[string]string{"PR159_SUB_LBL": "k: 750"},
							wantOK:  false,
							wantSub: "expected type 'string', got unconvertible type 'int'",
						},
						{
							name:   "traces_labels_nested_env_string_750",
							yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    traces:\n      labels: '${env:PR159_SUB_LBL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
							env:    map[string]string{"PR159_SUB_LBL": "k: ${env:PR159_SUB_NUM}", "PR159_SUB_NUM": "750"},
							wantOK: true,
						},
						{
							name:   "file_groupby_nested_env_string_750",
							yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/unused:\n    path: /tmp/u-*.json\n    group_by: '${env:PR159_SUB_GB}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
							env:    map[string]string{"PR159_SUB_GB": "enabled: true\nresource_attribute: ${env:PR159_SUB_NUM}", "PR159_SUB_NUM": "750"},
							wantOK: true,
						},
						{
							name:    "file_groupby_literal_int_750_err",
							yml:     "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/unused:\n    path: /tmp/u-*.json\n    group_by: '${env:PR159_SUB_GB}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
							env:     map[string]string{"PR159_SUB_GB": "enabled: true\nresource_attribute: 750"},
							wantOK:  false,
							wantSub: "expected type 'string', got unconvertible type 'int'",
						},
						{
							name:   "debug_output_paths_nested_env_string_750",
							yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused:\n    use_internal_logger: false\n    output_paths: '${env:PR159_SUB_OP}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
							env:    map[string]string{"PR159_SUB_OP": "- ${env:PR159_SUB_NUM}", "PR159_SUB_NUM": "750"},
							wantOK: true,
						},
						{
							name:    "debug_output_paths_literal_int_750_err",
							yml:     "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused:\n    use_internal_logger: false\n    output_paths: '${env:PR159_SUB_OP}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
							env:     map[string]string{"PR159_SUB_OP": "- 750"},
							wantOK:  false,
							wantSub: "expected type 'string', got unconvertible type 'int'",
						},
						{
							name:    "labels_nested_multidoc_rejected",
							yml:     "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    labels: '${env:PR159_SUB_LBL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
							env:     map[string]string{"PR159_SUB_LBL": "k: ${env:PR159_SUB_NUM}", "PR159_SUB_NUM": "750\n---\nSECRET_MULTIDOC"},
							wantOK:  false,
							wantSub: "multi-document YAML in environment variable is not allowed",
							secrets: []string{"SECRET_MULTIDOC"},
						},
					} {
						t.Run(itc.name, func(t *testing.T) {
							for k, v := range itc.env {
								t.Setenv(k, v)
							}
							p := filepath.Join(t.TempDir(), itc.name+".yaml")
							if err := os.WriteFile(p, []byte(itc.yml), 0o600); err != nil {
								t.Fatalf("write: %v", err)
							}
							err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
							if itc.wantOK {
								if err != nil {
									t.Fatalf("validateRunConfig(%s) = %v, want nil", itc.name, err)
								}
								return
							}
							if err == nil || !strings.Contains(err.Error(), itc.wantSub) {
								t.Fatalf("validateRunConfig(%s) = %v, want %q", itc.name, err, itc.wantSub)
							}
							for _, sec := range itc.secrets {
								if strings.Contains(err.Error(), sec) {
									t.Fatalf("validateRunConfig(%s) leaked %q in %q", itc.name, sec, err.Error())
								}
							}
						})
					}
				})

				// 5. Deterministic first error across 200 iterations on inactive exporters (Item 6c).
				t.Setenv("PR159_DET_FILE_BODY", "z_bad: '${file:/nonexistent}'\na_bad: '${env:PR159_CYCLE_A}'\nm_bad: '${unknown:x}'")
				t.Setenv("PR159_CYCLE_A", "${env:PR159_CYCLE_A}")
				detBodyYAML := "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n  file/unused: '${env:PR159_DET_FILE_BODY}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n"
				detBodyPath := filepath.Join(t.TempDir(), "det-body.yaml")
				if err := os.WriteFile(detBodyPath, []byte(detBodyYAML), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				detInlineYAML := "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n  file/unused:\n    path: '${file:/nonexistent}'\n    encoding: '${env:PR159_CYCLE_A}'\n    format: '${bad:x}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n"
				detInlinePath := filepath.Join(t.TempDir(), "det-inline.yaml")
				if err := os.WriteFile(detInlinePath, []byte(detInlineYAML), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				for _, detTC := range []struct {
					name string
					path string
				}{
					{name: "body_from_env", path: detBodyPath},
					{name: "inline_fields", path: detInlinePath},
				} {
					t.Run("determinism_"+detTC.name, func(t *testing.T) {
						var firstErr string
						c := baseCfg(t, detTC.path)
						for iter := range 200 {
							err := validateRunConfig(t.Context(), &c, nil)
							if err == nil {
								t.Fatalf("iter %d: expected error", iter)
							}
							if iter == 0 {
								firstErr = err.Error()
							} else if err.Error() != firstErr {
								t.Fatalf("iter %d: non-deterministic error %q != first %q", iter, err.Error(), firstErr)
							}
						}
					})
				}
			})

			t.Run("otelcol_binary_validate_parity_debug_file_and_nested_env", func(t *testing.T) {
				collectorBin := findCollectorDistBinary(t)
				for _, ptc := range []struct {
					name   string
					yml    string
					env    map[string]string
					wantOK bool
				}{
					{
						name:   "debug_verbosity_null",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused:\n    verbosity: null\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						wantOK: true,
					},
					{
						name:   "debug_verbosity_empty",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused:\n    verbosity:\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						wantOK: true,
					},
					{
						name:   "debug_verbosity_env_body_null",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused: '${env:PR159_DBG_NULL_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						env:    map[string]string{"PR159_DBG_NULL_BODY": "{verbosity: null}"},
						wantOK: true,
					},
					{
						name:   "debug_verbosity_numeric_1",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused:\n    verbosity: 1\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						wantOK: true,
					},
					{
						name:   "debug_verbosity_numeric_neg1_err",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused:\n    verbosity: -1\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						wantOK: false,
					},
					{
						name:   "debug_verbosity_numeric_3_err",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused:\n    verbosity: 3\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						wantOK: false,
					},
					{
						name:   "file_env_dir_perm_750",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/unused:\n    path: /tmp/u.json\n    create_directory: true\n    directory_permissions: '${env:PR159_MODE}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						env:    map[string]string{"PR159_MODE": "750"},
						wantOK: true,
					},
					{
						name:   "file_inline_int_dir_perm_750_err",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/unused:\n    path: /tmp/u.json\n    create_directory: true\n    directory_permissions: 750\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						wantOK: false,
					},
					{
						name:   "bigquery_env_body_nested_flag_true",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:PR159_PARITY_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						env:    map[string]string{"PR159_PARITY_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nredaction:\n  enabled: '${env:PR159_PARITY_FLAG}'", "PR159_PARITY_FLAG": "true"},
						wantOK: true,
					},
					{
						name:   "bigquery_env_body_nested_flag_bad",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:PR159_PARITY_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						env:    map[string]string{"PR159_PARITY_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nredaction:\n  enabled: '${env:PR159_PARITY_FLAG}'", "PR159_PARITY_FLAG": "notabool"},
						wantOK: false,
					},
					{
						name:   "labels_inline_nested_env_string_750",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    labels: '${env:PR159_PARITY_LBL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						env:    map[string]string{"PR159_PARITY_LBL": "k: ${env:PR159_PARITY_NUM}", "PR159_PARITY_NUM": "750"},
						wantOK: true,
					},
					{
						name:   "labels_inline_literal_int_750_err",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    labels: '${env:PR159_PARITY_LBL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						env:    map[string]string{"PR159_PARITY_LBL": "k: 750"},
						wantOK: false,
					},
					{
						name:   "traces_labels_inline_nested_env_string_750",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    traces:\n      labels: '${env:PR159_PARITY_LBL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						env:    map[string]string{"PR159_PARITY_LBL": "k: ${env:PR159_PARITY_NUM}", "PR159_PARITY_NUM": "750"},
						wantOK: true,
					},
					{
						name:   "file_groupby_inline_nested_env_string_750",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/unused:\n    path: /tmp/u-*.json\n    group_by: '${env:PR159_PARITY_GB}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						env:    map[string]string{"PR159_PARITY_GB": "enabled: true\nresource_attribute: ${env:PR159_PARITY_NUM}", "PR159_PARITY_NUM": "750"},
						wantOK: true,
					},
					{
						name:   "file_groupby_inline_literal_int_750_err",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/unused:\n    path: /tmp/u-*.json\n    group_by: '${env:PR159_PARITY_GB}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						env:    map[string]string{"PR159_PARITY_GB": "enabled: true\nresource_attribute: 750"},
						wantOK: false,
					},
					{
						name:   "debug_output_paths_inline_nested_env_string_750",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused:\n    use_internal_logger: false\n    output_paths: '${env:PR159_PARITY_OP}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						env:    map[string]string{"PR159_PARITY_OP": "- ${env:PR159_PARITY_NUM}", "PR159_PARITY_NUM": "750"},
						wantOK: true,
					},
					{
						name:   "debug_output_paths_inline_literal_int_750_err",
						yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused:\n    use_internal_logger: false\n    output_paths: '${env:PR159_PARITY_OP}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
						env:    map[string]string{"PR159_PARITY_OP": "- 750"},
						wantOK: false,
					},
				} {
					t.Run(ptc.name, func(t *testing.T) {
						for k, v := range ptc.env {
							t.Setenv(k, v)
						}
						p := filepath.Join(t.TempDir(), ptc.name+".yaml")
						if err := os.WriteFile(p, []byte(ptc.yml), 0o600); err != nil {
							t.Fatalf("write: %v", err)
						}
						cmd := exec.CommandContext(t.Context(), collectorBin, "validate", "--config="+p)
						out, otelErr := cmd.CombinedOutput()
						tbErr := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
						if ptc.wantOK {
							if otelErr != nil {
								t.Fatalf("otelcol-bq validate failed unexpectedly: %v (%s)", otelErr, out)
							}
							if tbErr != nil {
								t.Fatalf("validateRunConfig failed unexpectedly: %v", tbErr)
							}
						} else {
							if otelErr == nil {
								t.Fatalf("otelcol-bq validate succeeded unexpectedly")
							}
							if tbErr == nil {
								t.Fatalf("validateRunConfig succeeded unexpectedly")
							}
						}
					})
				}
			})
		})
	})

	t.Run("custom_distribution_allowlist_contract", func(t *testing.T) {
		okYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  custom/a: {}
  "debug /a": {}
  "nop /a": {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		okPath := filepath.Join(t.TempDir(), "custom-allowlist-ok.yaml")
		if err := os.WriteFile(okPath, []byte(okYAML), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		c := baseCfg(t, okPath)
		rwOut, _, rwErr := rewriteCollectorLoopbackConfig([]byte(okYAML), c, "logs", ep)
		if rwErr != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(canonical custom + allowlisted non-canonical) = %v, want nil", rwErr)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(rwOut, &doc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if exps, _ := doc["exporters"].(map[string]any); len(exps) != 1 || exps["bigquery"] == nil {
			t.Fatalf("rewritten exporters = %+v, want only bigquery", exps)
		}

		badYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "custom /a": {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		badPath := filepath.Join(t.TempDir(), "custom-noncanonical-bad.yaml")
		if err := os.WriteFile(badPath, []byte(badYAML), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, _, err := rewriteCollectorLoopbackConfig([]byte(badYAML), baseCfg(t, badPath), "logs", ep); err == nil || !strings.Contains(err.Error(), "must use canonical component ID") {
			t.Fatalf("rewriteCollectorLoopbackConfig(non-canonical custom /a) = %v, want must use canonical component ID", err)
		}
	})
}
