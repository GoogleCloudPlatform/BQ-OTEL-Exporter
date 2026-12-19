// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"slices"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func TestPrometheusAlertsPerAggregationGroupLabels(t *testing.T) {
	metadataYAML := testsupport.NormalizeEOL(testsupport.ReadRepoText(t, "metadata.yaml"))
	md, err := dashDecodeMetadata(dashFileSet{"metadata.yaml": metadataYAML})
	if err != nil {
		t.Fatalf("dashDecodeMetadata: %v", err)
	}

	annotations := map[string]string{
		"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.job }})",
		"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
	}

	cases := []struct {
		name          string
		expr          string
		annotations   map[string]string
		wantSub       string
		wantAllSubs   []string
		forbidSub     string
		forbidAllSubs []string
	}{
		{
			name: "valid cross-metric join where each aggregation uses only its own attributes",
			expr: `(
				sum by (job, instance, match_type) (
					rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])
				)
				/ on(job, instance) group_left()
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.match_type }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid postfix by where each aggregation uses only its own attributes",
			expr: `(
				sum(rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])) by (job, instance, match_type)
				/ on(job, instance) group_left()
				sum(rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])) by (job, instance)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.match_type }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid mixed helper and BigQuery join where only helper metric groups by exporter",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance) group_left()
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.exporter }}, {{ $labels.data_type }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid helper metric join on exporter",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.exporter }}, {{ $labels.data_type }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid aggregation with comment inside by clause and string literal containing hash",
			expr: `sum by (job, # ignore ) comment
				instance, signal) (
				label_replace(
					rate({__name__=~"otelcol_exporter_bigquery_offload_dedup_hits(_total)?"}[5m]),
					'tag', '# by (bogus)', 'signal', '(.*)'
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.signal }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid aggregation with double-quoted, single-quoted paren, backtick, and escaped quotes",
			expr: `sum by (job, instance, signal) (
				label_replace(
					label_replace(
						label_replace(
							rate({__name__=~"otelcol_exporter_bigquery_offload_dedup_hits(_total)?"}[5m]),
							"tag1", "by (bogus) \" escaped )", "signal", "(.*)"
						),
						'tag2', ')', 'signal', '(.*)'
					),
					` + "`tag3`" + `, ` + "`by (bogus) # not comment )`" + `, ` + "`signal`" + `, ` + "`(.*)`" + `
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.signal }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name:        "rejects detached by clause with no aggregation operand",
			expr:        `rate({__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}[5m]) > 0 + by (job)`,
			annotations: annotations,
			wantSub:     "has no aggregation operand",
		},
		{
			name: "rejects prefix by using label only present on the other metric in a join",
			expr: `(
				sum by (job, instance, match_type) (
					rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])
				)
				/ on(job, instance)
				sum by (job, instance, match_type) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "match_type"`,
		},
		{
			name: "rejects first operand grouping by label only present on second metric",
			expr: `(
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])
				)
				/ on(job, instance)
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "class"`,
		},
		{
			name: "rejects uppercase BY using label only present on the other metric",
			expr: `(
				sum by (job, instance, match_type) (
					rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])
				)
				/ ON(job, instance)
				sum BY (job, instance, match_type) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "match_type"`,
		},
		{
			name: "rejects postfix by using label only present on the other metric in a join",
			expr: `(
				sum(rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])) by (job, instance, match_type)
				/ on(job, instance)
				sum(rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])) by (job, instance, match_type)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "match_type"`,
			forbidSub:   "has no aggregation operand",
		},
		{
			name: "rejects BigQuery metric grouping by exporter in mixed helper join",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance)
				sum by (job, instance, exporter) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "exporter"`,
		},
		{
			name: "rejects mixed helper and BigQuery join using on(..., exporter)",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter)
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "exporter"`,
		},
		{
			name: "rejects mixed helper and BigQuery join using uppercase ON(..., exporter)",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ ON(job, instance, exporter)
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "exporter"`,
		},
		{
			name:        "rejects negated __name__ matcher alongside valid selector",
			expr:        `{__name__=~"otelcol_exporter_bigquery_unresolved_results"} + {__name__!~"otelcol_exporter_bigquery_bogus_metric_total"}`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects quoted metric name after label matcher alongside canonical selector",
			expr:        `{__name__=~"otelcol_exporter_bigquery_unresolved_results"} or {job="collector", "otelcol_exporter_bigquery_unknown"}`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects single-quoted metric name after label matcher",
			expr:        `{__name__=~"otelcol_exporter_bigquery_unresolved_results"} or {job='collector', 'otelcol_exporter_bigquery_unknown'}`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects backticked metric name after label matcher",
			expr:        "{__name__=~\"otelcol_exporter_bigquery_unresolved_results\"} or {job=`collector`, `otelcol_exporter_bigquery_unknown`}",
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects Prometheus 3 quoted __name__ after label matcher",
			expr:        `{__name__=~"otelcol_exporter_bigquery_unresolved_results"} or {job="collector", "__name__"="otelcol_exporter_bigquery_unknown"}`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects escaped quote inside non-canonical selector alongside valid selector",
			expr:        `{__name__=~"otelcol_exporter_bigquery_unresolved_results"} or {__name__=~"otelcol_exporter_bigquery_bogus", reason="a\"b"}`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects escaped quote inside sole selector",
			expr:        `rate({__name__=~"otelcol_exporter_bigquery_bogus", reason="a\"b"}[5m]) > 0`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name: "rejects comment inside selector braces",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", # comment
				class="quota_exhausted"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     "expr contains no",
		},
		{
			name: "valid join ignores commented-out selector for different metric",
			expr: `(
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
				)
				/ on(job, instance, class)
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}[5m])
				)
			) > 0
			# rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.class }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid rule ignores commented-out selector in by count check",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
			) > 0
			# {__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.class }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid rule allows comment between rate( and selector",
			expr: `sum by (job, instance, class) (
				rate( # comment
					{__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.class }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name:        "rejects counter whose only rate( is inside a comment",
			expr:        "# rate(\n{__name__=~\"otelcol_exporter_bigquery_retries(_total)?\"}[5m])",
			annotations: annotations,
			wantSub:     "must be wrapped in rate",
		},
		{
			name: "rejects commented-out selector from authorizing grouping label on live metric",
			expr: `(
				sum by (job, instance, exporter) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
					# {__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}
				)
				/ on(job, instance)
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "exporter"`,
		},
		{
			name: "valid rule ignores selector inside string literal",
			expr: `sum by (job, instance, signal) (
				label_replace(
					rate({__name__=~"otelcol_exporter_bigquery_offload_dedup_hits(_total)?"}[5m]),
					"tag", '{__name__=~"otelcol_exporter_queue_size"}', "signal", "(.*)"
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.signal }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "rejects single-quoted string selector from authorizing grouping label on live metric",
			expr: `sum by (job, instance, exporter) (
				label_replace(
					rate({__name__=~"otelcol_exporter_bigquery_offload_dedup_hits(_total)?"}[5m]),
					"tag", '{__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}', "signal", "(.*)"
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "exporter"`,
		},
		{
			name: "rejects on(..., data_type) when LHS max by drops data_type",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects on(..., data_type) when RHS postfix by drops data_type",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				(max({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) by (job, instance, exporter) > 0)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects on(..., exporter) when nested outer aggregation drops exporter",
			expr: `(
				sum by (job, instance) (
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "exporter", which is dropped by aggregation`,
		},
		{
			name: "rejects on(job, instance) when operand uses bare aggregation without by",
			expr: `(
				max({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance)
				max by (job, instance) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "job", which is dropped by aggregation`,
		},
		{
			name: "valid multi-join expression where first join uses data_type and second drops to job, instance",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter, data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				) > 0
			)
			and on(job, instance)
			(
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				) > 0
			)`,
			annotations: annotations,
		},
		{
			name: "valid join preserves all input labels through topk by",
			expr: `(
				topk by (job, instance) (1, max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid join preserves all input labels through bare topk, bottomk, limitk, and limit_ratio",
			expr: `(
				topk(1, max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
				/ on(job, instance, exporter, data_type)
				bottomk(1, limitk(5, limit_ratio(0.5, max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}))))
			) > 0`,
			annotations: annotations,
		},
		{
			name: "rejects on(..., data_type) when topk wraps max by that dropped data_type",
			expr: `(
				topk(1, max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects on(..., data_type) when operand uses without (data_type)",
			expr: `(
				max without (data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid histogram join retains le when not wrapped in histogram_quantile",
			expr: `(
				sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				)
				/ on(job, instance, signal, le)
				sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				)
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid histogram_quantile join on retained grouping labels",
			expr: `(
				histogram_quantile(0.95, sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				))
				/ on(job, instance, signal)
				histogram_quantile(0.50, sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				))
			) > 0`,
			annotations: annotations,
		},
		{
			name: "rejects on(..., le) when sum by drops le before histogram_quantile",
			expr: `(
				histogram_quantile(0.95, sum by (job, instance, signal) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				))
				/ on(job, instance, signal, le)
				sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "le", which is dropped by aggregation`,
		},
		{
			name: "rejects on(..., le) when histogram_quantile drops le",
			expr: `(
				histogram_quantile(0.95, sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				))
				/ on(job, instance, signal, le)
				sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "le", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when inner on(job, instance, exporter) strips data_type",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when one or branch omits data_type",
			expr: `(
				(
					sum by (job, instance, exporter) (
						rate({__name__=~"otelcol_exporter_enqueue_failed_spans(_total)?", exporter=~"bigquery(/.*)?"}[5m])
					) > 0
				)
				or
				(
					(
						max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
						/
						(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0)
					) > 0.80
				)
			)
			and on(job, instance, exporter, data_type)
			(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0)`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "data_type"`,
		},
		{
			name: "rejects outer on(..., data_type) when one or branch drops data_type by aggregation",
			expr: `(
				(
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
				)
				or
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
				)
			)
			and on(job, instance, exporter, data_type)
			(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0)`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid outer on(..., data_type) when both or branches keep data_type",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
				)
				or
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0
				)
			)
			and on(job, instance, exporter, data_type)
			(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0)`,
			annotations: annotations,
		},
		{
			name: "rejects outer on(..., data_type) when group_left(data_type) copies from RHS that dropped data_type",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter) group_left(data_type)
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when group_left(data_type) copies from RHS without declared data_type",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter) group_left(data_type)
					sum by (job, instance, exporter) (
						rate({__name__=~"otelcol_exporter_enqueue_failed_spans(_total)?", exporter=~"bigquery(/.*)?"}[5m])
					)
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "data_type"`,
		},
		{
			name: "rejects outer on(..., data_type) when group_right(data_type) copies from LHS that dropped data_type",
			expr: `(
				(
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter) group_right(data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when group_right(data_type) copies from LHS without declared data_type",
			expr: `(
				(
					sum by (job, instance, exporter) (
						rate({__name__=~"otelcol_exporter_enqueue_failed_spans(_total)?", exporter=~"bigquery(/.*)?"}[5m])
					)
					/ on(job, instance, exporter) group_right(data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "data_type"`,
		},
		{
			name: "valid outer on(..., data_type) when group_left(data_type) copies surviving data_type from RHS",
			expr: `(
				(
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter) group_left(data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid outer on(..., data_type) when group_right(data_type) copies surviving data_type from LHS",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter) group_right(data_type)
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid rule joins on(job, instance) with bare up metric",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) (up == 1)`,
			annotations: annotations,
		},
		{
			name: "rejects on(job, instance, exporter) against bare up metric",
			expr: `max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
			and on(job, instance, exporter) (up == 1)`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "exporter"`,
			forbidSub:   `joins on undeclared label "job"`,
		},
		{
			name:        "rejects un-rated counter after CR-terminated comment",
			expr:        "sum by (job, instance, class) (rate({__name__=~\"otelcol_exporter_bigquery_retries(_total)?\"}[5m])) > 0 # note\r or sum by (job, instance, class) ({__name__=~\"otelcol_exporter_bigquery_offload_errors(_total)?\"}) > 0",
			annotations: annotations,
			wantSub:     "must be wrapped in rate",
		},
		{
			name:        "rejects dropped-key join after CR-terminated comment",
			expr:        `# note` + "\r" + `(max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) / on(job, instance, exporter, data_type) max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name:        "valid rule allows rate( after CR-terminated comment",
			expr:        "sum by (job, instance, class) (\n# note\rrate({__name__=~\"otelcol_exporter_bigquery_retries(_total)?\"}[5m])\n) > 0",
			annotations: annotations,
		},
		{
			name: "rejects malformed missing RHS on join instead of silently skipping parser",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
			) > 0`,
			annotations: annotations,
			wantSub:     "could not parse PromQL expression",
		},
		{
			name: "rejects unhandled offset duration expression before dropped-key join",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"} offset (5m))
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     "could not parse PromQL expression",
		},
		{
			name: "rejects outer on(..., data_type) when inner ignoring(data_type) strips data_type",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ ignoring(data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when and LHS dropped data_type while RHS kept it",
			expr: `(
				(
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					and on(job, instance, exporter)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				and on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when unless LHS dropped data_type while RHS kept it",
			expr: `(
				(
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					unless on(job, instance, exporter)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				and on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid and binds tighter than or when trailing or branch omits data_type",
			expr: `max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
			and on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0
			or
			sum by (job, instance, exporter) (
				rate({__name__=~"otelcol_exporter_enqueue_failed_spans(_total)?", exporter=~"bigquery(/.*)?"}[5m])
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid or followed by tighter and on(..., data_type) when leading or branch omits data_type",
			expr: `sum by (job, instance, exporter) (
				rate({__name__=~"otelcol_exporter_enqueue_failed_spans(_total)?", exporter=~"bigquery(/.*)?"}[5m])
			) > 0
			or
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
			and on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0`,
			annotations: annotations,
		},
		{
			name: "valid join handles offset, negative @ timestamp, @ start(), and bool modifier",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"} offset 5m @ -60) > bool 0
			)
			/ on(job, instance, exporter, data_type)
			(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"} @ start()) > bool 0
			)`,
			annotations: annotations,
		},
		{
			name: "rejects dropped-key join after offset, @ timestamp, and bool modifier",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"} offset 5m) > bool 0
			)
			/ on(job, instance, exporter, data_type)
			(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"} @ 1700000000) > bool 0
			)`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects dropped-key join through scalar-op-vector LHS",
			expr: `(
				(1 - max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid join through scalar-op-vector LHS",
			expr: `(
				(1 - max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
		},
		{
			name: "rejects uppercase ON(..., data_type) when uppercase MAX BY drops data_type",
			expr: `(
				MAX BY (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ ON(job, instance, exporter, data_type)
				MAX BY (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid_scrape_samples_scraped_join_on_job_instance",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) (scrape_samples_scraped > 0)`,
			annotations: annotations,
		},
		{
			name: "valid_scrape_duration_seconds_post_relabel_and_series_added_joins",
			expr: `(
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				) > 0
				and on(job, instance) (scrape_duration_seconds > 0)
			)
			and on(job, instance)
			(
				(scrape_samples_post_metric_relabeling > 0)
				and on(job, instance)
				(sum by (job, instance) (rate(scrape_series_added[5m])) >= 0)
			)`,
			annotations: annotations,
		},
		{
			name: "rejects_scrape_duration_seconds_join_on_exporter",
			expr: `max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
			and on(job, exporter) (scrape_duration_seconds > 0)`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "exporter"`,
			forbidSub:   `joins on undeclared label "job"`,
		},
		{
			name: "rejects_unknown_bare_metric_join_on_job_instance",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) (unknown_metric > 0)`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_scrape_series_aggregated_dropping_instance",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) (max by (job) (scrape_duration_seconds) > 0)`,
			annotations: annotations,
			wantSub:     `joins on label "instance", which is dropped by aggregation`,
		},
		{
			name: "rejects_or_absent_missing_pinned_equality_labels",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				or
				absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
			)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_regex_matcher_on_join_key",
			expr: `(
				absent({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", job="c", signal=~".+"})
				/ on(job, signal)
				max by (job, signal) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `joins on undeclared label "signal"`,
			forbidSub: `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_over_aggregated_argument",
			expr: `absent(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_duplicate_equality_matcher",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", job="a", job="b", signal="spans"})
			/ on(job, signal)
			max by (job, signal) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `joins on undeclared label "job"`,
			forbidSub: `joins on undeclared label "signal"`,
		},
		{
			name: "valid_absent_preserves_four_unique_equality_labels",
			expr: `absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "valid_absent_over_time_preserves_four_unique_equality_labels",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "rejects_absent_over_time_on_subquery",
			expr: `absent_over_time(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})[5m:1m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_absent_over_rate_wrapped_selector",
			expr: `absent(rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", class="unavailable"}[5m]))
			/ on(job, class)
			sum by (job, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_over_label_replace_wrapped_selector",
			expr: `absent(label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", job="c", signal="spans"}, "tag", "x", "signal", "(.*)"))
			/ on(job, signal)
			max by (job, signal) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `joins on undeclared label "job"`,
		},
		{
			name: "rejects_without_quoted_data_type_on_outer_join",
			expr: `(
				max without ("data_type") ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects_ignoring_quoted_data_type_on_outer_join",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ ignoring("data_type")
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid_by_quoted_job_instance_and_mixed_quotes",
			expr: `(
				sum by ("job", "instance") (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
				/ on('job', ` + "`instance`" + `)
				sum by ('job', ` + "`instance`" + `) (
					rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
		},
		{
			name: "rejects_without_escaped_hex_quoted_data_type_on_outer_join",
			expr: `(
				max without ("data\x5ftype") ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects_by_quoted_undeclared_label",
			expr: `sum by ("job", "instance", "bogus") (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "bogus"`,
		},
		{
			name: "rejects_by_empty_quoted_label",
			expr: `sum by ("") (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name: "rejects_without_single_quoted_and_backtick_data_type",
			expr: `(
				(
					max without ('data_type') ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter, data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				or
				(
					max without (` + "`data_type`" + `) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter, data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects_absent_equality_followed_by_regex_matcher",
			expr: `absent({__name__=~"otelcol_exporter_queue_size", exporter="bigquery", exporter=~"bigquery(/.*)?", job="c", instance="i", data_type="spans"})
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "exporter"`,
			forbidSub:   `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_equality_followed_by_not_equal_matcher",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", job="c", job!="d", signal="spans"})
			/ on(job, signal)
			max by (job, signal) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `joins on undeclared label "job"`,
			forbidSub: `joins on undeclared label "signal"`,
		},
		{
			name: "rejects_absent_empty_equality_value",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", job="", signal="spans"})
			/ on(job, signal)
			max by (job, signal) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `joins on undeclared label "job"`,
			forbidSub: `joins on undeclared label "signal"`,
		},
		{
			name: "valid_absent_and_absent_over_time_on_counter_selectors",
			expr: `(
				absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"})
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)
			or
			(
				absent_over_time({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m])
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_absent_on_histogram_selector",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket", job="c", instance="i", signal="spans"})
			/ on(job, instance, signal)
			sum by (job, instance, signal) (rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_absent_over_time_multiline_range",
			expr: `absent_over_time(
				{__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m]
			)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "rejects_absent_over_time_multiline_zero_duration",
			expr: `absent_over_time(
				{__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[0s]
			)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [0s]`,
		},
		{
			name: "rejects_absent_over_time_direct_selector_subquery",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m:1m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_absent_over_time_missing_range",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent_over_time() on otelcol_exporter_queue_size requires a range duration`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_with_range_selector",
			expr: `absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent() on otelcol_exporter_queue_size requires an instant vector and must not take a range selector`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "valid_absent_parenthesized_selector",
			expr: `absent(({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "rejects_absent_unary_negated_selector",
			expr: `absent(-{__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_fallback_on_clause_with_quoted_undeclared_label_after_parse_failure",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"} offset (5m))
				/ on("job", "bogus")
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`joins on undeclared label "bogus"`,
			},
		},
		{
			name: "rejects_absent_over_unrated_counter_comparison",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"} > 0)
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
		},
		{
			name: "rejects_absent_over_time_bogus_range_duration",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[bogus])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [bogus]`,
		},
		{
			name: "rejects_absent_over_time_empty_range_duration",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration []`,
		},
		{
			name: "rejects_absent_over_time_zero_duration_with_offset",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[0s] offset 1m)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [0s]`,
		},
		{
			name: "rejects_absent_over_time_over_aggregated_instant_vector",
			expr: `absent_over_time(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent_over_time() requires a single range vector or subquery argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_over_aggregated_subquery",
			expr: `absent(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})[5m:1m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent() requires a single instant vector argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_over_ranged_up_metric",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) absent(up[5m])`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent() requires a single instant vector argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_over_time_over_instant_up_metric",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) absent_over_time(up)`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent_over_time() requires a single range vector or subquery argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_over_scalar_comparison_gt",
			expr: `absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"} > 0)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_over_scalar_comparison_eq",
			expr: `absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"} == 1)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_over_scalar_mul_lhs",
			expr: `absent(2 * {__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_over_time_over_range_scalar_comparison",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m] > 0)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`binary operator ">" cannot take a range vector operand`,
				`absent_over_time() requires a single range vector or subquery argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_or_absent_over_scalar_comparison",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})
				or
				absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"} > 0)
			)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "valid_absent_counter_with_offset_and_at_start",
			expr: `(
				absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"} offset 5m)
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)
			or
			(
				absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"} @ start())
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_absent_counter_at_arithmetic_expr",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"} @ 1-1)
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_by_label_dropped_by_inner_and_operator",
			expr: `sum by (job, instance, data_type) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				and on(job, instance)
				{__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "data_type"`,
		},
		{
			name: "rejects_by_label_dropped_by_inner_aggregation",
			expr: `max by (job, instance, data_type) (
				max by (job, instance) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects_annotation_referencing_label_dropped_by_outer_by",
			expr: `sum by (job, instance) (
				max by (job, instance, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.data_type }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `annotation summary references {{ $labels.data_type }}, which is not preserved`,
		},
		{
			name: "rejects_absent_over_time_subquery_zero_step",
			expr: `absent_over_time(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})[5m:0s])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [5m:0s]`,
		},
		{
			name: "rejects_absent_over_time_subquery_zero_range",
			expr: `absent_over_time(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})[0s:1m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [0s:1m]`,
		},
		{
			name: "rejects_absent_over_time_subquery_bogus_step",
			expr: `absent_over_time(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})[5m:bogus])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [5m:bogus]`,
		},
		{
			name: "valid_absent_over_time_compound_duration_trailing_space",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[1h30m] )
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "valid_absent_over_time_counter_compound_duration_trailing_space",
			expr: `absent_over_time({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[1h30m] )
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_without_single_quoted_hex_escape_data_type",
			expr: `(
				max without ('data\x5ftype') ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects_by_leading_comma",
			expr: `sum by (,job) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name: "rejects_by_consecutive_commas",
			expr: `sum by (job,,instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name:        "rejects_colon_prefixed_absent_over_unrated_counter",
			expr:        `job:absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?"})`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
		},
		{
			name: "valid_multiline_avg_over_time_on_backpressure_gauge",
			expr: `max by (job, instance, signal, table) (
				avg_over_time(
					{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_multiline_rate_on_backpressure_gauge",
			expr: `max by (job, instance, signal, table) (
				rate(
					{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_increase_with_offset_and_at_on_backpressure_gauge",
			expr: `max by (job, instance, signal, table) (
				increase(
					{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m] offset 5m @ start()
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_bare_range_vector_in_aggregation_on_gauge",
			expr: `max by (job, instance, signal, table) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `aggregation max() cannot take a range vector operand`,
		},
		{
			name:        "rejects_bare_range_vector_at_top_level",
			expr:        `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]`,
			annotations: map[string]string{},
			wantSub:     `expression cannot evaluate to a bare range vector`,
		},
		{
			name: "valid_multiline_max_over_time_on_updown_metric",
			expr: `sum by (job, instance) (
				max_over_time(
					{__name__=~"otelcol_exporter_bigquery_unresolved_results"}[5m]
				)
			) > 0`,
			annotations: annotations,
		},
		{
			name: "rejects_irate_on_updown_metric",
			expr: `sum by (job, instance) (
				irate({__name__=~"otelcol_exporter_bigquery_unresolved_results"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_unresolved_results is an updown and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_increase_parenthesized_selector_on_updown_metric",
			expr: `sum by (job, instance) (
				increase(({__name__=~"otelcol_exporter_bigquery_unresolved_results"}[5m]))
			) > 0`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_unresolved_results is an updown and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_rate_with_space_on_updown_metric",
			expr: `sum by (job, instance) (
				rate ({__name__=~"otelcol_exporter_bigquery_unresolved_results"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_unresolved_results is an updown and must not be wrapped in rate() or increase()`,
		},
		{
			name: "valid_irate_and_offset_rate_on_counter_metrics",
			expr: `(
				sum by (job, instance) (
					irate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
				+
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m] offset 1m)
				)
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid_deriv_and_predict_linear_on_gauge_metrics",
			expr: `(
				max by (job, instance, signal, table) (
					deriv({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
				)
				+
				max by (job, instance, signal, table) (
					predict_linear({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m], 300)
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_increase_parenthesized_selector_on_gauge_metric",
			expr: `max by (job, instance, signal, table) (
				increase(({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]))
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_instant_vector_func_with_range_vector_argument",
			expr: `max by (job, instance, signal, table) (
				abs({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `function abs() cannot take a range vector argument`,
		},
		{
			name: "valid_rate_with_range_offset_and_at_in_both_orders",
			expr: `(
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[1h30m] offset 1m @ 100)
				)
				+
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ start() offset -5m)
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_rate_selector_offset_before_range",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"} offset 1h[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_range_then_offset_then_range",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset 1h[1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_repeated_ranges",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m][1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_repeated_offsets",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset 1m offset 2m)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_repeated_at_modifiers",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ 100 @ 200)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_range_after_at_modifier",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"} @ 100[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_invalid_unit_order_duration",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[1m1h])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid range duration [1m1h]`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_invalid_offset_duration",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset 1m1h)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid offset duration`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_loose_offset_token",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset bogus)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid offset duration`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_call_with_extra_argument",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m], 1)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`rate() requires a single range vector argument`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_call_with_trailing_non_subquery_range",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m])[1m]
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`ranges only allowed for vector selectors`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_call_with_trailing_offset_modifier",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m]) offset 1m
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_absent_selector_repeated_offsets",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"} offset 1m offset 2m)
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_call_without_range",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`rate() requires a single range vector argument`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_non_numeric_at_timestamp",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ yesterday)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid @ timestamp`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_nan_at_timestamp",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ NaN)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid @ timestamp`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_inf_at_timestamp",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ Inf)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid @ timestamp`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "valid_max_over_time_subquery_on_gauge_avg_over_time",
			expr: `max by (job, instance, signal, table) (
				max_over_time(
					avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m]
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_max_over_time_subquery_over_rated_counter",
			expr: `max by (job, instance, class) (
				max_over_time(
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m])[1h:1m]
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_rate_subquery_over_counter_comparison",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?"} > 0)[10m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_rate_subquery_over_counter_aggregation",
			expr: `sum by (job, instance, class) (
				rate(sum by (job, instance, class) ({__name__=~"otelcol_exporter_bigquery_retries(_total)?"})[10m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_subquery_inside_aggregation",
			expr: `max by (job, instance, signal, table) (
				avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m]
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `aggregation max() cannot take a range vector operand`,
		},
		{
			name:        "rejects_subquery_at_top_level",
			expr:        `avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m]`,
			annotations: map[string]string{},
			wantSub:     `expression cannot evaluate to a bare range vector`,
		},
		{
			name: "rejects_subquery_in_binary_op",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job) scrape_duration_seconds[5m:]`,
			annotations: annotations,
			wantSub:     `binary operator "and" cannot take a range vector operand`,
		},
		{
			name: "rejects_subquery_in_instant_vector_func",
			expr: `max by (job, instance, signal, table) (
				abs(avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m])
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `function abs() cannot take a range vector argument`,
		},
		{
			name: "rejects_rate_subquery_over_clamp_max_gauge",
			expr: `max by (job, instance, signal, table) (
				rate(clamp_max({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, 1)[10m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_rate_subquery_over_already_rated_counter",
			expr: `sum by (job, instance, class) (
				rate(rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])[1h:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `rate() cannot wrap an already-rated expression`,
		},
		{
			name: "rejects_subquery_wrapping_range_vector",
			expr: `max by (job, instance, signal, table) (
				max_over_time(({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `subquery cannot wrap a range vector`,
		},
		{
			name: "rejects_unary_minus_range_vector_in_avg_over_time",
			expr: `max by (job, instance, signal, table) (
				avg_over_time(-{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `unary operator "-" cannot take a range vector operand`,
		},
		{
			name: "rejects_unary_plus_range_vector_in_avg_over_time",
			expr: `max by (job, instance, signal, table) (
				avg_over_time(+{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `unary operator "+" cannot take a range vector operand`,
		},
		{
			name: "rejects_unary_minus_subquery",
			expr: `-avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m] > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `unary operator "-" cannot take a range vector operand`,
		},
		{
			name: "rejects_uppercase_rate_function",
			expr: `sum by (job, instance, class) (
				RATE({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`unknown or non-lowercase PromQL function "RATE"`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_uppercase_avg_over_time_and_absent",
			expr: `(
				max by (job, instance) (AVG_OVER_TIME({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]))
				or
				ABSENT({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) > 0`,
			annotations: annotations,
			wantAllSubs: []string{
				`unknown or non-lowercase PromQL function "AVG_OVER_TIME"`,
				`unknown or non-lowercase PromQL function "ABSENT"`,
			},
		},
		{
			name:        "rejects_colon_prefixed_absent_over_time_function",
			expr:        `job:absent_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]) > 0`,
			annotations: map[string]string{},
			wantSub:     `unknown or non-lowercase PromQL function "job:absent_over_time"`,
		},
		{
			name: "rejects_unknown_over_time_function",
			expr: `max by (job, instance) (
				foo_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `unknown or non-lowercase PromQL function "foo_over_time"`,
		},
		{
			name: "rejects_quantile_over_time_missing_arg",
			expr: `max by (job, instance) (
				quantile_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantAllSubs: []string{
				`function quantile_over_time() expects 2 arguments, got 1`,
				`function quantile_over_time() argument 1 must be a scalar`,
			},
		},
		{
			name: "rejects_predict_linear_missing_arg",
			expr: `max by (job, instance) (
				predict_linear({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `function predict_linear() expects 2 arguments, got 1`,
		},
		{
			name: "rejects_avg_over_time_extra_arg",
			expr: `max by (job, instance) (
				avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m], 1)
			) > 0`,
			annotations: annotations,
			wantSub:     `function avg_over_time() expects 1 argument, got 2`,
		},
		{
			name: "rejects_predict_linear_string_scalar_arg",
			expr: `max by (job, instance) (
				predict_linear({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m], "300")
			) > 0`,
			annotations: annotations,
			wantSub:     `function predict_linear() argument 2 must be a scalar`,
		},
		{
			name: "rejects_abs_string_arg",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) > abs("1")`,
			annotations: annotations,
			wantSub:     `function abs() argument 1 must be an instant vector`,
		},
		{
			name: "valid_variadic_and_optional_promql_functions",
			expr: `(
				max by (job, instance, signal, table) (
					round(clamp({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, 0, 1), 0.1)
				)
				+ on(job, instance, signal, table)
				max by (job, instance, signal, table) (
					quantile_over_time(0.95, {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
				)
				+ on(job, instance, signal, table)
				max by (job, instance, signal, table) (
					holt_winters({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m], 0.5, 0.5)
				)
				+ on(job, instance, signal, table)
				max by (job, instance, signal, table) (
					double_exponential_smoothing({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m], 0.5, 0.5)
				)
				+ on(job, instance, signal, table)
				max by (job, instance, signal, table) (
					sort_by_label({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "job", "instance")
				)
			) > bool 0
			and on() (day_of_week() >= 0)
			and on() (vector(time()) > 0)`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_duplicate_unit_duration",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid range duration [5m5m]`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_invalid_subquery_range_unit_order",
			expr: `max by (job, instance) (
				max_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[1m1h:1m])
			) > 0`,
			annotations: annotations,
			wantSub:     `invalid range duration [1m1h:1m]`,
		},
		{
			name: "rejects_invalid_subquery_step_unit_order",
			expr: `max by (job, instance) (
				max_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m:1m1h])
			) > 0`,
			annotations: annotations,
			wantSub:     `invalid range duration [5m:1m1h]`,
		},
		{
			name: "rejects_mixed_offset_at_repeated_offset",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset 1m @ 100 offset 2m)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_at_negative_start_modifier",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ -start())
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid @ timestamp`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "valid_offset_zero_and_at_end_modifier",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset 0s @ end())
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_absent_double_parenthesized_selector",
			expr: `absent((({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "valid_absent_parenthesized_counter_selector",
			expr: `absent(({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}))
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_absent_over_time_parenthesized_counter_selector",
			expr: `absent_over_time(({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m]))
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_rate_parenthesized_counter_range_selector",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m]))
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_absent_parenthesized_range_selector",
			expr: `absent(({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m]))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent() requires a single instant vector argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_parenthesized_comparison",
			expr: `absent(({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"} > 0))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "valid_absent_over_time_counter_with_offset_and_at_start",
			expr: `(
				absent_over_time({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m] offset 1m)
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)
			or
			(
				absent_over_time({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m] @ start())
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)
			or
			(
				absent_over_time(({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m] offset 1m))
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "rejects_label_replace_deleting_instance_referenced_by_annotation",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "", "instance", ".*") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_capture_deletion_referenced_by_annotation",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "signal", "(foo)?.*") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_empty_replacement_grouped_by_deleted_label",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "", "instance", ".*")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `groups by label "instance", which is dropped by aggregation`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_conditional_new_label_referenced_by_annotation",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "logs") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_constant_nonempty_new_label_in_by_and_annotation",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.*)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_prefix_capture_keeps_existing_label",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "prod-$1", "instance", "(.*)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_join_adds_nonempty_dst_label",
			expr: `max by (job, mytag) (
				label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "-", "job", "instance")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "rejects_label_join_deleting_dst_from_empty_missing_src",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "", "nonexistent") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_invalid_regex",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "[unclosed") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_replace() invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_aggregation_zero_args",
			expr:        `max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) + sum()`,
			annotations: annotations,
			wantSub:     `aggregation sum() expects a single instant vector argument`,
		},
		{
			name:        "rejects_aggregation_scalar_arg",
			expr:        `max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) + sum(1)`,
			annotations: annotations,
			wantSub:     `aggregation sum() expects a single instant vector argument`,
		},
		{
			name:        "rejects_aggregation_unless_scalar_branch",
			expr:        `max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) unless sum(1)`,
			annotations: annotations,
			wantSub:     `aggregation sum() expects a single instant vector argument`,
		},
		{
			name:        "rejects_topk_scalar_second_arg",
			expr:        `max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) + topk(5, 1)`,
			annotations: annotations,
			wantSub:     `aggregation topk() expects (scalar, instant vector) arguments`,
		},
		{
			name:        "rejects_count_values_scalar_second_arg",
			expr:        `max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) + count_values("k", 1)`,
			annotations: annotations,
			wantSub:     `aggregation count_values() expects (string, instant vector) arguments`,
		},
		{
			name:        "rejects_count_values_empty_label_name",
			expr:        `count_values("", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) > 0`,
			annotations: annotations,
			wantSub:     `aggregation count_values() invalid label name ""`,
		},
		{
			name:        "rejects_count_values_invalid_label_name",
			expr:        `count_values("123-bad!", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) > 0`,
			annotations: annotations,
			wantSub:     `aggregation count_values() invalid label name "123-bad!"`,
		},
		{
			name:        "rejects_max_wrapping_scalar_call",
			expr:        `max({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) + max(scalar({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}))`,
			annotations: map[string]string{},
			wantSub:     `aggregation max() expects a single instant vector argument`,
		},
		{
			name: "valid_count_values_synthesizes_label_for_by_and_annotation",
			expr: `sum by (val) (
				count_values("val", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert val={{ $labels.val }}",
				"description": "Test alert val={{ $labels.val }}",
			},
		},
		{
			name:        "rejects_label_join_too_few_args",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "dst") >= 0.80`,
			annotations: annotations,
			wantSub:     `function label_join() expects at least 3 arguments, got 2`,
		},
		{
			name:        "rejects_round_too_many_args",
			expr:        `round({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, 1, 2) >= 0.80`,
			annotations: annotations,
			wantSub:     `function round() expects 1 to 2 arguments, got 3`,
		},
		{
			name: "valid_optional_round_day_of_week_vector_and_pi_scalar",
			expr: `max by (job, instance, signal, table) (
				round(day_of_week({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}))
			) > pi()`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "rejects_avg_over_time_with_instant_vector",
			expr:        `avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `function avg_over_time() argument 1 must be a range vector`,
		},
		{
			name:        "rejects_sort_with_scalar_arg",
			expr:        `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} > sort(1)`,
			annotations: annotations,
			wantSub:     `function sort() argument 1 must be an instant vector`,
		},
		{
			name:        "rejects_label_replace_scalar_in_string_arg",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", 1, "signal", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `function label_replace() argument 3 must be a string`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_unary_minus_string_operand",
			expr:        `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} > -"v"`,
			annotations: annotations,
			wantSub:     `unary operator "-" cannot take a string operand`,
		},
		{
			name:        "rejects_binary_string_operand",
			expr:        `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} > "v"`,
			annotations: annotations,
			wantSub:     `binary operator ">" cannot take a string operand`,
		},
		{
			name:        "rejects_subquery_wrapping_parenthesized_scalar",
			expr:        `max_over_time((1)[5m:1m]) > {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
			annotations: annotations,
			wantSub:     `subquery cannot wrap a scalar or string expression`,
		},
		{
			name:        "rejects_subquery_wrapping_time_scalar",
			expr:        `max_over_time(time()[5m:1m]) > {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
			annotations: annotations,
			wantSub:     `subquery cannot wrap a scalar or string expression`,
		},
		{
			name: "rejects_rate_clamp_max_gauge_even_with_invalid_subquery_duration",
			expr: `max by (job, instance, signal, table) (
				rate(clamp_max({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, 1)[1m1h:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid range duration [1m1h:1m]`,
				`otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
			},
		},
		{
			name: "rejects_label_replace_optional_regex_on_declared_signal",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(logs)?") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_empty_regex_on_declared_signal",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_optional_regex_on_name_label",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "__name__", "(foo)?") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_empty_regex_on_empty_src_name_adds_dst",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "", "")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_anchored_match_all_on_signal",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "^.*$")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_one_or_more_on_surviving_signal",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.+)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_self_src_eq_dst_with_empty_match",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "mytag", "(foo)?")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "rejects_label_replace_braced_capture_deletion",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "${1}", "signal", "logs(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_escaped_dollar_keeps_instance",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$$", "signal", "(.*)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name:        "rejects_label_replace_single_quoted_empty_replacement",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", '', "instance", ".*") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_unicode_capture_deletion",
			expr:        "label_replace({__name__=~\"otelcol_exporter_bigquery_backpressure_level(_ratio)?\"}, \"instance\", \"$\\u03b1\", \"signal\", \"(.*)\") >= 0.80",
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_unicode_suffix_capture_deletion",
			expr:        "label_replace({__name__=~\"otelcol_exporter_bigquery_backpressure_level(_ratio)?\"}, \"instance\", \"$1\\u00e9\", \"signal\", \"(.*)\") >= 0.80",
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_invalid_dst_label",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "", "v", "signal", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_replace() invalid destination label ""`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_join_invalid_dst_label",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "", "-", "job", "instance") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_join() invalid destination label ""`,
		},
		{
			name:        "rejects_label_join_invalid_empty_source_labels",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "-", "", "") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_join() invalid source label ""`,
		},
		{
			name: "valid_label_join_nonempty_sep_with_missing_sources",
			expr: `max by (job, mytag) (
				label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "-", "missing_a", "missing_b")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "rejects_label_join_zero_sources_deletes_dst",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "-") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "valid_sort_by_label_zero_label_args",
			expr: `max by (job, instance, signal, table) (
				sort_by_label({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "fallback_absent_over_time_offset_after_parse_error_not_flagged_as_unrated",
			expr:        `(max by (job, instance) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"} offset (5m))) or absent_over_time({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m] offset 1m)`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
			forbidSub:   `must be wrapped in rate`,
		},
		{
			name: "rejects_label_replace_empty_regex_on_label_from_or_branch",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} or vector(1), "mytag", "v", "signal", "") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_empty_regex_on_label_from_or_operand_of_join",
			expr: `label_replace(({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} or vector(1)) > ignoring(instance) {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_empty_regex_on_undeclared_target_label",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "namespace", "") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_end_anchor_before_match_all",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "$.*") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_start_anchor_after_match_all",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", ".*^") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_multiline_empty_line_before_match_all",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(?m)^$.*") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_anchored_and_multiline_match_all",
			expr: `(
				max by (job, mytag) (
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "\\A.*\\z")
				)
				+ on(job, mytag)
				max by (job, mytag) (
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(?m)^.*$")
				)
				+ on(job, mytag)
				max by (job, mytag) (
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "^$|.*")
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_char_class_all_runes_on_signal",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "[\\s\\S]*")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_label_replace_literal_alternation_on_signal",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "logs|metrics") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_alternation_with_match_all",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "logs|.*")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_match_all_before_literal_alternation",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", ".*|x")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_empty_braced_dollar_keeps_mytag",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "${}", "signal", ".*")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_rate_clamp_max_counter_with_invalid_subquery_duration",
			expr: `max by (job, instance, class) (
				rate(clamp_max({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}, 1)[1m1h:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid range duration [1m1h:1m]`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_label_replace_one_or_more_on_aggregated_away_src",
			expr: `label_replace(
				max by (job) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}),
				"mytag", "v", "signal", "(.+)"
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_non_empty_regex_on_empty_src",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "", "x") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_digit_star_regex_on_signal",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "[0-9]*") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_dot_dot_star_on_surviving_signal",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "..*")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_multi_capture_match_all",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.*)(.*)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_self_src_eq_dst_after_overwrite",
			expr: `max by (job, mytag) (
				label_replace(
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "$1", "signal", "(logs)?.*"),
					"mytag", "v", "mytag", ""
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_label_replace_start_anchor_inside_later_group",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", ".(^.*)") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_end_anchor_inside_earlier_group",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.*$).") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_end_and_start_anchors_on_inner_boundaries",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.*$)(^.*)") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_anchors_on_outer_groups",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(^.*)(.*$)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_non_empty_plus_wildcard_concat",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.+)(.*)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_label_replace_min_two_dot_repeat",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", ".{2,}") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_no_dotnl_match_all",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(?-s).*") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_required_capture_preserves_instance",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "instance", "([^:]+):[0-9]+")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_replace_named_required_capture_preserves_instance",
			expr: `(
				max by (job, instance) (
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "${host}", "instance", "(?P<host>[^:]+):[0-9]+")
				)
				+ on(job, instance)
				max by (job, instance) (
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$host", "instance", "(?P<host>[^:]+):[0-9]+")
				)
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_replace_copy_surviving_signal_with_dot_star",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "$1", "signal", "(.*)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_group_zero_on_surviving_signal",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "$0", "signal", ".*")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_braced_non_ident_literal_keeps_instance",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "${a-b}", "signal", ".*")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_replace_empty_src_nonmatching_regex_preserves_instance",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "", "", "x")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "rejects_label_replace_required_capture_partial_regex_new_label",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "$1", "instance", "([^:]+):[0-9]+") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_dot_star_on_missing_src_deletes_instance",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "missing", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_alternation_missing_capture_group",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "instance", "([a-z]+)|.+") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_repeated_optional_capture",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "signal", "(?:(x)|[a-z])+") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_finite_repeat_optional_capture",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "signal", "([a-z]*){2}") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_finite_repeat_required_capture",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "instance", "([a-z]){2}")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name:        "rejects_label_replace_leading_zero_capture",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$01", "instance", "([^:]+):[0-9]+") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_duplicate_named_group_optional_first",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "${h}", "instance", "(?P<h>a?)(?P<h>b+)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_bool_comparison",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"} > bool 0)[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_counter_arithmetic",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?"} + 1)[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_counter_clamp_max",
			expr: `sum by (job, instance, class) (
				rate(clamp_max({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}, 1)[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_counter_or_vector",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?"} or vector(0))[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_unary_negated_counter",
			expr: `sum by (job, instance, class) (
				rate((-{__name__=~"otelcol_exporter_bigquery_retries(_total)?"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_unrated_rhs_counter_in_and",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?"} and on(job, instance) {__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_rejected_rows is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_gauge_bool_and_sum",
			expr: `max by (job, instance) (
				rate((sum by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) > bool 0)[5m:1m])
			) > 0`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_count_values_without_value_label_in_annotation",
			expr: `count_values without (val) ("val", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert val={{ $labels.val }}",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.val }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_count_values_without_value_label_in_outer_by",
			expr: `sum by (val) (
				count_values without (val) ("val", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert val={{ $labels.val }}",
				"description": "Test alert val={{ $labels.val }}",
			},
			wantSub:   `groups by label "val", which is dropped by aggregation`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_count_values_without_other_label_preserves_value_label",
			expr: `count_values without (table) ("val", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert val={{ $labels.val }} on {{ $labels.instance }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_set_operator_with_scalar_operand",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) > 0 and (time() > 0)`,
			annotations: annotations,
			wantSub:     `binary operator "and" cannot take a scalar operand`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_bool_modifier_on_non_comparison_operator",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} + bool 1
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name: "valid_info_with_label_selector",
			expr: `max by (job, instance, service_name) (
				info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {service_name=~".+", env!="dev"})
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.service_name }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_info_empty_matching_data_label_in_annotation",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {service_name=~".*"}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.service_name }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.service_name }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_neq_nonempty_data_label_in_annotation",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!="dev"}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_eq_empty_data_label_in_annotation",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {service_name=~".+", env=""}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_nre_nonempty_data_label_in_annotation",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!~"dev"}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_info_single_arg",
			expr: `max by (job, instance) (
				info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "rejects_info_empty_label_selector",
			expr: `max by (job, instance) (
				info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {})
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `info() data label selector must contain at least one label matcher`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_with_name_matcher",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {__name__="target_info"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `info() label selector must not match "__name__"`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_scalar",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, 1) >= 0.80`,
			annotations: annotations,
			wantSub:     `function info() argument 2 must be a label selector`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_vector",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `function info() argument 2 must be a label selector`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_invalid_regex",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {service_name=~"[unclosed"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `info() label selector invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:          "rejects_annotation_missing_label_without_by_clause_message",
			expr:          `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "", "instance", ".*") >= 0.80`,
			annotations:   annotations,
			wantSub:       `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidAllSubs: []string{`in by (...)`, `could not parse PromQL expression`},
		},
		{
			name: "rejects_annotation_label_dropped_after_by_clause_message",
			expr: `label_replace(
				max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}),
				"instance", "", "instance", ".*"
			) >= 0.80`,
			annotations:   annotations,
			wantSub:       `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidAllSubs: []string{`in by (...)`, `could not parse PromQL expression`},
		},
		{
			name:        "rejects_label_replace_invalid_src_label",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "tag", "v", "bad-name", ".*") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_replace() invalid source label "bad-name"`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_sort_by_label_invalid_label_name",
			expr: `max by (job, instance) (
				sort_by_label({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "bad-name")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `sort_by_label() invalid label name "bad-name"`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_sort_by_label_desc_empty_label_name",
			expr: `max by (job, instance) (
				sort_by_label_desc({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `sort_by_label_desc() invalid label name ""`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "valid_rate_subquery_over_single_arg_info_counter",
			expr: `sum by (job, instance, class) (
				rate(info({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_rate_subquery_over_two_arg_info_counter",
			expr: `sum by (job, instance, class, service_name) (
				rate(info({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}, {service_name=~".+"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.service_name }} {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_increase_subquery_over_two_arg_info_counter",
			expr: `sum by (job, instance, class, service_name) (
				increase(info({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}, {service_name=~".+"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.service_name }} {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_irate_subquery_over_single_arg_info_counter",
			expr: `sum by (job, instance, class) (
				irate(info({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_rate_subquery_over_info_gauge",
			expr: `max by (job, instance) (
				rate(info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})[5m:1m])
			) > 0`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_empty_eq_source_label_deletes_instance",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=""}, "instance", "$1", "table", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_empty_regex_source_label_deletes_instance",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~""}, "instance", "$1", "table", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_star_regex_source_label_deletes_instance",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~".*"}, "instance", "$1", "table", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_join_empty_eq_source_label_deletes_instance",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=""}, "instance", "", "table") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_annotation_referencing_empty_matched_selector_label",
			expr: `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=""} >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.table }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.table }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_selector_empty_matcher_preserves_other_labels",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=""}
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_replace_nonempty_matched_source_label_preserves_instance",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~".*", table!=""}, "instance", "$1", "table", "(.*)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name:        "rejects_label_replace_contradictory_empty_and_nonempty_source_label",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table="", table!=""}, "instance", "$1", "table", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_unbalanced_paren_regex",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {cluster=~"prod)(west"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `info() label selector invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_nre_unbalanced_paren_regex",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {cluster!~"prod)(west"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `info() label selector invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_unbalanced_paren_regex",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "$1", "instance", "prod)(west") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_replace() invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_metric_selector_unbalanced_paren_regex",
			expr:        `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"prod)(west"} >= 0.80`,
			annotations: annotations,
			wantSub:     `invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_dangling_bool_after_and",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) >= 0.80 and bool`,
			annotations: annotations,
			wantAllSubs: []string{
				`bool modifier is only allowed on comparison operators, not "and"`,
				`could not parse PromQL expression`,
			},
		},
		{
			name: "rejects_dangling_bool_after_plus",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} + bool
			) >= 0.80`,
			annotations: annotations,
			wantAllSubs: []string{
				`bool modifier is only allowed on comparison operators, not "+"`,
				`could not parse PromQL expression`,
			},
		},
		{
			name: "rejects_dangling_bool_after_and_on",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) >= 0.80 and on(job) bool`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name: "rejects_bool_after_comparison_bool",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) > bool bool`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name: "rejects_annotation_missing_label_with_digits",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.k8s_cluster_name }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.k8s_cluster_name }}, which is not preserved in by (...)`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_annotation_preserved_label_with_digits",
			expr: `max by (job, instance, k8s_cluster_name) (
				info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {k8s_cluster_name=~".+"})
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.k8s_cluster_name }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_duplicate_named_group_explicit_numeric_ref",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$2", "instance", "(?P<h>a?)(?P<h>b+)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_replace_duplicate_named_group_required_first",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "${h}", "instance", "(?P<h>a+)(?P<h>b?)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_selector_regex_escaped_close_paren",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"\\)"}
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_selector_regex_escaped_open_paren",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"foo\\(bar"}
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "rejects_selector_regex_trailing_backslash_after_unquote",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"prod\\"}
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `invalid regex "prod\\" in matcher table =~`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_selector_regex_hex_escape_unbalanced_parens",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"\x29\x28"}
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `invalid regex ")(" in matcher table =~`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_selector_invalid_string_literal_escape",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"\("}
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `invalid string literal "\(" in matcher table =~`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_selector_nre_escaped_star_allows_empty",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~".*", table!~"\\*"}, "instance", "$1", "table", "(.*)")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_selector_re_escaped_star_keeps_non_empty",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"\\*"}, "instance", "$1", "table", "(.*)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_selector_nre_enum_attribute_preserves_label",
			expr: `sum by (job, instance, reason) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?", reason!~"request_permanent|offload_permanent"}[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert for {{ $labels.reason }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_selector_nre_target_label_preserves_instance",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", instance!~"canary-.*"}
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "rejects_label_replace_selector_nre_dot_plus_forces_empty",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table!~".+"}, "instance", "$1", "table", "(.*)")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_join_selector_nre_dot_plus_forces_empty",
			expr: `max by (job, instance) (
				label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table!~".+"}, "instance", "", "table")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_annotation_selector_nre_dot_plus_forces_empty",
			expr: `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table!~".+"} >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.table }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_contradictory_selector_neq_empty_and_nre_dot_star",
			expr: `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table!="", table!~".*"} >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.table }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_contradictory_label_replace_neq_empty_and_nre_dot_plus",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table!="", table!~".+"}, "instance", "$1", "table", "(.*)")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_contradictory_neq_empty_and_eq_empty",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!="", env=""}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_contradictory_neq_empty_and_re_empty",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!="", env=~""}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_contradictory_neq_empty_and_nre_dot_star",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!="", env!~".*"}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_contradictory_neq_empty_and_nre_dot_plus",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!="", env!~".+"}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seenMetrics := map[string]bool{}
			problems := promAlertValidateExpr("BigQueryExporterSyntheticTest", tc.expr, tc.annotations, md, seenMetrics)
			if tc.wantSub == "" && len(tc.wantAllSubs) == 0 {
				if len(problems) != 0 {
					t.Fatalf("expected no problems, got %v", problems)
				}
				return
			}
			if tc.forbidSub != "" && slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.forbidSub) }) {
				t.Fatalf("unexpected problem containing %q in %v", tc.forbidSub, problems)
			}
			for _, sub := range tc.forbidAllSubs {
				if slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, sub) }) {
					t.Fatalf("unexpected problem containing %q in %v", sub, problems)
				}
			}
			if tc.wantSub != "" && !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSub) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSub, problems)
			}
			for _, sub := range tc.wantAllSubs {
				if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, sub) }) {
					t.Fatalf("promAlertValidateExpr(%q) = %v, want problem containing %q", tc.expr, problems, sub)
				}
			}
		})
	}
}
