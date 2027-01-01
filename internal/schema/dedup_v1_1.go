// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package schema

import "fmt"

// SpansDedupViewDDLV1_1 creates the v1.1.0 span deduplication view, prepending
// COALESCE(is_truncated, FALSE) ASC to ORDER BY so untruncated rows outrank
// truncated duplicates before timestamp tie-breakers run.
const SpansDedupViewDDLV1_1 = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s.%[3]s_dedup`" + ` AS
` + SpansDedupViewQueryV1_1 + `;
`

// SpansDedupViewQueryV1_1 is shared by v1.1.0 DDL and metadata-API view
// creation under ContractV1_1.
const SpansDedupViewQueryV1_1 = `
SELECT *
FROM ` + "`%[1]s.%[2]s.%[3]s`" + `
QUALIFY ROW_NUMBER() OVER (
  PARTITION BY
    start_time,
    start_time_unix_nano,
    service_name,
    trace_id,
    span_id,
    name
  ORDER BY
    COALESCE(is_truncated, FALSE) ASC,
    end_time_unix_nano DESC,
    receive_time_unix_nano DESC
) = 1
`

// LogsDedupViewDDLV1_1 creates the v1.1.0 log deduplication view, prepending
// COALESCE(is_truncated, FALSE) ASC to ORDER BY so untruncated rows outrank
// truncated duplicates before timestamp tie-breakers run.
const LogsDedupViewDDLV1_1 = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s.%[3]s_dedup`" + ` AS
` + LogsDedupViewQueryV1_1 + `;
`

// LogsDedupViewQueryV1_1 is shared by v1.1.0 DDL and metadata-API view
// creation under ContractV1_1.
const LogsDedupViewQueryV1_1 = `
SELECT *
FROM ` + "`%[1]s.%[2]s.%[3]s`" + `
QUALIFY insert_id IS NULL OR ROW_NUMBER() OVER (
  PARTITION BY
    timestamp,
    time_unix_nano,
    service_name,
    trace_id,
    span_id,
    severity_number,
    log_name,
    insert_id
  ORDER BY
    COALESCE(is_truncated, FALSE) ASC,
    receive_time_unix_nano DESC,
    receive_time DESC
) = 1
`

// MetricsDedupViewDDLV1_1 creates the v1.1.0 metric deduplication view,
// prepending COALESCE(is_truncated, FALSE) ASC to ORDER BY so untruncated rows
// outrank truncated duplicates before timestamp tie-breakers run.
const MetricsDedupViewDDLV1_1 = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s.%[3]s_dedup`" + ` AS
` + MetricsDedupViewQueryV1_1 + `;
`

// MetricsDedupViewQueryV1_1 is shared by v1.1.0 DDL and metadata-API view
// creation under ContractV1_1.
const MetricsDedupViewQueryV1_1 = `
SELECT *
FROM ` + "`%[1]s.%[2]s.%[3]s`" + `
QUALIFY ROW_NUMBER() OVER (
  PARTITION BY
    timestamp,
    time_unix_nano,
    service_name,
    metric_name,
    metric_type,
    point_fingerprint
  ORDER BY
    COALESCE(is_truncated, FALSE) ASC,
    receive_time_unix_nano DESC
) = 1
`

// DedupViewQueryForContract returns the rendered deduplication view query for
// signal ("spans", "logs", or "metrics") under contract c. Only ContractV1_1
// emits COALESCE(is_truncated, FALSE) ASC, keeping ContractV1 views safe on
// v1.0.0 tables that do not carry is_truncated.
func DedupViewQueryForContract(c Contract, signal, project, dataset, table string) (string, error) {
	if _, _, _, _, ok := c.VersionCoordinates(); !ok {
		return "", fmt.Errorf("unsupported schema contract %s", c)
	}
	var tmpl string
	switch signal {
	case SignalSpans:
		if c == ContractV1_1 {
			tmpl = SpansDedupViewQueryV1_1
		} else {
			tmpl = SpansDedupViewQuery
		}
	case SignalLogs:
		if c == ContractV1_1 {
			tmpl = LogsDedupViewQueryV1_1
		} else {
			tmpl = LogsDedupViewQuery
		}
	case SignalMetrics:
		if c == ContractV1_1 {
			tmpl = MetricsDedupViewQueryV1_1
		} else {
			tmpl = MetricsDedupViewQuery
		}
	default:
		return "", fmt.Errorf("signal %q does not have a canonical deduplication view", signal)
	}
	if err := validateBigQueryTableRef(project, dataset, table); err != nil {
		return "", err
	}
	return fmt.Sprintf(tmpl, project, dataset, table), nil
}
