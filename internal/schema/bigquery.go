// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Partition granularity and clustering constraints for signal destination tables.
const (
	PartitionGranularityHour = string(bq.HourPartitioningType)
	PartitionGranularityDay  = string(bq.DayPartitioningType)
	MaxClusteringColumns     = 4

	SearchAnalyzerNoOp    = "NO_OP_ANALYZER"
	SearchAnalyzerLog     = "LOG_ANALYZER"
	SearchAnalyzerPattern = "PATTERN_ANALYZER"
	SearchAllColumns      = "ALL COLUMNS"
)

var (
	ddlProjectPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_-]{0,127}$`)
	ddlIdentPattern   = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

	spansDedupClusteringColumns = []string{
		"service_name",
		"trace_id",
		"span_id",
		"name",
	}
	logsDedupClusteringColumns = []string{
		"service_name",
		"log_name",
		"severity_number",
		"trace_id",
		"span_id",
		"insert_id",
	}
	metricsDedupClusteringColumns = []string{
		"service_name",
		"metric_name",
		"metric_type",
		"point_fingerprint",
	}
	quarantineClusteringColumns = []string{
		"signal",
		"error_code",
		"service_name",
	}
)

func validateBigQueryTableRef(project, dataset, table string) error {
	if !ddlProjectPattern.MatchString(project) {
		return fmt.Errorf("invalid BigQuery project identifier %q", project)
	}
	if !ddlIdentPattern.MatchString(dataset) {
		return fmt.Errorf("invalid BigQuery dataset identifier %q", dataset)
	}
	if !ddlIdentPattern.MatchString(table) {
		return fmt.Errorf("invalid BigQuery table identifier %q", table)
	}
	return nil
}

func validateQuarantineClustering(cols []string) error {
	if len(cols) == 0 {
		return nil
	}
	if len(cols) > MaxClusteringColumns {
		return fmt.Errorf("clustering supports at most %d columns, got %d (%v)", MaxClusteringColumns, len(cols), cols)
	}
	allowedSet := make(map[string]struct{}, len(quarantineClusteringColumns))
	for _, col := range quarantineClusteringColumns {
		allowedSet[col] = struct{}{}
	}
	fieldTypes := make(map[string]storagepb.TableFieldSchema_Type, len(QuarantineTableSchema().GetFields()))
	for _, f := range QuarantineTableSchema().GetFields() {
		fieldTypes[f.GetName()] = f.GetType()
	}
	seen := make(map[string]struct{}, len(cols))
	for _, col := range cols {
		if col == "" {
			return fmt.Errorf("clustering column must not be empty (allowed columns: %s)", strings.Join(quarantineClusteringColumns, ", "))
		}
		if _, dup := seen[col]; dup {
			return fmt.Errorf("duplicate clustering column %q", col)
		}
		seen[col] = struct{}{}
		if _, ok := allowedSet[col]; !ok {
			if typ, exists := fieldTypes[col]; exists && typ == storagepb.TableFieldSchema_JSON {
				return fmt.Errorf("clustering column %q has type JSON and is rejected by BigQuery; allowed quarantine columns: %s",
					col, strings.Join(quarantineClusteringColumns, ", "))
			}
			return fmt.Errorf("clustering column %q is outside the quarantine table's allowed clustering columns (allowed: %s)",
				col, strings.Join(quarantineClusteringColumns, ", "))
		}
	}
	return nil
}

// SearchIndexConfig configures the single create-only BigQuery search index
// on a signal table (one index per base table, one analyzer per index).
type SearchIndexConfig struct {
	Columns  []string
	Analyzer string
}

// DestinationOptions configures table-level partitioning and governance options
// when creating a destination table via the BigQuery metadata API.
type DestinationOptions struct {
	PartitionExpirationDays int
	PartitionGranularity    bq.TimePartitioningType
	Clustering              []string
	RequirePartitionFilter  bool
	KMSKeyName              string
	Labels                  map[string]string
	MaxStaleness            time.Duration
}

// DestinationMetadata builds the physical table and logical deduplication
// view metadata for one of the exporter's canonical signal contracts using
// default DestinationOptions.
func DestinationMetadata(
	in *storagepb.TableSchema, project, dataset, table string,
) (*bq.TableMetadata, string, error) {
	return DestinationMetadataWithOptions(in, project, dataset, table, DestinationOptions{})
}

// MaxPartitionExpirationDays is the largest partition expiration in days that
// fits inside a Go time.Duration (int64 nanoseconds) without overflowing.
const MaxPartitionExpirationDays = int(math.MaxInt64 / int64(24*time.Hour))

// DefaultQuarantinePartitionExpirationDays matches the 30-day default in
// QuarantineDDL when callers construct quarantine table metadata directly via
// QuarantineDestinationMetadata.
const DefaultQuarantinePartitionExpirationDays = 30

func validatePartitionExpirationDays(days int) error {
	if days < 0 {
		return fmt.Errorf("partition_expiration_days (%d) must not be negative", days)
	}
	if days > MaxPartitionExpirationDays {
		return fmt.Errorf("partition_expiration_days (%d) must not exceed %d", days, MaxPartitionExpirationDays)
	}
	return nil
}

// ValidatePartitionGranularity verifies that granularity is unset ("") or one
// of "HOUR" or "DAY".
func ValidatePartitionGranularity(granularity string) (bq.TimePartitioningType, error) {
	switch granularity {
	case "":
		return "", nil
	case PartitionGranularityHour:
		return bq.HourPartitioningType, nil
	case PartitionGranularityDay:
		return bq.DayPartitioningType, nil
	default:
		return "", fmt.Errorf("partition_granularity %q must be %q or %q", granularity, PartitionGranularityHour, PartitionGranularityDay)
	}
}

// AllowedClusteringColumns returns the dedup-window-bounded clustering column
// allowlist for a canonical signal schema. BigQuery only pushes filters below
// the *_dedup QUALIFY window when the filter column appears in the window's
// PARTITION BY clause.
func AllowedClusteringColumns(in *storagepb.TableSchema) ([]string, error) {
	sig, _, ok := ClassifyTableSchema(in)
	if !ok {
		return nil, fmt.Errorf("schema is not a canonical trace, log, or metric contract")
	}
	switch sig {
	case SignalSpans:
		return slices.Clone(spansDedupClusteringColumns), nil
	case SignalLogs:
		return slices.Clone(logsDedupClusteringColumns), nil
	case SignalMetrics:
		return slices.Clone(metricsDedupClusteringColumns), nil
	default:
		return nil, fmt.Errorf("schema is not a canonical trace, log, or metric contract")
	}
}

// ValidateSignalClustering validates an optional 1..4-column clustering key
// override against the signal's deduplication window allowlist and BigQuery's
// clustering type constraints (for example rejecting JSON columns).
func ValidateSignalClustering(in *storagepb.TableSchema, cols []string) error {
	if len(cols) == 0 {
		return nil
	}
	allowed, err := AllowedClusteringColumns(in)
	if err != nil {
		return err
	}
	if len(cols) > MaxClusteringColumns {
		return fmt.Errorf("clustering supports at most %d columns, got %d (%v)", MaxClusteringColumns, len(cols), cols)
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, col := range allowed {
		allowedSet[col] = struct{}{}
	}
	fieldTypes := make(map[string]storagepb.TableFieldSchema_Type, len(in.GetFields()))
	for _, f := range in.GetFields() {
		fieldTypes[f.GetName()] = f.GetType()
	}
	seen := make(map[string]struct{}, len(cols))
	for _, col := range cols {
		if col == "" {
			return fmt.Errorf("clustering column must not be empty (allowed columns: %s)", strings.Join(allowed, ", "))
		}
		if _, dup := seen[col]; dup {
			return fmt.Errorf("duplicate clustering column %q", col)
		}
		seen[col] = struct{}{}
		if _, ok := allowedSet[col]; !ok {
			if typ, exists := fieldTypes[col]; exists && typ == storagepb.TableFieldSchema_JSON {
				return fmt.Errorf("clustering column %q has type JSON and is rejected by BigQuery; allowed dedup-window columns: %s",
					col, strings.Join(allowed, ", "))
			}
			return fmt.Errorf("clustering column %q is outside the signal's dedup window PARTITION BY columns (allowed: %s)",
				col, strings.Join(allowed, ", "))
		}
	}
	return nil
}

// DefaultSearchIndexConfig returns the canonical default create-only search
// index configuration for a signal schema.
func DefaultSearchIndexConfig(in *storagepb.TableSchema) (SearchIndexConfig, error) {
	sig, _, ok := ClassifyTableSchema(in)
	if !ok {
		return SearchIndexConfig{}, fmt.Errorf("schema is not a canonical trace, log, or metric contract")
	}
	switch sig {
	case SignalSpans, SignalLogs:
		return SearchIndexConfig{
			Columns:  []string{"trace_id", "span_id"},
			Analyzer: SearchAnalyzerNoOp,
		}, nil
	case SignalMetrics:
		return SearchIndexConfig{
			Columns:  []string{SearchAllColumns},
			Analyzer: SearchAnalyzerNoOp,
		}, nil
	default:
		return SearchIndexConfig{}, fmt.Errorf("schema is not a canonical trace, log, or metric contract")
	}
}

// AllowedSearchIndexColumns returns the canonical top-level columns of in that
// BigQuery search indexes support with default data types (STRING, JSON, or
// STRUCT fields containing at least one descendant STRING or JSON subfield),
// preventing arbitrary DDL expressions or unsupported numeric/timestamp types.
func AllowedSearchIndexColumns(in *storagepb.TableSchema) ([]string, error) {
	if _, err := AllowedClusteringColumns(in); err != nil {
		return nil, err
	}
	var out []string
	for _, f := range in.GetFields() {
		if fieldHasSearchIndexableDescendant(f) {
			out = append(out, f.GetName())
		}
	}
	return out, nil
}

func fieldHasSearchIndexableDescendant(f *storagepb.TableFieldSchema) bool {
	if f == nil {
		return false
	}
	switch f.GetType() {
	case storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_JSON:
		return true
	case storagepb.TableFieldSchema_STRUCT:
		for _, child := range f.GetFields() {
			if fieldHasSearchIndexableDescendant(child) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// ValidateSearchIndexConfig verifies analyzer and column allowlists for a
// signal's create-only BigQuery search index.
func ValidateSearchIndexConfig(in *storagepb.TableSchema, cfg SearchIndexConfig) error {
	allowedCols, err := AllowedSearchIndexColumns(in)
	if err != nil {
		return err
	}
	switch cfg.Analyzer {
	case "", SearchAnalyzerNoOp, SearchAnalyzerLog, SearchAnalyzerPattern:
	default:
		return fmt.Errorf("search_index.analyzer %q must be %s, %s, or %s",
			cfg.Analyzer, SearchAnalyzerNoOp, SearchAnalyzerLog, SearchAnalyzerPattern)
	}
	if len(cfg.Columns) == 0 {
		return nil
	}
	if slices.Contains(cfg.Columns, SearchAllColumns) {
		if len(cfg.Columns) != 1 {
			return fmt.Errorf("search_index.columns %q cannot be combined with individual columns", SearchAllColumns)
		}
		return nil
	}
	allowedSet := make(map[string]struct{}, len(allowedCols))
	for _, c := range allowedCols {
		allowedSet[c] = struct{}{}
	}
	seen := make(map[string]struct{}, len(cfg.Columns))
	for _, col := range cfg.Columns {
		if col == "" {
			return fmt.Errorf("search_index.columns must not contain empty column names")
		}
		if _, dup := seen[col]; dup {
			return fmt.Errorf("duplicate search_index column %q", col)
		}
		seen[col] = struct{}{}
		if _, ok := allowedSet[col]; !ok {
			return fmt.Errorf("search_index column %q is not an indexable column of this table (allowed: %s, or %q)",
				col, strings.Join(allowedCols, ", "), SearchAllColumns)
		}
	}
	return nil
}

// BuildSearchIndexDDL constructs a validated create-only CREATE SEARCH INDEX
// IF NOT EXISTS statement for the signal table, enforcing BigQuery's single-
// index, single-analyzer-per-table contract and preventing DDL SQL injection.
func BuildSearchIndexDDL(
	in *storagepb.TableSchema, project, dataset, table string, cfg SearchIndexConfig,
) (string, error) {
	if err := validateBigQueryTableRef(project, dataset, table); err != nil {
		return "", err
	}
	if err := ValidateSearchIndexConfig(in, cfg); err != nil {
		return "", err
	}
	def, err := DefaultSearchIndexConfig(in)
	if err != nil {
		return "", err
	}
	cols := def.Columns
	if len(cfg.Columns) > 0 {
		cols = cfg.Columns
	}
	analyzer := def.Analyzer
	if cfg.Analyzer != "" {
		analyzer = cfg.Analyzer
	}
	indexName := table + "_trace_lookup_idx"
	if !slices.Equal(cols, def.Columns) || analyzer != def.Analyzer {
		indexName = table + "_search_idx"
	}
	target := SearchAllColumns
	if len(cols) != 1 || cols[0] != SearchAllColumns {
		target = strings.Join(cols, ", ")
	}
	return fmt.Sprintf(
		"\nCREATE SEARCH INDEX IF NOT EXISTS `%s`\nON `%s.%s.%s` (%s) OPTIONS (analyzer = '%s');\n",
		indexName, project, dataset, table, target, analyzer,
	), nil
}

// DestinationMetadataWithOptions builds the physical table and logical
// deduplication view metadata for one of the exporter's canonical signal
// contracts with explicit partitioning and governance options.
func DestinationMetadataWithOptions(
	in *storagepb.TableSchema, project, dataset, table string, opts DestinationOptions,
) (*bq.TableMetadata, string, error) {
	return DestinationMetadataForContract(ContractForSchema(in), in, project, dataset, table, opts)
}

// DestinationMetadataForContract builds the physical table and logical
// deduplication view metadata for a signal contract using explicit contract,
// partitioning, and governance options.
func DestinationMetadataForContract(
	c Contract, in *storagepb.TableSchema, project, dataset, table string, opts DestinationOptions,
) (*bq.TableMetadata, string, error) {
	if err := validatePartitionExpirationDays(opts.PartitionExpirationDays); err != nil {
		return nil, "", err
	}
	granularity, err := ValidatePartitionGranularity(string(opts.PartitionGranularity))
	if err != nil {
		return nil, "", err
	}
	if err := ValidateSignalClustering(in, opts.Clustering); err != nil {
		return nil, "", err
	}
	bqs, err := ToBigQuery(in)
	if err != nil {
		return nil, "", err
	}
	md := &bq.TableMetadata{
		Schema:                 bqs,
		RequirePartitionFilter: opts.RequirePartitionFilter,
	}
	sig, inContract, ok := ClassifyTableSchema(in)
	if !ok || sig == SignalQuarantine {
		return nil, "", fmt.Errorf("schema is not a canonical trace, log, or metric contract")
	}
	if (c == ContractV1_1) != (inContract == ContractV1_1) {
		return nil, "", fmt.Errorf("schema contract %s does not match input %s table schema (%s)", c, sig, inContract)
	}
	switch sig {
	case SignalSpans:
		md.TimePartitioning = &bq.TimePartitioning{Type: bq.HourPartitioningType, Field: "start_time"}
		md.Clustering = &bq.Clustering{Fields: []string{"service_name", "trace_id", "name"}}
	case SignalLogs:
		md.TimePartitioning = &bq.TimePartitioning{Type: bq.DayPartitioningType, Field: "timestamp"}
		md.Clustering = &bq.Clustering{Fields: []string{"service_name", "trace_id", "severity_number"}}
	case SignalMetrics:
		md.TimePartitioning = &bq.TimePartitioning{Type: bq.DayPartitioningType, Field: "timestamp"}
		md.Clustering = &bq.Clustering{Fields: []string{"service_name", "metric_name", "metric_type"}}
	default:
		return nil, "", fmt.Errorf("schema is not a canonical trace, log, or metric contract")
	}
	dedupQuery, err := DedupViewQueryForContract(c, sig, project, dataset, table)
	if err != nil {
		return nil, "", err
	}
	if granularity != "" {
		md.TimePartitioning.Type = granularity
	}
	if len(opts.Clustering) > 0 {
		md.Clustering = &bq.Clustering{Fields: slices.Clone(opts.Clustering)}
	}
	if opts.PartitionExpirationDays > 0 {
		md.TimePartitioning.Expiration = time.Duration(opts.PartitionExpirationDays) * 24 * time.Hour
	}
	if err := applyGovernanceOptionsForContract(md, opts, c); err != nil {
		return nil, "", err
	}
	return md, dedupQuery, nil
}

// QuarantineDestinationMetadata builds the physical table metadata of the
// opt-in quarantine table, matching QuarantineDDL. Unlike the signal tables,
// it has no deduplication view.
func QuarantineDestinationMetadata() (*bq.TableMetadata, error) {
	return QuarantineDestinationMetadataWithOptions(DestinationOptions{
		PartitionExpirationDays: DefaultQuarantinePartitionExpirationDays,
	})
}

// QuarantineDestinationMetadataWithOptions builds the physical table metadata
// of the opt-in quarantine table with explicit partitioning and governance
// options. When opts.PartitionExpirationDays is 0, partitions do not expire,
// matching DestinationMetadataWithOptions; callers that want the 30-day
// QuarantineDDL default should use QuarantineDestinationMetadata or pass
// DefaultQuarantinePartitionExpirationDays.
func QuarantineDestinationMetadataWithOptions(opts DestinationOptions) (*bq.TableMetadata, error) {
	return QuarantineDestinationMetadataForContract(DefaultContract, opts)
}

// QuarantineDestinationMetadataForContract builds the physical table metadata
// of the opt-in quarantine table for contract c with explicit partitioning and
// governance options.
func QuarantineDestinationMetadataForContract(c Contract, opts DestinationOptions) (*bq.TableMetadata, error) {
	if err := validatePartitionExpirationDays(opts.PartitionExpirationDays); err != nil {
		return nil, err
	}
	granularity, err := ValidatePartitionGranularity(string(opts.PartitionGranularity))
	if err != nil {
		return nil, err
	}
	if err := validateQuarantineClustering(opts.Clustering); err != nil {
		return nil, err
	}
	bqs, err := ToBigQuery(QuarantineTableSchemaForContract(c))
	if err != nil {
		return nil, err
	}
	var expiration time.Duration
	if opts.PartitionExpirationDays > 0 {
		expiration = time.Duration(opts.PartitionExpirationDays) * 24 * time.Hour
	}
	partType := bq.DayPartitioningType
	if granularity != "" {
		partType = granularity
	}
	clustering := slices.Clone(quarantineClusteringColumns)
	if len(opts.Clustering) > 0 {
		clustering = slices.Clone(opts.Clustering)
	}
	md := &bq.TableMetadata{
		Schema:                 bqs,
		RequirePartitionFilter: opts.RequirePartitionFilter,
		TimePartitioning: &bq.TimePartitioning{
			Type:       partType,
			Field:      "ingest_time",
			Expiration: expiration,
		},
		Clustering: &bq.Clustering{Fields: clustering},
	}
	if err := applyGovernanceOptionsForContract(md, opts, c); err != nil {
		return nil, err
	}
	return md, nil
}

func applyGovernanceOptionsForContract(md *bq.TableMetadata, opts DestinationOptions, c Contract) error {
	if opts.KMSKeyName != "" {
		md.EncryptionConfig = &bq.EncryptionConfig{KMSKeyName: opts.KMSKeyName}
	}
	if merged := mergeContractLabels(opts.Labels, c); len(merged) > 0 {
		if len(merged) > MaxBigQueryLabels {
			reserved := len(ContractLabels(c))
			if reserved > 0 {
				return fmt.Errorf(
					"merged table labels have %d entries, exceeding BigQuery's %d-label limit (%d reserved %s* schema labels plus customer labels)",
					len(merged), MaxBigQueryLabels, reserved, LabelSchemaPrefix,
				)
			}
			return fmt.Errorf(
				"table labels have %d entries, exceeding BigQuery's %d-label limit",
				len(merged), MaxBigQueryLabels,
			)
		}
		md.Labels = merged
	}
	if opts.MaxStaleness > 0 {
		md.MaxStaleness = bq.IntervalValueFromDuration(opts.MaxStaleness)
	}
	return nil
}

// SpanCompanionViewOrder lists the span companion views in dependency order so
// v_gen_ai_spans and v_mcp_spans are created before the rollup and trajectory
// views that query them.
var SpanCompanionViewOrder = []string{
	SpansAsAllSpansViewName,
	GenAISpansViewName,
	GenAIModelCostsViewName,
	GenAISessionsViewName,
	GenAIToolUsageViewName,
	GenAIAgentTrajectoryViewName,
	MCPSpansViewName,
	MCPToolUsageViewName,
	ServiceSpansViewName,
	HTTPRequestsViewName,
	ErrorSummaryViewName,
}

// CompanionViewsMetadata builds the optional companion views of one signal,
// keyed by view name, for the active default contract: otel_spans_as_allspans,
// v_gen_ai_spans, v_gen_ai_model_costs, v_gen_ai_sessions,
// v_gen_ai_tool_usage, v_gen_ai_agent_trajectory, v_mcp_spans,
// v_mcp_tool_usage, v_service_spans, v_http_requests, and v_error_summary for
// traces, and otel_logs_as_alllogs (over raw otel_logs) plus v_gen_ai_logs for
// logs. Except for otel_logs_as_alllogs, the views read the dedup views, never
// the raw tables, and v_gen_ai_logs reads the span dedup view as well as the
// log one, so v_gen_ai_logs can only be created once the span dedup view
// exists.
func CompanionViewsMetadata(
	project, dataset, spansTable, logsTable string, isSpans bool,
) map[string]*bq.TableMetadata {
	return CompanionViewsMetadataForContract(DefaultContract, project, dataset, spansTable, logsTable, isSpans)
}

// CompanionViewsMetadataForContract builds the optional companion views of one
// signal under contract c, keyed by view name.
func CompanionViewsMetadataForContract(
	_ Contract, project, dataset, spansTable, logsTable string, isSpans bool,
) map[string]*bq.TableMetadata {
	view := func(query string) *bq.TableMetadata {
		return &bq.TableMetadata{ViewQuery: query, UseLegacySQL: false}
	}
	if isSpans {
		return map[string]*bq.TableMetadata{
			SpansAsAllSpansViewName:      view(fmt.Sprintf(SpansAsAllSpansViewQuery, project, dataset, spansTable)),
			GenAISpansViewName:           view(fmt.Sprintf(GenAISpansViewQuery, project, dataset, spansTable)),
			GenAIModelCostsViewName:      view(fmt.Sprintf(GenAIModelCostsViewQuery, project, dataset)),
			GenAISessionsViewName:        view(fmt.Sprintf(GenAISessionsViewQuery, project, dataset)),
			GenAIToolUsageViewName:       view(fmt.Sprintf(GenAIToolUsageViewQuery, project, dataset)),
			GenAIAgentTrajectoryViewName: view(fmt.Sprintf(GenAIAgentTrajectoryViewQuery, project, dataset)),
			MCPSpansViewName:             view(fmt.Sprintf(MCPSpansViewQuery, project, dataset, spansTable)),
			MCPToolUsageViewName:         view(fmt.Sprintf(MCPToolUsageViewQuery, project, dataset)),
			ServiceSpansViewName:         view(fmt.Sprintf(ServiceSpansViewQuery, project, dataset, spansTable)),
			HTTPRequestsViewName:         view(fmt.Sprintf(HTTPRequestsViewQuery, project, dataset, spansTable)),
			ErrorSummaryViewName:         view(fmt.Sprintf(ErrorSummaryViewQuery, project, dataset, spansTable)),
		}
	}
	return map[string]*bq.TableMetadata{
		LogsAsAllLogsViewName: view(fmt.Sprintf(LogsAsAllLogsViewQuery, project, dataset, logsTable)),
		GenAILogsViewName:     view(fmt.Sprintf(GenAILogsViewQuery, project, dataset, logsTable, spansTable)),
	}
}

// MetricsCompanionViewsMetadata builds the optional companion views of the
// metrics signal that depend on the metrics table alone, keyed by view name,
// for the active default contract. v_gen_ai_metrics reads the metric dedup
// view of metricsTable and never the raw table.
func MetricsCompanionViewsMetadata(project, dataset, metricsTable string) map[string]*bq.TableMetadata {
	return MetricsCompanionViewsMetadataForContract(DefaultContract, project, dataset, metricsTable)
}

// MetricsCompanionViewsMetadataForContract builds the optional companion views
// of the metrics signal under contract c, keyed by view name.
func MetricsCompanionViewsMetadataForContract(_ Contract, project, dataset, metricsTable string) map[string]*bq.TableMetadata {
	return map[string]*bq.TableMetadata{
		GenAIMetricsViewName: {
			ViewQuery:    fmt.Sprintf(GenAIMetricsViewQuery, project, dataset, metricsTable),
			UseLegacySQL: false,
		},
	}
}

// MetricExemplarsCompanionViewMetadata builds the metadata for
// v_gen_ai_metric_exemplars for the active default contract.
func MetricExemplarsCompanionViewMetadata(project, dataset, spansTable string) *bq.TableMetadata {
	return MetricExemplarsCompanionViewMetadataForContract(DefaultContract, project, dataset, spansTable)
}

// MetricExemplarsCompanionViewMetadataForContract builds the metadata for
// v_gen_ai_metric_exemplars under contract c, which unnests exemplars from
// v_gen_ai_metrics and left-joins the span dedup view of spansTable. Because it
// depends on both the metric companion view and the span dedup view, whichever
// of the traces or metrics exporters starts second creates it once the peer's
// dedup view exists.
func MetricExemplarsCompanionViewMetadataForContract(_ Contract, project, dataset, spansTable string) *bq.TableMetadata {
	return &bq.TableMetadata{
		ViewQuery:    fmt.Sprintf(GenAIMetricExemplarsViewQuery, project, dataset, spansTable),
		UseLegacySQL: false,
	}
}

// ReconcileAdditiveSchema appends any NULLABLE or REPEATED fields present in
// want but missing from existing (both at top level and inside RECORD fields),
// matching column names case-insensitively as BigQuery does while preserving
// the existing fields' casing. Required fields missing from existing are not
// added because BigQuery does not permit adding REQUIRED columns to an
// existing table.
//
// The schema update sends the whole schema back, so every existing field,
// nested fields included, keeps the policy tags existing gives it, copied
// rather than shared. want comes from ToBigQuery, which sets no policy tags,
// so reconciliation never adds, changes or removes a tag, and a field that
// differs from want only in its tags or casing does not make the schema changed.
func ReconcileAdditiveSchema(existing bq.Schema, want *storagepb.TableSchema) (bq.Schema, bool, error) {
	if want == nil {
		if existing == nil {
			return nil, false, nil
		}
		merged, _ := reconcileBigQueryFields(existing, nil)
		return merged, false, nil
	}
	wantBQ, err := ToBigQuery(want)
	if err != nil {
		return nil, false, err
	}
	merged, changed := reconcileBigQueryFields(existing, wantBQ)
	return merged, changed, nil
}

func reconcileBigQueryFields(existing, want bq.Schema) (bq.Schema, bool) {
	wantByName := make(map[string]*bq.FieldSchema, len(want))
	for _, f := range want {
		if f != nil {
			key := asciiLower(f.Name)
			if _, exists := wantByName[key]; !exists {
				wantByName[key] = f
			}
		}
	}
	// seen holds the folded names of the existing fields and of the want
	// fields already considered for adding.
	seen := make(map[string]bool, len(existing)+len(want))
	merged := make(bq.Schema, 0, len(existing))
	changed := false
	for _, ef := range existing {
		if ef == nil {
			continue
		}
		key := asciiLower(ef.Name)
		seen[key] = true
		copyField := *ef
		copyField.PolicyTags = clonePolicyTags(ef.PolicyTags)
		wf, ok := wantByName[key]
		switch {
		case ok && ef.Type == bq.RecordFieldType && wf.Type == bq.RecordFieldType &&
			ef.Required == wf.Required && ef.Repeated == wf.Repeated:
			nestedMerged, nestedChanged := reconcileBigQueryFields(ef.Schema, wf.Schema)
			copyField.Schema = nestedMerged
			changed = changed || nestedChanged
		case ef.Schema != nil:
			// A RECORD that want does not reconcile still passes through
			// reconcileBigQueryFields(ef.Schema, nil), which drops the nil
			// slots of its nested schema and deep-copies the nested fields,
			// their policy tags and schemas included.
			copyField.Schema, _ = reconcileBigQueryFields(ef.Schema, nil)
		}
		merged = append(merged, &copyField)
	}
	for _, wf := range want {
		if wf == nil {
			continue
		}
		key := asciiLower(wf.Name)
		if seen[key] {
			continue
		}
		// As in wantByName, the first want field of a name decides: a later
		// case twin names the same BigQuery column, so it is never added,
		// even when the first is not added because it is REQUIRED.
		seen[key] = true
		if wf.Required {
			continue
		}
		merged = append(merged, copyAddedField(wf))
		changed = true
	}
	return merged, changed
}

// copyAddedField returns a copy of f, a field reconciliation adds from want,
// that shares no memory with it: its policy tags and nested fields are copied
// too, and the nil slots of its nested schemas are dropped. As in
// reconcileBigQueryFields, the first nested field of a name decides and a
// later case twin is dropped, but a REQUIRED nested field is kept, because
// BigQuery accepts REQUIRED fields inside a new RECORD.
func copyAddedField(f *bq.FieldSchema) *bq.FieldSchema {
	copyField := *f
	copyField.PolicyTags = clonePolicyTags(f.PolicyTags)
	if f.Schema != nil {
		seen := make(map[string]bool, len(f.Schema))
		copyField.Schema = make(bq.Schema, 0, len(f.Schema))
		for _, child := range f.Schema {
			if child == nil {
				continue
			}
			key := asciiLower(child.Name)
			if seen[key] {
				continue
			}
			seen[key] = true
			copyField.Schema = append(copyField.Schema, copyAddedField(child))
		}
	}
	return &copyField
}

// asciiLower returns s with the ASCII letters A-Z lower-cased and every other
// byte unchanged. Column names are matched case-insensitively with it rather
// than with strings.ToLower, which would also fold non-ASCII letters onto
// ASCII ones (the Kelvin sign U+212A lower-cases to "k") and so make two
// distinct columns look like one.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; 'A' <= c && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if c := b[j]; 'A' <= c && c <= 'Z' {
					b[j] = c + ('a' - 'A')
				}
			}
			return string(b)
		}
	}
	return s
}

// clonePolicyTags returns a copy of tags that shares no memory with it. An
// empty list stays empty and a nil list stays nil, so the update sends back
// exactly what BigQuery returned for the field.
func clonePolicyTags(tags *bq.PolicyTagList) *bq.PolicyTagList {
	if tags == nil {
		return nil
	}
	return &bq.PolicyTagList{Names: slices.Clone(tags.Names)}
}

var fieldTypePairs = []struct {
	storage  storagepb.TableFieldSchema_Type
	bigQuery bq.FieldType
}{
	{storagepb.TableFieldSchema_STRING, bq.StringFieldType},
	{storagepb.TableFieldSchema_INT64, bq.IntegerFieldType},
	{storagepb.TableFieldSchema_DOUBLE, bq.FloatFieldType},
	{storagepb.TableFieldSchema_STRUCT, bq.RecordFieldType},
	{storagepb.TableFieldSchema_BYTES, bq.BytesFieldType},
	{storagepb.TableFieldSchema_BOOL, bq.BooleanFieldType},
	{storagepb.TableFieldSchema_TIMESTAMP, bq.TimestampFieldType},
	{storagepb.TableFieldSchema_DATE, bq.DateFieldType},
	{storagepb.TableFieldSchema_TIME, bq.TimeFieldType},
	{storagepb.TableFieldSchema_DATETIME, bq.DateTimeFieldType},
	{storagepb.TableFieldSchema_GEOGRAPHY, bq.GeographyFieldType},
	{storagepb.TableFieldSchema_NUMERIC, bq.NumericFieldType},
	{storagepb.TableFieldSchema_BIGNUMERIC, bq.BigNumericFieldType},
	{storagepb.TableFieldSchema_INTERVAL, bq.IntervalFieldType},
	{storagepb.TableFieldSchema_JSON, bq.JSONFieldType},
	{storagepb.TableFieldSchema_RANGE, bq.RangeFieldType},
}

var storageToBigQueryType, bigQueryToStorageType = func() (
	map[storagepb.TableFieldSchema_Type]bq.FieldType,
	map[bq.FieldType]storagepb.TableFieldSchema_Type,
) {
	toBigQuery := make(map[storagepb.TableFieldSchema_Type]bq.FieldType, len(fieldTypePairs))
	toStorage := make(map[bq.FieldType]storagepb.TableFieldSchema_Type, len(fieldTypePairs))
	for _, pair := range fieldTypePairs {
		toBigQuery[pair.storage] = pair.bigQuery
		toStorage[pair.bigQuery] = pair.storage
	}
	return toBigQuery, toStorage
}()

// ToBigQuery derives the metadata API schema from the Storage Write API
// schema. The storagepb value is the single typed contract used for both table
// creation and row encoding.
func ToBigQuery(in *storagepb.TableSchema) (bq.Schema, error) {
	if in == nil {
		return nil, fmt.Errorf("storage schema is nil")
	}
	return fieldsToBigQuery(in.GetFields())
}

func fieldsToBigQuery(in []*storagepb.TableFieldSchema) (bq.Schema, error) {
	out := make(bq.Schema, 0, len(in))
	for _, field := range in {
		if field == nil {
			return nil, fmt.Errorf("schema contains a nil field")
		}
		typ, ok := storageToBigQueryType[field.GetType()]
		if !ok {
			return nil, fmt.Errorf("field %q has unsupported type %s", field.GetName(), field.GetType())
		}
		converted := &bq.FieldSchema{
			Name:                   field.GetName(),
			Description:            field.GetDescription(),
			Type:                   typ,
			MaxLength:              field.GetMaxLength(),
			Precision:              field.GetPrecision(),
			Scale:                  field.GetScale(),
			DefaultValueExpression: field.GetDefaultValueExpression(),
		}
		switch field.GetMode() {
		case storagepb.TableFieldSchema_NULLABLE:
		case storagepb.TableFieldSchema_REQUIRED:
			converted.Required = true
		case storagepb.TableFieldSchema_REPEATED:
			converted.Repeated = true
		default:
			return nil, fmt.Errorf("field %q has unsupported mode %s", field.GetName(), field.GetMode())
		}
		if precision := field.GetTimestampPrecision(); precision != nil {
			converted.TimestampPrecision = precision.GetValue()
		}
		if rangeType := field.GetRangeElementType(); rangeType != nil {
			convertedType, ok := storageToBigQueryType[rangeType.GetType()]
			if !ok {
				return nil, fmt.Errorf("field %q has unsupported range element type %s", field.GetName(), rangeType.GetType())
			}
			converted.RangeElementType = &bq.RangeElementType{Type: convertedType}
		}
		var err error
		converted.Schema, err = fieldsToBigQuery(field.GetFields())
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", field.GetName(), err)
		}
		out = append(out, converted)
	}
	return out, nil
}

// FromBigQuery converts metadata returned by BigQuery into the canonical
// Storage Write API form so startup validation compares types, modes, and
// nested fields rather than names alone.
func FromBigQuery(in bq.Schema) (*storagepb.TableSchema, error) {
	fields, err := fieldsFromBigQuery(in)
	if err != nil {
		return nil, err
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("destination table reports no columns")
	}
	return &storagepb.TableSchema{Fields: fields}, nil
}

func fieldsFromBigQuery(in bq.Schema) ([]*storagepb.TableFieldSchema, error) {
	out := make([]*storagepb.TableFieldSchema, 0, len(in))
	for _, field := range in {
		if field == nil {
			return nil, fmt.Errorf("schema contains a nil field")
		}
		typ, ok := bigQueryToStorageType[field.Type]
		if !ok {
			return nil, fmt.Errorf("field %q has unsupported type %s", field.Name, field.Type)
		}
		if field.Required && field.Repeated {
			return nil, fmt.Errorf("field %q cannot be both required and repeated", field.Name)
		}
		mode := storagepb.TableFieldSchema_NULLABLE
		if field.Required {
			mode = storagepb.TableFieldSchema_REQUIRED
		} else if field.Repeated {
			mode = storagepb.TableFieldSchema_REPEATED
		}
		converted := &storagepb.TableFieldSchema{
			Name:                   field.Name,
			Description:            field.Description,
			Type:                   typ,
			Mode:                   mode,
			MaxLength:              field.MaxLength,
			Precision:              field.Precision,
			Scale:                  field.Scale,
			DefaultValueExpression: field.DefaultValueExpression,
		}
		if field.TimestampPrecision != 0 {
			converted.TimestampPrecision = wrapperspb.Int64(field.TimestampPrecision)
		}
		if field.RangeElementType != nil {
			rangeType, ok := bigQueryToStorageType[field.RangeElementType.Type]
			if !ok {
				return nil, fmt.Errorf("field %q has unsupported range element type %s", field.Name, field.RangeElementType.Type)
			}
			converted.RangeElementType = &storagepb.TableFieldSchema_FieldElementType{Type: rangeType}
		}
		var err error
		converted.Fields, err = fieldsFromBigQuery(field.Schema)
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", field.Name, err)
		}
		out = append(out, converted)
	}
	return out, nil
}

// CompatibilityDifferences reports missing, incompatible, or duplicate ASCII
// case-insensitive fields in have, matching column names case-insensitively as
// BigQuery does. Extra destination fields are allowed because older exporters
// leave additive nullable columns unset, provided they are not REQUIRED and do
// not introduce duplicate case-insensitive column names.
func CompatibilityDifferences(want, have *storagepb.TableSchema) []string {
	if want == nil {
		return nil
	}
	if have == nil {
		return []string{"destination schema is nil"}
	}
	return fieldDifferences("", "", want.GetFields(), have.GetFields())
}

// fieldDifferences compares the want fields under the contract path prefix
// with the have fields under the table path havePrefix, which can spell the
// same columns in different cases. A mismatch on a column whose table path is
// spelled differently from its contract path also names the table spelling,
// and an extra REQUIRED column, which only the table has, is named by its
// table path.
func fieldDifferences(prefix, havePrefix string, want, have []*storagepb.TableFieldSchema) []string {
	byName := make(map[string]*storagepb.TableFieldSchema, len(have))
	var differences []string
	for _, field := range have {
		if field == nil {
			continue
		}
		key := asciiLower(field.GetName())
		if first, exists := byName[key]; exists {
			havePath := strings.TrimPrefix(havePrefix+"."+field.GetName(), ".")
			differences = append(differences, fmt.Sprintf("%s is a duplicate column (conflicts with %q)", havePath, first.GetName()))
			continue
		}
		byName[key] = field
	}
	wantedNames := make(map[string]bool, len(want))
	for _, expected := range want {
		if expected == nil {
			continue
		}
		key := asciiLower(expected.GetName())
		wantedNames[key] = true
		path := strings.TrimPrefix(prefix+"."+expected.GetName(), ".")
		actual, ok := byName[key]
		if !ok {
			differences = append(differences, path+" is missing")
			continue
		}
		havePath := strings.TrimPrefix(havePrefix+"."+actual.GetName(), ".")
		label := path
		if havePath != path {
			label = fmt.Sprintf("%s (table column %q)", path, havePath)
		}
		if actual.GetType() != expected.GetType() {
			differences = append(differences, fmt.Sprintf(
				"%s has type %s, want %s", label, actual.GetType(), expected.GetType()))
		}
		if !isCompatibleFieldMode(expected.GetMode(), actual.GetMode()) {
			differences = append(differences, fmt.Sprintf(
				"%s has mode %s, want %s", label, actual.GetMode(), expected.GetMode()))
		}
		if actual.GetMaxLength() != expected.GetMaxLength() {
			differences = append(differences, fmt.Sprintf(
				"%s has max length %d, want %d", label, actual.GetMaxLength(), expected.GetMaxLength()))
		}
		if actual.GetPrecision() != expected.GetPrecision() {
			differences = append(differences, fmt.Sprintf(
				"%s has precision %d, want %d", label, actual.GetPrecision(), expected.GetPrecision()))
		}
		if actual.GetScale() != expected.GetScale() {
			differences = append(differences, fmt.Sprintf(
				"%s has scale %d, want %d", label, actual.GetScale(), expected.GetScale()))
		}
		if actual.GetDefaultValueExpression() != expected.GetDefaultValueExpression() {
			differences = append(differences, fmt.Sprintf(
				"%s has default value expression %q, want %q", label,
				actual.GetDefaultValueExpression(), expected.GetDefaultValueExpression()))
		}
		if actual.GetTimestampPrecision().GetValue() != expected.GetTimestampPrecision().GetValue() {
			differences = append(differences, fmt.Sprintf(
				"%s has timestamp precision %d, want %d", label,
				actual.GetTimestampPrecision().GetValue(), expected.GetTimestampPrecision().GetValue()))
		}
		actualRangeType, expectedRangeType := actual.GetRangeElementType(), expected.GetRangeElementType()
		if (actualRangeType == nil) != (expectedRangeType == nil) ||
			actualRangeType.GetType() != expectedRangeType.GetType() {
			differences = append(differences, fmt.Sprintf(
				"%s has range element type %s, want %s", label,
				actualRangeType.GetType(), expectedRangeType.GetType()))
		}
		differences = append(differences,
			fieldDifferences(path, havePath, expected.GetFields(), actual.GetFields())...)
	}
	for _, actual := range have {
		if actual == nil || wantedNames[asciiLower(actual.GetName())] {
			continue
		}
		havePath := strings.TrimPrefix(havePrefix+"."+actual.GetName(), ".")
		if actual.GetMode() == storagepb.TableFieldSchema_REQUIRED {
			differences = append(differences, havePath+" is an extra REQUIRED field")
		}
		if len(actual.GetFields()) > 0 {
			differences = append(differences, duplicateFieldDifferences(havePath, actual.GetFields())...)
		}
	}
	return differences
}

func duplicateFieldDifferences(havePrefix string, fields []*storagepb.TableFieldSchema) []string {
	seen := make(map[string]string, len(fields))
	var differences []string
	for _, field := range fields {
		if field == nil {
			continue
		}
		havePath := strings.TrimPrefix(havePrefix+"."+field.GetName(), ".")
		key := asciiLower(field.GetName())
		if first, exists := seen[key]; exists {
			differences = append(differences, fmt.Sprintf("%s is a duplicate column (conflicts with %q)", havePath, first))
		} else {
			seen[key] = field.GetName()
		}
		if len(field.GetFields()) > 0 {
			differences = append(differences, duplicateFieldDifferences(havePath, field.GetFields())...)
		}
	}
	return differences
}

// isCompatibleFieldMode reports whether an existing BigQuery column mode
// (haveMode) can accept rows written under the contract mode (wantMode).
// REQUIRED -> NULLABLE relaxation on the destination table is allowed because
// BigQuery supports relaxing REQUIRED columns in place and writers still
// populate non-null values; the reverse (NULLABLE -> REQUIRED) and any
// REPEATED mismatch are rejected.
func isCompatibleFieldMode(wantMode, haveMode storagepb.TableFieldSchema_Mode) bool {
	if wantMode == haveMode {
		return true
	}
	return wantMode == storagepb.TableFieldSchema_REQUIRED &&
		haveMode == storagepb.TableFieldSchema_NULLABLE
}

// MigrationGuideURL is the published docs/migration.md, which every schema
// refusal points at.
const MigrationGuideURL = "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/docs/migration.md"

// ValidateTableLabels checks md.Labels against contract c without inspecting
// table columns. Fatal label errors (malformed otel_schema_* keys, unsupported
// variant, or incompatible major/minor version) return an error; non-fatal
// notices (missing labels under v1, 0.3.0 -> 1.0.0 promotion hint, or minor
// version ahead/behind) are returned as warnings.
func ValidateTableLabels(c Contract, md *bq.TableMetadata, subject string) (warnings []string, err error) {
	maj, minVer, _, _, ok := c.VersionCoordinates()
	if !ok {
		return nil, fmt.Errorf("unsupported schema contract %s", c)
	}
	return ValidateTableLabelsForVersion(maj, minVer, c.String(), md, subject)
}

// ValidateTableLabelsForVersion checks md.Labels against a writer's explicit
// (writerMajor, writerMinor, writerVersion) coordinates without inspecting
// table columns.
func ValidateTableLabelsForVersion(
	writerMajor, writerMinor int,
	writerVersion string,
	md *bq.TableMetadata,
	subject string,
) (warnings []string, err error) {
	if md == nil {
		return nil, fmt.Errorf("%s returned nil metadata", subject)
	}
	parsed, labelErr := ParseSchemaLabels(md.Labels)
	if labelErr != nil {
		return nil, fmt.Errorf("%s has invalid otel_schema_* labels: %w", subject, labelErr)
	}
	if !parsed.Present {
		return []string{
			fmt.Sprintf(
				"%s is missing otel_schema_* labels; admitting because table structure matches %s",
				subject, writerVersion,
			),
		}, nil
	}
	if parsed.Variant != SchemaVariantDefault {
		return nil, fmt.Errorf(
			"%s has unsupported %s=%q, want %q — see %s",
			subject, LabelSchemaVariant, parsed.Variant, SchemaVariantDefault, MigrationGuideURL,
		)
	}

	isCandidatePair := (parsed.Major == 0 && parsed.Minor == 3 && writerMajor == 1 && writerMinor == 0) ||
		(parsed.Major == 1 && parsed.Minor == 0 && writerMajor == 0 && writerMinor == 3)
	sameMajorMinor := parsed.Major == writerMajor && parsed.Minor == writerMinor
	sameOneX := parsed.Major == 1 && writerMajor == 1

	if !isCandidatePair && !sameMajorMinor && !sameOneX {
		return nil, fmt.Errorf(
			"%s schema labels %d.%d.%d are incompatible with writer %s — create or migrate the table before starting (%s)",
			subject, parsed.Major, parsed.Minor, parsed.Patch, writerVersion, MigrationGuideURL,
		)
	}

	switch {
	case parsed.Major == 0 && parsed.Minor == 3 && writerMajor == 1 && writerMinor == 0:
		target := tableTargetFromMetadata(md, subject)
		return []string{
			fmt.Sprintf(
				"%s carries candidate schema labels 0.3.%d while writer is %s; promote labels in place without rewriting rows (required before upgrading past 1.0.x): "+
					"bq update --set_label %s:1 --set_label %s:0 --set_label %s:0 --set_label %s:%s %s",
				subject, parsed.Patch, writerVersion,
				LabelSchemaMajor, LabelSchemaMinor, LabelSchemaPatch, LabelSchemaVariant, SchemaVariantDefault, shellQuoteSingle(target),
			),
		}, nil
	case sameOneX && parsed.Minor > writerMinor:
		return []string{
			fmt.Sprintf(
				"%s schema labels %d.%d.%d are ahead of writer %s; admitting because table structure is compatible",
				subject, parsed.Major, parsed.Minor, parsed.Patch, writerVersion,
			),
		}, nil
	case sameOneX && parsed.Minor < writerMinor:
		return []string{
			fmt.Sprintf(
				"%s schema labels %d.%d.%d are behind writer %s; admitting because table structure is compatible",
				subject, parsed.Major, parsed.Minor, parsed.Patch, writerVersion,
			),
		}, nil
	default:
		return nil, nil
	}
}

// ValidateTableLabelsAndStructure checks an existing BigQuery table's schema
// structure and otel_schema_* labels against contract c. Non-fatal notices
// (missing labels with matching structure, bidirectional 0.3.0 <-> 1.0.0
// promotion hints, or a minor version ahead/behind) are returned as warnings;
// structural incompatibilities or breaking label versions return an actionable
// error.
func ValidateTableLabelsAndStructure(
	c Contract, want *storagepb.TableSchema, md *bq.TableMetadata, subject string,
) (warnings []string, err error) {
	maj, minVer, _, _, ok := c.VersionCoordinates()
	if !ok {
		return nil, fmt.Errorf("unsupported schema contract %s", c)
	}
	return ValidateTableLabelsAndStructureForVersion(maj, minVer, c.String(), want, md, subject)
}

// ValidateTableLabelsAndStructureForVersion validates md against a writer's
// explicit (writerMajor, writerMinor, writerVersion) coordinates and schema.
func ValidateTableLabelsAndStructureForVersion(
	writerMajor, writerMinor int,
	writerVersion string,
	want *storagepb.TableSchema,
	md *bq.TableMetadata,
	subject string,
) (warnings []string, err error) {
	if md == nil {
		return nil, fmt.Errorf("%s returned nil metadata", subject)
	}
	have, err := FromBigQuery(md.Schema)
	if err != nil {
		return nil, fmt.Errorf("%s has an unreadable schema: %w", subject, err)
	}
	diffs := CompatibilityDifferences(want, have)
	warnings, labelErr := ValidateTableLabelsForVersion(writerMajor, writerMinor, writerVersion, md, subject)
	if labelErr != nil {
		if _, parseErr := ParseSchemaLabels(md.Labels); parseErr != nil && len(diffs) > 0 {
			return nil, fmt.Errorf(
				"%s has invalid otel_schema_* labels (%w) and does not match schema %s: %v — see %s",
				subject, parseErr, writerVersion, diffs, MigrationGuideURL,
			)
		}
		return nil, labelErr
	}
	isV0Alpha3OrNewer := writerMajor >= 1 || (writerMajor == 0 && writerMinor >= 3)
	if col, legacy := FirstV0Alpha2Column(have); isV0Alpha3OrNewer && legacy {
		if len(diffs) > 0 {
			return nil, fmt.Errorf(
				"%s appears to use an older v0alpha2 schema (legacy v0alpha2 column %s is present; differences: %v); migrate to %s before starting: %s",
				subject, col, diffs, writerVersion, MigrationGuideURL,
			)
		}
		return nil, fmt.Errorf(
			"%s appears to use an older v0alpha2 schema (legacy v0alpha2 column %s is present); migrate to %s before starting: %s",
			subject, col, writerVersion, MigrationGuideURL,
		)
	}
	if len(diffs) > 0 {
		guide := MigrationGuideURL
		if writerMajor == 1 && writerMinor == 1 && slices.Contains(diffs, "is_truncated is missing") {
			guide = MigrationGuideURL + "#v100--v110"
		}
		return nil, fmt.Errorf(
			"%s does not match schema %s: %v — create or migrate the table before starting (%s)",
			subject, writerVersion, diffs, guide,
		)
	}
	return warnings, nil
}

// v0alpha2RetiredColumns holds, as lowercase dotted paths from the table root,
// every column a v0alpha2 table had that v1.0.0 removed: the columns of
// testdata/v0alpha2_golden.json that testdata/v1.0.0_golden.json
// lacks, across all four tables. The fields of a retired STRUCT, such as
// payload_refs.object_ref, go with it and are not listed.
var v0alpha2RetiredColumns = map[string]bool{
	"schema_version":                          true,
	"payload_refs":                            true,
	"record_fingerprint":                      true,
	"attributes_schema":                       true,
	"metric_metadata_schema":                  true,
	"resource.attributes_schema":              true,
	"instrumentation_scope.attributes_schema": true,
	"events.attributes_schema":                true,
	"links.attributes_schema":                 true,
	"exemplars.filtered_attributes_schema":    true,
}

// FirstV0Alpha2Column returns the dotted path of the first column of have, in
// table order, that v1.0.0 retired from v0alpha2, such as schema_version or
// resource.attributes_schema. Only those exact paths count, compared without
// regard to case as BigQuery compares column names, folding ASCII letters only
// (see asciiLower): a column a customer added, such as tenant_schema,
// resource.k8s_schema, or custom.schema_version, is not a v0alpha2 column.
// The exporter's startup check and bq-otel-validate both decide with it, so
// they agree on which tables need docs/migration.md.
func FirstV0Alpha2Column(have *storagepb.TableSchema) (string, bool) {
	if have == nil {
		return "", false
	}
	return firstV0Alpha2Column("", have.GetFields())
}

func firstV0Alpha2Column(prefix string, fields []*storagepb.TableFieldSchema) (string, bool) {
	for _, fld := range fields {
		if fld == nil {
			continue
		}
		path := prefix + fld.GetName()
		if v0alpha2RetiredColumns[asciiLower(path)] {
			return path, true
		}
		if col, ok := firstV0Alpha2Column(path+".", fld.GetFields()); ok {
			return col, true
		}
	}
	return "", false
}

func shellQuoteSingle(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func tableTargetFromMetadata(md *bq.TableMetadata, subject string) string {
	if md != nil && md.FullID != "" {
		return md.FullID
	}
	trimmed := strings.TrimPrefix(subject, "destination table ")
	trimmed = strings.TrimPrefix(trimmed, "quarantine table ")
	if strings.Count(trimmed, ".") == 2 {
		proj, rest, _ := strings.Cut(trimmed, ".")
		return proj + ":" + rest
	}
	return trimmed
}

// PromoteSchemaLabelsUpdate computes the label map needed to promote an
// existing v1.x table's otel_schema_* labels forward to c without downgrading
// higher minor/patch versions or stripping customer labels. It returns
// changed=false for unlabeled, malformed, non-default-variant, or non-1.x
// tables so callers only issue label updates during valid in-place 1.x
// promotions (such as 1.0.0 -> 1.1.0).
func PromoteSchemaLabelsUpdate(existingLabels map[string]string, c Contract) (map[string]string, bool) {
	maj, minVer, pat, variant, ok := c.VersionCoordinates()
	if !ok || maj != 1 {
		return maps.Clone(existingLabels), false
	}
	parsed, err := ParseSchemaLabels(existingLabels)
	if err != nil || !parsed.Present || parsed.Major != maj || parsed.Variant != variant {
		return maps.Clone(existingLabels), false
	}
	if parsed.Minor > minVer || (parsed.Minor == minVer && parsed.Patch >= pat) {
		return maps.Clone(existingLabels), false
	}
	return mergeContractLabels(existingLabels, c), true
}
