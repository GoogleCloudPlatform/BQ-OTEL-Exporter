// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package validate runs the preflight checks of the bq-otel-validate command
// against the BigQuery dataset an exporter deployment writes to, before
// production traffic is routed to it:
//
//   - schema: the dataset exists, and the span, log, metric, and quarantine
//     tables can take rows of the current schema contract;
//   - views: a dry run of each of the 15 companion views, with a filter on the
//     column that prunes its partitions, compiles, so a view that BigQuery
//     rejects because a table it reads requires a partition filter is found;
//   - iam: the identity running the checks has bigquery.datasets.get on the
//     dataset and bigquery.tables.get and bigquery.tables.updateData on each
//     table, plus bigquery.jobs.create on the project when the view dry runs
//     run;
//   - storage_write: the Storage Write API gRPC endpoint answers a
//     GetWriteStream call for a table's _default stream.
//
// Opt-in categories (enabled only when requested via -checks, CLI flags, or
// matching -config settings) perform non-destructive testIamPermissions probes:
//
//   - offload: storage.objects.create and storage.objects.get on the GCS
//     offload bucket;
//   - cmek: verifies the BigQuery encryption service agent holds
//     roles/cloudkms.cryptoKeyEncrypterDecrypter on each configured Cloud KMS
//     key;
//   - auto_create: verifies project-level create/job permissions via Cloud
//     Resource Manager, table-level update/index permissions via BigQuery
//     tables.testIamPermissions, and warns when dataset-scoped creation
//     bindings cannot be observed at the project level.
//
// Every failed check carries a remediation. Dry runs process no data, and no
// check writes to BigQuery or Cloud Storage.
package validate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unsafe"

	"cloud.google.com/go/auth/credentials"
	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

// Default table names, matching the exporter's traces.table, logs.table,
// metrics.table, and quarantine.table defaults.
const (
	DefaultTracesTable     = "otel_spans"
	DefaultLogsTable       = "otel_logs"
	DefaultMetricsTable    = "otel_metrics"
	DefaultQuarantineTable = "otel_quarantine"
)

// DefaultProbeTimeout bounds the Storage Write API reachability probe when
// Config.ProbeTimeout is zero.
const DefaultProbeTimeout = 30 * time.Second

// Signal names a telemetry signal whose table and companion views are
// checked.
type Signal string

// The signals Config.Signals accepts.
const (
	SignalTraces  Signal = "traces"
	SignalLogs    Signal = "logs"
	SignalMetrics Signal = "metrics"
)

var allSignals = []Signal{SignalTraces, SignalLogs, SignalMetrics}

// Category groups related checks.
type Category string

// The check categories, in the order a Report lists them.
const (
	CategorySchema       Category = "schema"
	CategoryViews        Category = "views"
	CategoryIAM          Category = "iam"
	CategoryStorageWrite Category = "storage_write"
	CategoryOffload      Category = "offload"
	CategoryCMEK         Category = "cmek"
	CategoryAutoCreate   Category = "auto_create"
)

var (
	defaultCategories = []Category{CategorySchema, CategoryViews, CategoryIAM, CategoryStorageWrite}
	optInCategories   = []Category{CategoryOffload, CategoryCMEK, CategoryAutoCreate}
	allCategories     = append(slices.Clone(defaultCategories), optInCategories...)
)

// Status is the outcome of one check. Only StatusFail makes a report
// non-conforming.
type Status string

// The check outcomes.
const (
	StatusPass Status = "pass"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
	StatusSkip Status = "skip"
)

const (
	permDatasetsGet      = "bigquery.datasets.get"
	permTablesGet        = "bigquery.tables.get"
	permTablesUpdateData = "bigquery.tables.updateData"
	permJobsCreate       = "bigquery.jobs.create"
)

const maxProjectIDLength = 128

var (
	// projectIDPattern accepts project IDs, including domain-scoped ones
	// such as "example.com:my-project". Domain prefixes must start with an
	// alphanumeric character and total length is capped at maxProjectIDLength
	// to stay aligned with schema DDL identifier validation.
	projectIDPattern = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]*:)?[a-z0-9][a-z0-9-]*$`)
	// routedProjectIDPattern mirrors exporter Config.Validate's projectPattern
	// for routing.allowed_destinations entries: 6-30 chars starting with a
	// lowercase letter, with an optional domain prefix starting with an
	// alphanumeric character (rejecting numeric project numbers) and total
	// length capped at maxProjectIDLength.
	routedProjectIDPattern = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9.-]*\.[a-z]{2,}:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	datasetIDPattern       = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	// tableIDPattern is BigQuery's table name character set: letters,
	// marks, numbers, connectors (including "_"), dashes, and spaces,
	// requiring at least one non-space character.
	tableIDPattern = regexp.MustCompile(`^[\p{L}\p{M}\p{N}\p{Pc}\p{Pd}\p{Zs}]*[\p{L}\p{M}\p{N}\p{Pc}\p{Pd}][\p{L}\p{M}\p{N}\p{Pc}\p{Pd}\p{Zs}]*$`)
)

func isValidProjectID(id string) bool {
	return len(id) <= maxProjectIDLength && projectIDPattern.MatchString(id)
}

func isValidRoutedProjectID(id string) bool {
	return len(id) <= maxProjectIDLength && routedProjectIDPattern.MatchString(id)
}

// RoutingDestination is one dynamic multi-tenant routing target from an
// exporter's routing.allowed_destinations configuration. Empty table overrides
// inherit Config.TracesTable, Config.LogsTable, and Config.MetricsTable.
type RoutingDestination struct {
	Alias        string
	Project      string
	Dataset      string
	TracesTable  string
	LogsTable    string
	MetricsTable string
}

// Config selects what Run checks and how it reaches BigQuery.
type Config struct {
	// Project holds the dataset. The view dry runs run as query jobs in it.
	Project string
	// Dataset is the dataset the exporter writes to.
	Dataset string
	// Signals lists the signals whose tables and companion views are
	// checked. Empty means all three.
	Signals []Signal
	// SkipQuarantine leaves the quarantine table out, for deployments that
	// do not enable quarantine.
	SkipQuarantine bool
	// TracesTable, LogsTable, MetricsTable, and QuarantineTable name the
	// tables. Empty means the exporter's default name. The tables a run
	// checks must have names that differ case-insensitively.
	TracesTable     string
	LogsTable       string
	MetricsTable    string
	QuarantineTable string
	// Checks lists the categories to run. Empty runs the default categories
	// (schema, views, iam, storage_write) plus any opt-in category implied by
	// OffloadBucket, KMSKeys, or AutoCreate.
	Checks []Category
	// OffloadBucket names the GCS bucket checked by the opt-in offload IAM
	// probe. Setting it enables CategoryOffload when Checks is empty.
	OffloadBucket string
	// KMSKeys lists Cloud KMS crypto key resource names checked by the opt-in
	// cmek IAM probe. Setting it enables CategoryCMEK when Checks is empty.
	KMSKeys []string
	// SignalKMSKeys and QuarantineKMSKeys optionally scope CategoryCMEK keys
	// in routed mode when keys come from a Collector -config file rather than
	// an explicit -kms-key flag. When either is non-empty in routed mode,
	// SignalKMSKeys are checked only against projects with routed signal
	// tables and QuarantineKMSKeys only against the static Project when
	// SkipQuarantine is false. When both are empty, KMSKeys applies to every
	// routed project.
	SignalKMSKeys     []string
	QuarantineKMSKeys []string
	// AutoCreate enables the opt-in auto_create IAM probe when Checks is empty.
	AutoCreate bool
	// AutoCreatePermissions overrides the BigQuery permissions checked by
	// CategoryAutoCreate (for example, the subset implied by -config
	// auto_create.* settings). Empty probes the default set for -auto-create.
	AutoCreatePermissions []string
	// AutoCreateTables records that auto_create.tables is enabled in the
	// exporter configuration, enabling routed <table>_dedup view collision
	// validation matching bigqueryexporter.Config.Validate().
	AutoCreateTables bool
	// ClientOptions configure the BigQuery REST client. With none, it uses
	// Application Default Credentials.
	ClientOptions []option.ClientOption
	// WriteClientOptions configure the Storage Write API client. Nil means
	// Application Default Credentials and the default endpoint.
	WriteClientOptions []option.ClientOption
	// StorageClientOptions configure the Cloud Storage HTTP client used by
	// CategoryOffload. Nil means Application Default Credentials and the
	// default endpoint.
	StorageClientOptions []option.ClientOption
	// KMSClientOptions configure the Cloud KMS HTTP client used by
	// CategoryCMEK. Nil means Application Default Credentials and the default
	// endpoint.
	KMSClientOptions []option.ClientOption
	// ResourceManagerClientOptions configure the Cloud Resource Manager HTTP
	// client used by CategoryAutoCreate. Nil means Application Default
	// Credentials and the default endpoint.
	ResourceManagerClientOptions []option.ClientOption
	// ProbeTimeout bounds the Storage Write API probe. Zero means
	// DefaultProbeTimeout.
	ProbeTimeout time.Duration
	// Location names the BigQuery dataset and dry-run query job location
	// (for example "US", "EU", or "europe-west1"). Empty auto-detects the
	// location from the dataset's metadata when available.
	Location string

	// Contract selects the schema contract validated against BigQuery. Zero
	// defaults to ContractV1 (1.0.0).
	Contract schema.Contract

	// RoutedDestinations lists dynamic multi-tenant routing targets from
	// routing.allowed_destinations when routing.from_resource_attribute is set.
	// When non-empty, signal tables, _dedup views, table IAM, Storage Write
	// reachability, and auto-create checks are validated against every routed
	// destination instead of the static (Project, Dataset) signal tables; the
	// static (Project, Dataset) is checked only for the quarantine table when
	// SkipQuarantine is false (matching exporter startup semantics).
	RoutedDestinations []RoutingDestination
}

// Check is the outcome of one preflight check.
type Check struct {
	Category Category `json:"category"`
	// Name identifies the check within its category, such as "logs table"
	// or "v_gen_ai_spans".
	Name string `json:"name"`
	// Resource is the project, dataset, table, or view the check is about.
	Resource string `json:"resource"`
	Status   Status `json:"status"`
	Detail   string `json:"detail"`
	// Remediation says how to fix a failed check, or what a warning means.
	Remediation string `json:"remediation,omitempty"`
}

// Summary counts the checks of a report by status.
type Summary struct {
	Pass int `json:"pass"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
	Skip int `json:"skip"`
}

// Report is the result of Run.
type Report struct {
	Project            string   `json:"project"`
	Dataset            string   `json:"dataset"`
	RoutedDestinations []string `json:"routed_destinations,omitempty"`
	SchemaVersion      string   `json:"schema_version"`
	// Conforms is true when the run completed and no check failed.
	Conforms bool `json:"conforms"`
	// Incomplete is true when the run ended early because the context was
	// canceled or its deadline expired.
	Incomplete bool    `json:"incomplete,omitempty"`
	Summary    Summary `json:"summary"`
	Checks     []Check `json:"checks"`
}

// ParseSignals parses a comma-separated list of signals.
func ParseSignals(s string) ([]Signal, error) {
	var out []Signal
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		sig := Signal(part)
		if !slices.Contains(allSignals, sig) {
			return nil, fmt.Errorf("unknown signal %q: want traces, logs, or metrics", part)
		}
		if !slices.Contains(out, sig) {
			out = append(out, sig)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no signal given")
	}
	return out, nil
}

// ParseCategories parses a comma-separated list of check categories.
// Hyphenated spellings ("storage-write", "auto-create") are canonicalized to
// their underscored Category constants.
func ParseCategories(s string) ([]Category, error) {
	var out []Category
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		cat := Category(strings.ReplaceAll(part, "-", "_"))
		if !slices.Contains(allCategories, cat) {
			return nil, fmt.Errorf("unknown check %q: want schema, views, iam, storage-write, offload, cmek, or auto-create", part)
		}
		if !slices.Contains(out, cat) {
			out = append(out, cat)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no check given")
	}
	return out, nil
}

// tableSpec is one table Run checks, with its metadata once read.
type tableSpec struct {
	label      string // "traces table"
	signal     Signal // empty for the quarantine table
	contract   schema.Contract
	id         string
	want       *storagepb.TableSchema
	wantLayout *bq.TableMetadata
	ddl        string // the internal/schema constants that create it
	md         *bq.TableMetadata
	err        error
}

// companionView describes how to dry-run one companion view.
type companionView struct {
	name string
	// filterColumn is the view column whose filter reaches the partitioned
	// tables the view reads (README, "Filtering the GenAI views by time").
	filterColumn string
	// filterIsDate is true when filterColumn is a DATE, not a TIMESTAMP.
	filterIsDate bool
	// unprunable marks the views that join spans on a time window that
	// depends on each row. BigQuery cannot use it to skip span partitions,
	// so it rejects every query over them while the spans table requires a
	// partition filter, and the exporter then skips them unless
	// auto_create.allow_unprunable_views is set.
	unprunable bool
	// signals lists the signals whose tables the view reads.
	signals []Signal
}

// companionViews lists the 15 companion views in the order the exporter
// creates them.
var companionViews = []companionView{
	{name: schema.SpansAsAllSpansViewName, filterColumn: "start_time", signals: []Signal{SignalTraces}},
	{name: schema.GenAISpansViewName, filterColumn: "start_time", signals: []Signal{SignalTraces}},
	{name: schema.GenAIModelCostsViewName, filterColumn: "usage_hour", signals: []Signal{SignalTraces}},
	{name: schema.GenAISessionsViewName, filterColumn: "session_start_date", filterIsDate: true, signals: []Signal{SignalTraces}},
	{name: schema.GenAIToolUsageViewName, filterColumn: "usage_hour", signals: []Signal{SignalTraces}},
	{name: schema.GenAIAgentTrajectoryViewName, filterColumn: "start_time", unprunable: true, signals: []Signal{SignalTraces}},
	{name: schema.MCPSpansViewName, filterColumn: "start_time", signals: []Signal{SignalTraces}},
	{name: schema.MCPToolUsageViewName, filterColumn: "usage_hour", signals: []Signal{SignalTraces}},
	{name: schema.ServiceSpansViewName, filterColumn: "start_time", signals: []Signal{SignalTraces}},
	{name: schema.HTTPRequestsViewName, filterColumn: "start_time", signals: []Signal{SignalTraces}},
	{name: schema.ErrorSummaryViewName, filterColumn: "usage_hour", signals: []Signal{SignalTraces}},
	{name: schema.LogsAsAllLogsViewName, filterColumn: "timestamp", signals: []Signal{SignalLogs}},
	{name: schema.GenAILogsViewName, filterColumn: "timestamp", unprunable: true, signals: []Signal{SignalLogs, SignalTraces}},
	{name: schema.GenAIMetricsViewName, filterColumn: "timestamp", signals: []Signal{SignalMetrics}},
	{name: schema.GenAIMetricExemplarsViewName, filterColumn: "metric_timestamp", unprunable: true, signals: []Signal{SignalMetrics, SignalTraces}},
}

// dryRunSQL is the query a view's dry run compiles: every column of the view,
// with a filter on filterColumn that BigQuery can use for partition
// elimination, so that a table that requires a partition filter accepts it
// whenever the view passes the filter down.
func dryRunSQL(project, dataset string, v companionView) string {
	bound := "TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)"
	if v.filterIsDate {
		bound = "DATE_SUB(CURRENT_DATE(), INTERVAL 1 DAY)"
	}
	return fmt.Sprintf("SELECT * FROM `%s.%s.%s` WHERE `%s` >= %s", project, dataset, v.name, v.filterColumn, bound)
}

// jobsCreateProbeSQL is the dry run that shows whether the identity may run
// query jobs in the project at all.
const jobsCreateProbeSQL = "SELECT 1"

// newBigQueryClient wraps bq.NewClient so unit tests can inspect forwarded options.
var newBigQueryClient = bq.NewClient

// Run checks the dataset cfg names and reports every check's outcome. It
// returns an error, and no report, when cfg is invalid or the BigQuery client
// cannot be created. When ctx ends early it returns the checks made so far
// together with ctx's error.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	if len(cfg.RoutedDestinations) > 0 {
		return runRouted(ctx, cfg)
	}
	v := &validator{
		cfg:      cfg,
		location: strings.TrimSpace(cfg.Location),
		checks:   map[Category][]Check{},
	}
	tables, err := v.tableSpecs()
	if err != nil {
		return nil, err
	}
	v.tables = tables
	preClientIncompleteReport := func(ctxErr error) (*Report, error) {
		return buildReport(
			cfg,
			nil,
			map[Category][]Check{},
			ctxErr,
			"",
			nil,
			slices.Contains(cfg.Checks, CategoryOffload),
			hasNonOffloadChecks(cfg.Checks),
			"",
		), ctxErr
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return preClientIncompleteReport(ctxErr)
	}
	if cfg.needsRESTClient() {
		client, closeClient, err := newValidatorBQClient(ctx, cfg.Project, cfg.ClientOptions)
		if err != nil {
			if isCtxInterrupted(ctx, err) {
				return preClientIncompleteReport(ctx.Err())
			}
			return nil, err
		}
		defer closeClient()
		v.client = client
	}

	v.run(ctx)
	ctxErr := ctx.Err()
	return v.report(ctxErr), ctxErr
}

// Validate reports, without contacting BigQuery, the error Run returns for a
// configuration it cannot run.
func (c Config) Validate() error {
	return c.normalize()
}

func (c *Config) normalize() error {
	if _, _, _, _, ok := c.Contract.VersionCoordinates(); !ok {
		return fmt.Errorf("unknown schema contract %q", c.Contract)
	}
	if !isValidProjectID(c.Project) {
		return fmt.Errorf("invalid BigQuery project ID %q", c.Project)
	}
	if !datasetIDPattern.MatchString(c.Dataset) {
		return fmt.Errorf("invalid BigQuery dataset ID %q", c.Dataset)
	}
	for _, t := range []struct {
		name *string
		def  string
	}{
		{&c.TracesTable, DefaultTracesTable},
		{&c.LogsTable, DefaultLogsTable},
		{&c.MetricsTable, DefaultMetricsTable},
		{&c.QuarantineTable, DefaultQuarantineTable},
	} {
		if *t.name == "" {
			*t.name = t.def
		}
		if !tableIDPattern.MatchString(*t.name) {
			return fmt.Errorf("invalid BigQuery table ID %q", *t.name)
		}
	}
	if len(c.Signals) == 0 {
		c.Signals = slices.Clone(allSignals)
	}
	for _, s := range c.Signals {
		if !slices.Contains(allSignals, s) {
			return fmt.Errorf("unknown signal %q", s)
		}
	}
	if err := c.checkDistinctTableNames(); err != nil {
		return err
	}
	if len(c.RoutedDestinations) > 0 {
		if err := c.normalizeRoutedDestinations(); err != nil {
			return err
		}
	}
	c.OffloadBucket = strings.TrimSpace(c.OffloadBucket)
	normalizeKeyList := func(rawKeys []string) ([]string, error) {
		if len(rawKeys) == 0 {
			return nil, nil
		}
		deduped := make([]string, 0, len(rawKeys))
		for _, raw := range rawKeys {
			key := strings.TrimSpace(raw)
			if err := validateKMSKey(key); err != nil {
				return nil, err
			}
			if !slices.Contains(deduped, key) {
				deduped = append(deduped, key)
			}
		}
		return deduped, nil
	}
	var err error
	if c.KMSKeys, err = normalizeKeyList(c.KMSKeys); err != nil {
		return err
	}
	if c.SignalKMSKeys, err = normalizeKeyList(c.SignalKMSKeys); err != nil {
		return err
	}
	if c.QuarantineKMSKeys, err = normalizeKeyList(c.QuarantineKMSKeys); err != nil {
		return err
	}
	hasKMSKeys := len(c.KMSKeys) > 0 || len(c.SignalKMSKeys) > 0 || len(c.QuarantineKMSKeys) > 0
	if len(c.Checks) == 0 {
		c.Checks = slices.Clone(defaultCategories)
		if c.OffloadBucket != "" {
			c.Checks = append(c.Checks, CategoryOffload)
		}
		if hasKMSKeys {
			c.Checks = append(c.Checks, CategoryCMEK)
		}
		if c.AutoCreate {
			c.Checks = append(c.Checks, CategoryAutoCreate)
		}
	}
	for _, cat := range c.Checks {
		if !slices.Contains(allCategories, cat) {
			return fmt.Errorf("unknown check category %q", cat)
		}
	}
	if c.OffloadBucket != "" {
		if err := validateGCSBucket(c.OffloadBucket); err != nil {
			return err
		}
	} else if slices.Contains(c.Checks, CategoryOffload) {
		return errors.New("offload check requires -offload-bucket or offload.bucket in -config")
	}
	if slices.Contains(c.Checks, CategoryCMEK) && !hasKMSKeys {
		return errors.New("cmek check requires -kms-key or kms_key_name in -config")
	}
	if len(c.AutoCreatePermissions) > 0 {
		deduped := make([]string, 0, len(c.AutoCreatePermissions))
		for _, perm := range c.AutoCreatePermissions {
			p := strings.TrimSpace(perm)
			if !iamPermissionPattern.MatchString(p) {
				return fmt.Errorf("invalid IAM permission %q", perm)
			}
			if !slices.Contains(deduped, p) {
				deduped = append(deduped, p)
			}
		}
		c.AutoCreatePermissions = deduped
	}
	if c.ProbeTimeout < 0 {
		return fmt.Errorf("probe timeout must not be negative, got %v", c.ProbeTimeout)
	}
	if c.ProbeTimeout == 0 {
		c.ProbeTimeout = DefaultProbeTimeout
	}
	return nil
}

// checkDistinctTableNames rejects tables the run checks whose names are equal
// ignoring case. In a dataset with case-insensitive table names they would be
// one table, and the exporter refuses such a configuration. Like the
// exporter, which compares quarantine.table only while quarantine is
// enabled, it compares only the tables the run checks: a table left out may
// carry a default name that says nothing about the deployment. Every
// colliding pair is reported on one line, in traces, logs, metrics,
// quarantine order.
func (c *Config) checkDistinctTableNames() error {
	return c.checkDistinctTableNamesForSignals(c.Signals)
}

func (c *Config) checkDistinctTableNamesForSignals(signals []Signal) error {
	type checkedTable struct{ label, id string }
	var checked []checkedTable
	for _, t := range []struct {
		signal Signal
		id     string
	}{
		{SignalTraces, c.TracesTable},
		{SignalLogs, c.LogsTable},
		{SignalMetrics, c.MetricsTable},
	} {
		if slices.Contains(signals, t.signal) {
			checked = append(checked, checkedTable{string(t.signal) + " table", t.id})
		}
	}
	if !c.SkipQuarantine {
		checked = append(checked, checkedTable{"quarantine table", c.QuarantineTable})
	}
	var collisions []string
	for i, a := range checked {
		for _, b := range checked[i+1:] {
			if strings.EqualFold(a.id, b.id) {
				collisions = append(collisions, fmt.Sprintf(
					"%s %q and %s %q must differ case-insensitively", a.label, a.id, b.label, b.id))
			}
		}
	}
	if len(collisions) > 0 {
		return errors.New(strings.Join(collisions, "; "))
	}
	return nil
}

type validator struct {
	cfg                 Config
	client              *bq.Client
	location            string
	tables              []*tableSpec
	checks              map[Category][]Check
	datasetChecked      bool
	datasetExists       bool
	datasetNotFound     bool
	dedupViewsOnly      bool
	quarantineOnly      bool
	interrupted         bool
	targetChecksSkipped bool
	offloadSkipped      bool
	offloadInterrupted  bool
	jobsCreateCheck     func(context.Context) bool
	autoCreateCRMCache  map[string]*crmProbeCacheEntry
	cmekSACache         map[string]*cmekSACacheEntry
}

const (
	maxErrInspectDepth = 64
	maxErrInspectNodes = 1024
)

func makeAddressableReflectValue(v reflect.Value) reflect.Value {
	if !v.IsValid() || v.CanAddr() || !v.CanInterface() {
		return v
	}
	cp := reflect.New(v.Type()).Elem()
	cp.Set(v)
	return cp
}

func sameFuncValue(a, b reflect.Value) bool {
	if a.IsNil() || b.IsNil() {
		return a.IsNil() && b.IsNil()
	}
	if a.CanAddr() && b.CanAddr() &&
		a.Type().Size() == unsafe.Sizeof(unsafe.Pointer(nil)) {
		return *(*unsafe.Pointer)(a.Addr().UnsafePointer()) == *(*unsafe.Pointer)(b.Addr().UnsafePointer())
	}
	return false
}

func sameInterfaceWordPair(a, b reflect.Value) bool {
	if !a.CanAddr() || !b.CanAddr() ||
		a.Type().Size() != unsafe.Sizeof([2]unsafe.Pointer{}) {
		return false
	}
	return *(*[2]unsafe.Pointer)(a.Addr().UnsafePointer()) == *(*[2]unsafe.Pointer)(b.Addr().UnsafePointer())
}

func sameReflectValue(a, b reflect.Value, depth int, budget *int) bool {
	if depth >= maxErrInspectDepth || *budget <= 0 {
		return false
	}
	*budget--
	if !a.IsValid() || !b.IsValid() {
		return a.IsValid() == b.IsValid()
	}
	if a.Type() != b.Type() {
		return false
	}
	if a.Comparable() && b.Comparable() {
		return a.Equal(b)
	}
	switch a.Kind() {
	case reflect.Func:
		return sameFuncValue(a, b)
	case reflect.Slice:
		if a.IsNil() != b.IsNil() || a.Len() != b.Len() {
			return false
		}
		if a.Len() > 0 && a.Pointer() == b.Pointer() {
			return true
		}
		for i := range a.Len() {
			if !sameReflectValue(a.Index(i), b.Index(i), depth+1, budget) {
				return false
			}
		}
		return true
	case reflect.Array:
		for i := range a.Len() {
			if !sameReflectValue(a.Index(i), b.Index(i), depth+1, budget) {
				return false
			}
		}
		return true
	case reflect.Struct:
		for i := range a.NumField() {
			if !sameReflectValue(a.Field(i), b.Field(i), depth+1, budget) {
				return false
			}
		}
		return true
	case reflect.Map:
		if a.IsNil() != b.IsNil() || a.Len() != b.Len() {
			return false
		}
		if a.Pointer() == b.Pointer() {
			return true
		}
		iter := a.MapRange()
		for iter.Next() {
			bv := b.MapIndex(iter.Key())
			if !bv.IsValid() {
				return false
			}
			if !sameReflectValue(
				makeAddressableReflectValue(iter.Value()),
				makeAddressableReflectValue(bv),
				depth+1,
				budget,
			) {
				return false
			}
		}
		return true
	case reflect.Interface:
		if a.IsNil() || b.IsNil() {
			return a.IsNil() && b.IsNil()
		}
		if sameInterfaceWordPair(a, b) {
			return true
		}
		return sameReflectValue(
			makeAddressableReflectValue(a.Elem()),
			makeAddressableReflectValue(b.Elem()),
			depth+1,
			budget,
		)
	default:
		return false
	}
}

func isSameErrorNode(err, target error) bool {
	if err == nil || target == nil {
		return false
	}
	if reflect.TypeOf(err) != reflect.TypeOf(target) {
		return false
	}
	va := reflect.ValueOf(err)
	vb := reflect.ValueOf(target)
	if va.Comparable() && vb.Comparable() {
		return any(err) == any(target)
	}
	if sameInterfaceWordPair(reflect.ValueOf(&err).Elem(), reflect.ValueOf(&target).Elem()) {
		return true
	}
	budget := maxErrInspectNodes
	return sameReflectValue(makeAddressableReflectValue(va), makeAddressableReflectValue(vb), 0, &budget)
}

func safeErrorIs(x interface{ Is(error) bool }, target error) (matched bool) {
	defer func() {
		if recover() != nil {
			matched = false
		}
	}()
	return x.Is(target)
}

func matchesErrorTarget(err, target error, depth int, budget *int) bool {
	if err == nil || target == nil || depth >= maxErrInspectDepth || *budget <= 0 {
		return false
	}
	*budget--
	if isSameErrorNode(err, target) {
		return true
	}
	if x, ok := err.(interface{ Is(error) bool }); ok && safeErrorIs(x, target) {
		return true
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, sub := range multi.Unwrap() {
			if matchesErrorTarget(sub, target, depth+1, budget) {
				return true
			}
		}
		return false
	}
	return matchesErrorTarget(errors.Unwrap(err), target, depth+1, budget)
}

func matchesTarget(err, target error) bool {
	budget := maxErrInspectNodes
	return matchesErrorTarget(err, target, 0, &budget)
}

func boundedGRPCStatusCode(err error, depth int, budget *int) (codes.Code, bool) {
	if err == nil || depth >= maxErrInspectDepth || *budget <= 0 {
		return codes.OK, false
	}
	*budget--
	if gs, ok := err.(interface{ GRPCStatus() *status.Status }); ok {
		if s := gs.GRPCStatus(); s != nil {
			return s.Code(), true
		}
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, sub := range multi.Unwrap() {
			if code, ok := boundedGRPCStatusCode(sub, depth+1, budget); ok {
				return code, true
			}
		}
		return codes.OK, false
	}
	return boundedGRPCStatusCode(errors.Unwrap(err), depth+1, budget)
}

func isStructuredProbeErrorNode(err error) bool {
	switch e := any(err).(type) {
	case *googleapi.Error:
		return e != nil
	case *probeHTTPError:
		return e != nil
	case *bq.Error:
		return e != nil
	default:
		return false
	}
}

// hasNonContextCause reports whether err carries an underlying structured API,
// HTTP, BigQuery, gRPC, or transport/OS failure rather than being caused solely
// by context cancellation or deadline expiration. When a client retries
// persistent 5xx/429 responses or an unreachable endpoint (such as connection
// refused) until the run deadline expires, the returned error matches
// context.DeadlineExceeded via Is() while unwrapping to the underlying API or
// network error; returning true ensures callers surface that cause instead of
// masking it as a plain timeout.
func hasNonContextCause(err, ctxCause error, depth int, budget *int) bool {
	if err == nil || depth >= maxErrInspectDepth || *budget <= 0 {
		return false
	}
	*budget--
	if isSameErrorNode(err, ctxCause) {
		return false
	}
	if isStructuredProbeErrorNode(err) {
		return true
	}
	grpcCtxStatus := false
	if gs, ok := err.(interface{ GRPCStatus() *status.Status }); ok {
		if s := gs.GRPCStatus(); s != nil {
			code := s.Code()
			if code != codes.Canceled && code != codes.DeadlineExceeded {
				return true
			}
			grpcCtxStatus = true
		}
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		subs := multi.Unwrap()
		if len(subs) > 0 {
			for _, sub := range subs {
				if sub != nil && hasNonContextCause(sub, ctxCause, depth+1, budget) {
					return true
				}
			}
			return false
		}
	}
	if sub := errors.Unwrap(err); sub != nil {
		return hasNonContextCause(sub, ctxCause, depth+1, budget)
	}
	if grpcCtxStatus {
		return false
	}
	return !matchesTarget(err, context.Canceled) &&
		!matchesTarget(err, context.DeadlineExceeded) &&
		!matchesTarget(err, ctxCause)
}

// isCtxInterrupted reports whether err was caused solely by ctx ending rather
// than a structured API/transport error response or a local per-probe timeout.
func isCtxInterrupted(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() == nil {
		return false
	}
	var ctxCause error
	if cause := context.Cause(ctx); cause != nil &&
		!isSameErrorNode(cause, context.Canceled) &&
		!isSameErrorNode(cause, context.DeadlineExceeded) {
		ctxCause = cause
	}
	budget := maxErrInspectNodes
	if hasNonContextCause(err, ctxCause, 0, &budget) {
		return false
	}
	if matchesTarget(err, context.Canceled) || matchesTarget(err, context.DeadlineExceeded) ||
		matchesTarget(err, ctxCause) {
		return true
	}
	grpcBudget := maxErrInspectNodes
	code, ok := boundedGRPCStatusCode(err, 0, &grpcBudget)
	return ok && (code == codes.Canceled || code == codes.DeadlineExceeded)
}

func destinationMetadataForContract(
	s *storagepb.TableSchema, project, dataset, table string, c schema.Contract,
) (*bq.TableMetadata, error) {
	md, _, err := schema.DestinationMetadataForContract(c, s, project, dataset, table, schema.DestinationOptions{})
	if err != nil {
		return nil, fmt.Errorf("building expected %s metadata for %s.%s: %w", table, project, dataset, err)
	}
	return md, nil
}

func quarantineDestinationMetadataForContract(c schema.Contract) (*bq.TableMetadata, error) {
	md, err := schema.QuarantineDestinationMetadataForContract(c, schema.DestinationOptions{
		PartitionExpirationDays: schema.DefaultQuarantinePartitionExpirationDays,
	})
	if err != nil {
		return nil, fmt.Errorf("building expected quarantine metadata: %w", err)
	}
	return md, nil
}

func (v *validator) dedupViewDDLNames() (spans, logs, metrics string) {
	if v.cfg.Contract == schema.ContractV1_1 {
		return "SpansDedupViewDDLV1_1", "LogsDedupViewDDLV1_1", "MetricsDedupViewDDLV1_1"
	}
	return "SpansDedupViewDDL", "LogsDedupViewDDL", "MetricsDedupViewDDL"
}

func (v *validator) tableDDLRef(baseDDL, dedupDDL string) string {
	if v.cfg.Contract == schema.ContractV1_1 {
		return fmt.Sprintf(
			"%s plus ALTER TABLE ... ADD COLUMN IF NOT EXISTS is_truncated BOOL, %s, and otel_schema_minor label promotion",
			baseDDL, dedupDDL,
		)
	}
	return baseDDL + " and " + dedupDDL
}

func (v *validator) quarantineDDLRef() string {
	if v.cfg.Contract == schema.ContractV1_1 {
		return "QuarantineDDL plus otel_schema_minor label promotion"
	}
	return "QuarantineDDL"
}

func (v *validator) tableSpecs() ([]*tableSpec, error) {
	c := v.cfg.Contract
	spansDedup, logsDedup, metricsDedup := v.dedupViewDDLNames()
	var out []*tableSpec
	if v.signal(SignalTraces) {
		want := schema.SpansTableSchemaForContract(c)
		wantLayout, err := destinationMetadataForContract(want, v.cfg.Project, v.cfg.Dataset, DefaultTracesTable, c)
		if err != nil {
			return nil, err
		}
		out = append(out, &tableSpec{
			label:      "traces table",
			signal:     SignalTraces,
			contract:   c,
			id:         v.cfg.TracesTable,
			want:       want,
			wantLayout: wantLayout,
			ddl:        v.tableDDLRef("SpansDDL", spansDedup),
		})
	}
	if v.signal(SignalLogs) {
		want := schema.LogsTableSchemaForContract(c)
		wantLayout, err := destinationMetadataForContract(want, v.cfg.Project, v.cfg.Dataset, DefaultLogsTable, c)
		if err != nil {
			return nil, err
		}
		out = append(out, &tableSpec{
			label:      "logs table",
			signal:     SignalLogs,
			contract:   c,
			id:         v.cfg.LogsTable,
			want:       want,
			wantLayout: wantLayout,
			ddl:        v.tableDDLRef("LogsDDL", logsDedup),
		})
	}
	if v.signal(SignalMetrics) {
		want := schema.MetricsTableSchemaForContract(c)
		wantLayout, err := destinationMetadataForContract(want, v.cfg.Project, v.cfg.Dataset, DefaultMetricsTable, c)
		if err != nil {
			return nil, err
		}
		out = append(out, &tableSpec{
			label:      "metrics table",
			signal:     SignalMetrics,
			contract:   c,
			id:         v.cfg.MetricsTable,
			want:       want,
			wantLayout: wantLayout,
			ddl:        v.tableDDLRef("MetricsDDL", metricsDedup),
		})
	}
	if !v.cfg.SkipQuarantine {
		wantLayout, err := quarantineDestinationMetadataForContract(c)
		if err != nil {
			return nil, err
		}
		out = append(out, &tableSpec{
			label:      "quarantine table",
			contract:   c,
			id:         v.cfg.QuarantineTable,
			want:       schema.QuarantineTableSchemaForContract(c),
			wantLayout: wantLayout,
			ddl:        v.quarantineDDLRef(),
		})
	}
	return out, nil
}

func (v *validator) signal(s Signal) bool { return slices.Contains(v.cfg.Signals, s) }

func (v *validator) enabled(c Category) bool { return slices.Contains(v.cfg.Checks, c) }

func (v *validator) qualify(id string) string {
	return v.cfg.Project + "." + v.cfg.Dataset + "." + id
}

func (v *validator) add(c Check) { v.checks[c.Category] = append(v.checks[c.Category], c) }

func (c Config) needsRESTClient() bool {
	return slices.Contains(c.Checks, CategorySchema) ||
		slices.Contains(c.Checks, CategoryViews) ||
		slices.Contains(c.Checks, CategoryIAM)
}

func hasNonOffloadChecks(checks []Category) bool {
	return slices.ContainsFunc(checks, func(c Category) bool { return c != CategoryOffload })
}

func firstNonOffloadCategory(checks []Category) Category {
	for _, c := range checks {
		if c != CategoryOffload {
			return c
		}
	}
	return checks[0]
}

func (v *validator) run(ctx context.Context) {
	if ctx.Err() != nil {
		v.targetChecksSkipped = hasNonOffloadChecks(v.cfg.Checks)
		v.offloadSkipped = v.enabled(CategoryOffload)
		return
	}
	if v.cfg.needsRESTClient() && v.checkDataset(ctx) {
		fetchedCount := 0
		for _, t := range v.tables {
			if ctx.Err() != nil {
				v.interrupted = true
				break
			}
			t.md, t.err = v.client.Dataset(v.cfg.Dataset).Table(t.id).Metadata(ctx)
			if isCtxInterrupted(ctx, t.err) {
				v.interrupted = true
				break
			}
			fetchedCount++
		}
		if v.enabled(CategorySchema) {
			for _, t := range v.tables[:fetchedCount] {
				v.checkTableSchema(t)
			}
		}
		if fetchedCount == len(v.tables) {
			if v.enabled(CategoryViews) {
				if ctx.Err() != nil {
					v.interrupted = true
				} else {
					v.checkViews(ctx)
				}
			}
			if v.enabled(CategoryIAM) {
				if ctx.Err() != nil {
					v.interrupted = true
				} else {
					for _, t := range v.tables {
						if ctx.Err() != nil {
							v.interrupted = true
							break
						}
						v.checkTablePermissions(ctx, t)
						if v.interrupted {
							break
						}
					}
				}
			}
		}
	}
	if v.enabled(CategoryStorageWrite) {
		if ctx.Err() != nil {
			v.interrupted = true
		} else {
			v.checkStorageWrite(ctx)
		}
	}
	if v.enabled(CategoryAutoCreate) {
		if ctx.Err() != nil {
			v.interrupted = true
		} else {
			v.checkAutoCreate(ctx)
		}
	}
	if v.enabled(CategoryCMEK) {
		if ctx.Err() != nil {
			v.interrupted = true
		} else {
			v.checkCMEK(ctx)
		}
	}
	if v.enabled(CategoryOffload) {
		if ctx.Err() != nil {
			v.offloadSkipped = true
		} else {
			v.checkOffload(ctx)
			if v.interrupted {
				v.offloadSkipped = true
				v.offloadInterrupted = true
			}
		}
	}
}

// checkDataset reads the dataset's metadata and reports whether the table,
// view, and permission checks can go on. A missing dataset fails the report
// whenever any REST check category (schema, views, or iam) runs.
func (v *validator) checkDataset(ctx context.Context) bool {
	if ctx.Err() != nil {
		v.interrupted = true
		return false
	}
	id := v.cfg.Project + "." + v.cfg.Dataset
	md, err := v.client.Dataset(v.cfg.Dataset).Metadata(ctx)
	if isCtxInterrupted(ctx, err) {
		v.interrupted = true
		return false
	}
	v.datasetChecked = true
	e := describe(err)
	switch {
	case err == nil:
		v.datasetExists = true
		if v.location == "" && md != nil {
			v.location = strings.TrimSpace(md.Location)
		}
		if v.enabled(CategorySchema) {
			v.add(Check{Category: CategorySchema, Name: "dataset", Resource: id, Status: StatusPass, Detail: "dataset exists"})
		}
		if v.enabled(CategoryIAM) {
			v.add(Check{Category: CategoryIAM, Name: permDatasetsGet, Resource: id, Status: StatusPass,
				Detail: "dataset metadata is readable"})
		}
		return true
	case e.code == http.StatusNotFound:
		v.datasetNotFound = true
		v.add(Check{Category: CategorySchema, Name: "dataset", Resource: id, Status: StatusFail,
			Detail:      "dataset not found: " + e.message,
			Remediation: v.createDatasetRemediation()})
		return false
	case e.code == http.StatusForbidden:
		if v.enabled(CategoryIAM) {
			v.add(Check{Category: CategoryIAM, Name: permDatasetsGet, Resource: id, Status: StatusFail,
				Detail:      "permission denied reading dataset metadata: " + e.message,
				Remediation: v.iamRemediation([]string{permDatasetsGet})})
		} else {
			v.add(Check{Category: CategorySchema, Name: "dataset", Resource: id, Status: StatusFail,
				Detail:      "permission denied reading dataset metadata: " + e.message,
				Remediation: v.iamRemediation([]string{permDatasetsGet})})
		}
		// Table-level grants may still allow the table checks.
		return true
	default:
		v.add(Check{Category: CategorySchema, Name: "dataset", Resource: id, Status: StatusFail,
			Detail: "could not read dataset metadata: " + e.message})
		return true
	}
}

func (v *validator) checkTableSchema(t *tableSpec) {
	id := v.qualify(t.id)
	add := func(status Status, detail, remediation string) {
		v.add(Check{Category: CategorySchema, Name: t.label, Resource: id, Status: status, Detail: detail, Remediation: remediation})
	}
	if t.err != nil {
		e := describe(t.err)
		switch e.code {
		case http.StatusNotFound:
			add(StatusFail, "table not found", v.createTableRemediation(t))
		case http.StatusForbidden:
			add(StatusFail, "permission denied reading table metadata: "+e.message,
				v.iamRemediation([]string{permTablesGet}))
		default:
			add(StatusFail, "could not read table metadata: "+e.message, "")
		}
		return
	}
	if t.md.Type != bq.RegularTable {
		add(StatusFail, fmt.Sprintf("%s is a %s, not a table", id, t.md.Type),
			fmt.Sprintf("The exporter appends rows to a regular table. Point the exporter at a table created from the current DDL (internal/schema %s).", t.ddl))
		return
	}
	have, err := schema.FromBigQuery(t.md.Schema)
	if err != nil {
		add(StatusFail, "unreadable table schema: "+err.Error(), v.migrateRemediation(t, nil))
		return
	}
	schemaDiffs := schema.CompatibilityDifferences(t.want, have)
	contractVer := t.contract.String()
	// The exporter refuses a table that still has a column v1.0.0 retired,
	// whatever its labels say and even when the rest of it matches (a
	// v0alpha2 metrics or quarantine table whose schema_version was relaxed
	// to NULLABLE does), so the preflight must fail it the same way.
	if col, legacy := schema.FirstV0Alpha2Column(have); legacy {
		detail := fmt.Sprintf("appears to use an older v0alpha2 schema: legacy v0alpha2 column %s is present", col)
		if len(schemaDiffs) > 0 {
			detail += fmt.Sprintf("; it also does not match schema %s: %s", contractVer, summarize(schemaDiffs, 10))
		}
		add(StatusFail, detail, v.legacyMigrateRemediation(t))
		return
	}
	layoutFatal, layoutWarn := layoutDifferences(t.wantLayout, t.md)
	labelWarnings, labelErr := schema.ValidateTableLabels(t.contract, t.md, id)
	if len(schemaDiffs) > 0 || len(layoutFatal) > 0 {
		allDiffs := make([]string, 0, len(schemaDiffs)+len(layoutFatal)+len(layoutWarn)+1)
		allDiffs = append(allDiffs, schemaDiffs...)
		allDiffs = append(allDiffs, layoutFatal...)
		if labelErr != nil {
			allDiffs = append(allDiffs, labelErr.Error())
		}
		allDiffs = append(allDiffs, layoutWarn...)
		detail := fmt.Sprintf("does not match schema %s: %s", contractVer, summarize(allDiffs, 10))
		var migrateDiffs []string
		if labelErr == nil {
			migrateDiffs = schemaDiffs
		}
		add(StatusFail, detail, v.migrateRemediation(t, migrateDiffs))
		return
	}
	if labelErr != nil {
		add(StatusFail, labelErr.Error(), v.migrateRemediation(t, nil))
		return
	}
	var allWarnings []string
	allWarnings = append(allWarnings, labelWarnings...)
	allWarnings = append(allWarnings, layoutWarn...)
	if len(allWarnings) > 0 {
		detail := fmt.Sprintf("matches schema %s with warnings: %s", contractVer, summarize(allWarnings, 10))
		if len(labelWarnings) == 0 && len(layoutWarn) > 0 {
			detail = fmt.Sprintf("matches schema %s with custom table layout: %s", contractVer, summarize(layoutWarn, 10))
		}
		if requiresPartitionFilter(t.md) {
			detail += "; queries must filter on its partitioning column (require_partition_filter)"
		}
		var rems []string
		if len(layoutWarn) > 0 {
			rems = append(rems, "Custom partitioning granularity or clustering is compatible with the exporter; ensure queries, dedup views, and search indexes match this layout.")
		}
		if len(labelWarnings) > 0 {
			rems = append(rems, labelWarningRemediation(t))
		}
		add(StatusWarn, detail, strings.Join(rems, " "))
		return
	}
	detail := "matches schema " + contractVer
	if requiresPartitionFilter(t.md) {
		detail += "; queries must filter on its partitioning column (require_partition_filter)"
	}
	add(StatusPass, detail, "")
}

func isCompatiblePartitionType(t bq.TimePartitioningType) bool {
	return strings.EqualFold(string(t), string(bq.HourPartitioningType)) ||
		strings.EqualFold(string(t), string(bq.DayPartitioningType))
}

func layoutDifferences(want, got *bq.TableMetadata) (fatal, warnings []string) {
	if want == nil || got == nil {
		return nil, nil
	}
	if wp := want.TimePartitioning; wp != nil {
		gp := got.TimePartitioning
		if gp == nil {
			fatal = append(fatal, fmt.Sprintf("time partitioning is missing, want %s partitioning on %s", wp.Type, wp.Field))
		} else {
			if gp.Type != "" && !strings.EqualFold(string(gp.Type), string(wp.Type)) {
				msg := fmt.Sprintf("time partitioning has type %s, want %s", gp.Type, wp.Type)
				if isCompatiblePartitionType(gp.Type) {
					warnings = append(warnings, msg)
				} else {
					fatal = append(fatal, msg)
				}
			}
			if !strings.EqualFold(gp.Field, wp.Field) {
				gotField := gp.Field
				if gotField == "" {
					gotField = "_PARTITIONTIME"
				}
				fatal = append(fatal, fmt.Sprintf("time partitioning is on %s, want %s", gotField, wp.Field))
			}
		}
	}
	if wc := want.Clustering; wc != nil && len(wc.Fields) > 0 {
		var gotFields []string
		if got.Clustering != nil {
			gotFields = got.Clustering.Fields
		}
		if len(gotFields) == 0 {
			warnings = append(warnings, fmt.Sprintf("clustering is missing, want (%s)", strings.Join(wc.Fields, ", ")))
		} else if !slices.EqualFunc(gotFields, wc.Fields, strings.EqualFold) {
			warnings = append(warnings, fmt.Sprintf("clustering is (%s), want (%s)", strings.Join(gotFields, ", "), strings.Join(wc.Fields, ", ")))
		}
	}
	return fatal, warnings
}

// summarize joins at most limit items and counts the rest.
func summarize(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(items[:limit], "; "), len(items)-limit)
}

// requiresPartitionFilter reports whether a table's metadata, in either of
// the two places BigQuery reports it, requires a partition filter on
// queries.
func requiresPartitionFilter(md *bq.TableMetadata) bool {
	return md != nil && (md.RequirePartitionFilter ||
		(md.TimePartitioning != nil && md.TimePartitioning.RequirePartitionFilter))
}

func (v *validator) table(s Signal) *tableSpec {
	for _, t := range v.tables {
		if t.signal == s && s != "" {
			return t
		}
	}
	return nil
}

func (v *validator) dedupViews() []companionView {
	return []companionView{
		{name: v.cfg.TracesTable + "_dedup", filterColumn: "start_time", signals: []Signal{SignalTraces}},
		{name: v.cfg.LogsTable + "_dedup", filterColumn: "timestamp", signals: []Signal{SignalLogs}},
		{name: v.cfg.MetricsTable + "_dedup", filterColumn: "timestamp", signals: []Signal{SignalMetrics}},
	}
}

type companionTVF struct {
	name    string
	args    []string
	signals []Signal
}

var companionTVFs = []companionTVF{
	{
		name:    schema.GenAILogsTVFName,
		args:    []string{"TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)", "CURRENT_TIMESTAMP()"},
		signals: []Signal{SignalLogs, SignalTraces},
	},
	{
		name:    schema.GenAIMetricExemplarsTVFName,
		args:    []string{"TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)", "CURRENT_TIMESTAMP()"},
		signals: []Signal{SignalMetrics, SignalTraces},
	},
	{
		name:    schema.GenAIAgentTrajectoryTVFName,
		args:    []string{"TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)", "CURRENT_TIMESTAMP()", "TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)", "CURRENT_TIMESTAMP()"},
		signals: []Signal{SignalTraces},
	},
}

func dryRunTVFSQL(project, dataset string, tvf companionTVF) string {
	return fmt.Sprintf("SELECT * FROM `%s.%s.%s`(%s)", project, dataset, tvf.name, strings.Join(tvf.args, ", "))
}

type viewCheckTarget struct {
	view                 companionView
	missingRemediation   string
	recreateRemediation  string
	wrongTypeRemediation string
}

func (v *validator) checkViews(ctx context.Context) {
	var allViews []viewCheckTarget
	if v.dedupViewsOnly {
		allViews = make([]viewCheckTarget, 0, len(v.tables))
		for _, t := range v.tables {
			if t.signal == "" {
				continue
			}
			filterCol := "timestamp"
			if t.signal == SignalTraces {
				filterCol = "start_time"
			}
			allViews = append(allViews, viewCheckTarget{
				view: companionView{
					name:         t.id + "_dedup",
					filterColumn: filterCol,
					signals:      []Signal{t.signal},
				},
				missingRemediation:   v.createDedupViewRemediation(),
				recreateRemediation:  v.recreateDedupViewRemediation(),
				wrongTypeRemediation: wrongTypeDedupViewRemediation,
			})
		}
	} else {
		allViews = make([]viewCheckTarget, 0, 3+len(companionViews))
		for _, dv := range v.dedupViews() {
			allViews = append(allViews, viewCheckTarget{
				view:                 dv,
				missingRemediation:   v.createDedupViewRemediation(),
				recreateRemediation:  v.recreateDedupViewRemediation(),
				wrongTypeRemediation: wrongTypeDedupViewRemediation,
			})
		}
		for _, cv := range companionViews {
			allViews = append(allViews, viewCheckTarget{
				view:                 cv,
				missingRemediation:   createViewsRemediation,
				recreateRemediation:  v.recreateViewRemediation(),
				wrongTypeRemediation: wrongTypeViewRemediation,
			})
		}
	}

	var applicable []viewCheckTarget
	for _, target := range allViews {
		cv := target.view
		if missing := v.missingSignals(cv.signals); len(missing) > 0 {
			v.add(Check{Category: CategoryViews, Name: cv.name, Resource: v.qualify(cv.name), Status: StatusSkip,
				Detail: fmt.Sprintf("not checked: the view reads the %s tables, and this run leaves out %s",
					joinSignals(cv.signals), joinSignals(missing))})
			continue
		}
		applicable = append(applicable, target)
	}
	checkJobs := v.checkJobsCreate
	if v.jobsCreateCheck != nil {
		checkJobs = v.jobsCreateCheck
	}
	jobsOK := false
	if len(applicable) > 0 {
		if ctx.Err() != nil {
			v.interrupted = true
			return
		}
		jobsOK = checkJobs(ctx)
		if v.interrupted {
			return
		}
	}
	if len(applicable) > 0 && !jobsOK {
		for _, target := range applicable {
			cv := target.view
			v.add(Check{Category: CategoryViews, Name: cv.name, Resource: v.qualify(cv.name), Status: StatusSkip,
				Detail: "not checked: dry runs need " + permJobsCreate + " (see the iam checks)"})
		}
	} else {
		spansRequireFilter := false
		if t := v.table(SignalTraces); t != nil && t.err == nil {
			spansRequireFilter = requiresPartitionFilter(t.md)
		}
		for _, target := range applicable {
			if ctx.Err() != nil {
				v.interrupted = true
				return
			}
			v.checkView(ctx, target, spansRequireFilter)
			if v.interrupted {
				return
			}
		}
	}
	if !v.dedupViewsOnly {
		for _, tvf := range companionTVFs {
			if ctx.Err() != nil {
				v.interrupted = true
				return
			}
			v.checkTVF(ctx, tvf, jobsOK)
			if v.interrupted {
				return
			}
		}
	}
}

func (v *validator) missingSignals(need []Signal) []Signal {
	var missing []Signal
	for _, s := range need {
		if !v.signal(s) {
			missing = append(missing, s)
		}
	}
	return missing
}

func joinSignals(s []Signal) string {
	parts := make([]string, len(s))
	for i, sig := range s {
		parts[i] = string(sig)
	}
	return strings.Join(parts, " and ")
}

// checkJobsCreate dry-runs a trivial query, which needs only
// bigquery.jobs.create, and reports whether the view dry runs can run.
func (v *validator) checkJobsCreate(ctx context.Context) bool {
	if ctx.Err() != nil {
		v.interrupted = true
		return false
	}
	id := v.cfg.Project
	_, err := v.dryRun(ctx, jobsCreateProbeSQL)
	if err == nil {
		v.add(Check{Category: CategoryIAM, Name: permJobsCreate, Resource: id, Status: StatusPass,
			Detail: "dry-run query jobs are accepted"})
		return true
	}
	if isCtxInterrupted(ctx, err) {
		v.interrupted = true
		return false
	}
	e := describe(err)
	if e.code == http.StatusForbidden {
		v.add(Check{Category: CategoryIAM, Name: permJobsCreate, Resource: id, Status: StatusFail,
			Detail:      "dry-run query jobs are denied: " + e.message,
			Remediation: v.jobsCreateRemediation()})
		return false
	}
	// Anything else does not show the permission is missing; the view dry
	// runs report what they find.
	v.add(Check{Category: CategoryIAM, Name: permJobsCreate, Resource: id, Status: StatusFail,
		Detail: "could not run a dry-run query job: " + e.message})
	return true
}

func (v *validator) checkView(ctx context.Context, target viewCheckTarget, spansRequireFilter bool) {
	cv := target.view
	id := v.qualify(cv.name)
	add := func(status Status, detail, remediation string) {
		v.add(Check{Category: CategoryViews, Name: cv.name, Resource: id, Status: status, Detail: detail, Remediation: remediation})
	}
	md, err := v.client.Dataset(v.cfg.Dataset).Table(cv.name).Metadata(ctx)
	if err != nil {
		if isCtxInterrupted(ctx, err) {
			v.interrupted = true
			return
		}
		e := describe(err)
		switch {
		case e.code == http.StatusNotFound && cv.unprunable && spansRequireFilter:
			add(StatusWarn, fmt.Sprintf("not created, as expected while %s requires a partition filter",
				v.qualify(v.cfg.TracesTable)), v.unprunableSkippedRemediation())
			return
		case e.code == http.StatusNotFound:
			add(StatusFail, "view not found", target.missingRemediation)
			return
		case e.code == http.StatusForbidden:
			// The dry run still shows whether the view can be queried.
		default:
			add(StatusFail, "could not read view metadata: "+e.message, "")
			return
		}
	} else if md.Type != bq.ViewTable {
		add(StatusFail, fmt.Sprintf("%s is a %s, not a view", id, md.Type), target.wrongTypeRemediation)
		return
	}

	if ctx.Err() != nil {
		v.interrupted = true
		return
	}
	bytes, err := v.dryRun(ctx, dryRunSQL(v.cfg.Project, v.cfg.Dataset, cv))
	if err == nil {
		add(StatusPass, fmt.Sprintf("dry run with a filter on %s compiles (estimated %d bytes)", cv.filterColumn, bytes), "")
		return
	}
	if isCtxInterrupted(ctx, err) {
		v.interrupted = true
		return
	}
	e := describe(err)
	switch {
	case isPartitionFilterError(e) && cv.unprunable:
		add(StatusFail, "require_partition_filter conflict: "+e.message, v.unprunableConflictRemediation(cv.name))
	case isPartitionFilterError(e):
		add(StatusFail, fmt.Sprintf("require_partition_filter conflict: a filter on %s does not reach the partitioned table: %s",
			cv.filterColumn, e.message), target.recreateRemediation)
	case e.code == http.StatusForbidden:
		add(StatusFail, "dry run denied: "+e.message, dryRunAccessRemediation)
	case e.code == http.StatusNotFound:
		add(StatusFail, "the view reads a table or view that does not exist: "+e.message, target.recreateRemediation)
	case e.code == http.StatusBadRequest:
		add(StatusFail, "the view does not compile: "+e.message, target.recreateRemediation)
	default:
		add(StatusFail, "dry run failed: "+e.message, "")
	}
}

func (v *validator) checkTVF(ctx context.Context, tvf companionTVF, jobsOK bool) {
	id := v.qualify(tvf.name)
	add := func(status Status, detail, remediation string) {
		v.add(Check{Category: CategoryViews, Name: tvf.name, Resource: id, Status: status, Detail: detail, Remediation: remediation})
	}
	metadataForbidden := false
	_, err := v.client.Dataset(v.cfg.Dataset).Routine(tvf.name).Metadata(ctx)
	if err != nil {
		if isCtxInterrupted(ctx, err) {
			v.interrupted = true
			return
		}
		e := describe(err)
		switch e.code {
		case http.StatusNotFound:
			// Companion TVFs are optional (auto_create.companion_tvfs, Terraform, or manual DDL deployments); omit when absent.
			return
		case http.StatusForbidden:
			// Dry run still probes whether the routine exists and compiles when routine read is restricted.
			metadataForbidden = true
		default:
			add(StatusFail, "could not read table function metadata: "+e.message, "")
			return
		}
	}
	if missing := v.missingSignals(tvf.signals); len(missing) > 0 {
		add(StatusSkip, fmt.Sprintf("not checked: the table function reads the %s tables, and this run leaves out %s",
			joinSignals(tvf.signals), joinSignals(missing)), "")
		return
	}
	if !jobsOK {
		add(StatusSkip, "not checked: dry runs need "+permJobsCreate+" (see the iam checks)", "")
		return
	}
	if ctx.Err() != nil {
		v.interrupted = true
		return
	}
	bytes, err := v.dryRun(ctx, dryRunTVFSQL(v.cfg.Project, v.cfg.Dataset, tvf))
	if err == nil {
		add(StatusPass, fmt.Sprintf("dry run compiles (estimated %d bytes)", bytes), "")
		return
	}
	if isCtxInterrupted(ctx, err) {
		v.interrupted = true
		return
	}
	e := describe(err)
	if e.code == http.StatusNotFound && strings.Contains(strings.ToLower(e.message), "table-valued function") {
		return
	}
	switch {
	case isPartitionFilterError(e):
		add(StatusFail, "require_partition_filter conflict: "+e.message, v.recreateTVFRemediation())
	case e.code == http.StatusForbidden && metadataForbidden:
		add(StatusSkip, "not checked: reading or dry-running this optional table function requires bigquery.routines.get", "")
	case e.code == http.StatusForbidden:
		add(StatusFail, "dry run denied: "+e.message, dryRunAccessRemediation)
	case e.code == http.StatusNotFound:
		add(StatusFail, "the table function reads a table or view that does not exist: "+e.message, v.recreateTVFRemediation())
	case e.code == http.StatusBadRequest:
		add(StatusFail, "the table function does not compile: "+e.message, v.recreateTVFRemediation())
	default:
		add(StatusFail, "dry run failed: "+e.message, "")
	}
}

// dryRun compiles sql as a dry-run query job, which processes no data, and
// returns BigQuery's estimate of the bytes a real run would process.
func (v *validator) dryRun(ctx context.Context, sql string) (int64, error) {
	q := v.client.Query(sql)
	q.DryRun = true
	q.Labels = clientinfo.JobLabels(clientinfo.JobLabelValidate)
	if v.location != "" {
		q.Location = v.location
	}
	job, err := q.Run(ctx)
	if err != nil {
		return 0, err
	}
	st := job.LastStatus()
	if st == nil {
		return 0, nil
	}
	if err := st.Err(); err != nil {
		return 0, err
	}
	if st.Statistics == nil {
		return 0, nil
	}
	return st.Statistics.TotalBytesProcessed, nil
}

func (v *validator) checkTablePermissions(ctx context.Context, t *tableSpec) {
	id := v.qualify(t.id)
	name := t.label + " permissions"
	if t.err != nil && describe(t.err).code == http.StatusNotFound {
		if v.enabled(CategorySchema) {
			v.add(Check{Category: CategoryIAM, Name: name, Resource: id, Status: StatusSkip, Detail: "not checked: table not found"})
		} else {
			v.add(Check{Category: CategoryIAM, Name: name, Resource: id, Status: StatusFail,
				Detail:      "cannot test permissions: table not found",
				Remediation: v.createTableRemediation(t)})
		}
		return
	}
	want := []string{permTablesGet, permTablesUpdateData}
	granted, err := v.client.Dataset(v.cfg.Dataset).Table(t.id).IAM().TestPermissions(ctx, want)
	if err != nil {
		if isCtxInterrupted(ctx, err) {
			v.interrupted = true
			return
		}
		e := describe(err)
		if e.code == http.StatusNotFound {
			v.add(Check{Category: CategoryIAM, Name: name, Resource: id, Status: StatusFail,
				Detail:      "cannot test permissions: table not found",
				Remediation: v.createTableRemediation(t)})
			return
		}
		v.add(Check{Category: CategoryIAM, Name: name, Resource: id, Status: StatusFail,
			Detail: "could not test permissions: " + e.message})
		return
	}
	var missing []string
	for _, p := range want {
		if !slices.Contains(granted, p) {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		v.add(Check{Category: CategoryIAM, Name: name, Resource: id, Status: StatusFail,
			Detail:      "missing " + strings.Join(missing, " and "),
			Remediation: v.iamRemediation(missing)})
		return
	}
	v.add(Check{Category: CategoryIAM, Name: name, Resource: id, Status: StatusPass,
		Detail: "has " + strings.Join(want, " and ")})
}

// checkStorageWrite calls GetWriteStream on the _default stream of the first
// table that exists (or of the first table, when none does, because a
// NotFound answer still shows the endpoint is reachable).
func (v *validator) checkStorageWrite(ctx context.Context) {
	if len(v.tables) == 0 {
		return
	}
	var probe *tableSpec
	for _, t := range v.tables {
		if t.md != nil && t.err == nil {
			probe = t
			break
		}
	}
	if probe == nil {
		probe = v.tables[0]
	}
	streamName := fmt.Sprintf("projects/%s/datasets/%s/tables/%s/streams/_default", v.cfg.Project, v.cfg.Dataset, probe.id)
	add := func(status Status, detail, remediation string) {
		v.add(Check{Category: CategoryStorageWrite, Name: "default stream", Resource: v.qualify(probe.id),
			Status: status, Detail: detail, Remediation: remediation})
	}

	opts := v.cfg.WriteClientOptions
	if opts == nil {
		creds, cleanup, err := googlehttp.Credentials(credentials.DetectOptions{
			Scopes:           []string{bigqueryapi.BigqueryInsertdataScope},
			UseSelfSignedJWT: true,
		}, nil)
		if err != nil {
			add(StatusFail, "could not load credentials: "+err.Error(), unauthenticatedRemediation)
			return
		}
		defer cleanup()
		opts = []option.ClientOption{option.WithAuthCredentials(creds)}
	}
	// One connection is enough for one call; later options win.
	allOpts := make([]option.ClientOption, 0, len(opts)+2)
	allOpts = append(allOpts, option.WithUserAgent(clientinfo.Agent(clientinfo.ValidateToken, "")))
	allOpts = append(allOpts, opts...)
	allOpts = append(allOpts, option.WithGRPCConnectionPool(1))

	probeCtx, cancel := context.WithTimeout(ctx, v.cfg.ProbeTimeout)
	defer cancel()
	client, err := managedwriter.NewClient(probeCtx, v.cfg.Project, allOpts...)
	if err != nil {
		if isCtxInterrupted(ctx, err) {
			v.interrupted = true
			return
		}
		add(StatusFail, "could not create the Storage Write API client: "+err.Error(), unreachableRemediation(v.cfg.Project))
		return
	}
	defer func() { _ = client.Close() }()
	ws, err := client.GetWriteStream(probeCtx, &storagepb.GetWriteStreamRequest{
		Name: streamName,
		View: storagepb.WriteStreamView_BASIC,
	})
	if isCtxInterrupted(ctx, err) {
		v.interrupted = true
		return
	}
	switch code := status.Code(err); {
	case err == nil:
		add(StatusPass, fmt.Sprintf("GetWriteStream answered for %s (type %s, location %s)",
			streamName, ws.GetType(), ws.GetLocation()), "")
	case code == codes.NotFound:
		add(StatusPass, "endpoint reachable; the table does not exist yet (see the schema checks): "+status.Convert(err).Message(), "")
	case code == codes.PermissionDenied:
		add(StatusFail, "endpoint reachable, but GetWriteStream was denied: "+status.Convert(err).Message(),
			v.iamRemediation([]string{permTablesUpdateData}))
	case code == codes.Unauthenticated:
		add(StatusFail, "credentials were rejected: "+status.Convert(err).Message(), unauthenticatedRemediation)
	default:
		add(StatusFail, "Storage Write API endpoint unreachable: "+err.Error(), unreachableRemediation(v.cfg.Project))
	}
}

func (v *validator) report(ctxErr error) *Report {
	interruptedTarget := ""
	if v.interrupted && !v.offloadInterrupted {
		interruptedTarget = v.cfg.Project + "." + v.cfg.Dataset
	}
	return buildReport(v.cfg, nil, v.checks, ctxErr, interruptedTarget, nil, v.offloadSkipped, v.targetChecksSkipped, "")
}

func buildReport(
	cfg Config,
	routedLabels []string,
	allChecks map[Category][]Check,
	ctxErr error,
	interruptedTarget string,
	uncheckedTargets []string,
	offloadSkipped bool,
	targetChecksSkipped bool,
	lastTarget string,
) *Report {
	if ctxErr != nil {
		cat := firstNonOffloadCategory(cfg.Checks)
		resource := cfg.Project + "." + cfg.Dataset
		targetChecksDone := len(uncheckedTargets) == 0 && interruptedTarget == "" && !targetChecksSkipped
		if len(routedLabels) > 0 {
			if targetChecksDone {
				if lastTarget != "" {
					resource = lastTarget
				} else if cfg.SkipQuarantine {
					resource = strings.Join(routedLabels, ", ")
				}
			} else {
				switch {
				case interruptedTarget != "":
					resource = interruptedTarget
				case len(uncheckedTargets) > 0:
					resource = strings.Join(uncheckedTargets, ", ")
				case lastTarget != "":
					resource = lastTarget
				default:
					resource = strings.Join(routedLabels, ", ")
				}
			}
		}
		firstPart := fmt.Sprintf("validation did not finish (%v)", ctxErr)
		if interruptedTarget != "" {
			firstPart += " during " + interruptedTarget
		}
		detailParts := []string{firstPart}
		if len(uncheckedTargets) > 0 {
			detailParts = append(detailParts, "unchecked destinations: "+strings.Join(uncheckedTargets, ", "))
		}
		if offloadSkipped {
			if targetChecksDone {
				cat = CategoryOffload
				if cfg.OffloadBucket != "" {
					resource = cfg.OffloadBucket
				}
			}
			detailParts = append(detailParts, "offload check skipped")
		} else if targetChecksDone && slices.Contains(cfg.Checks, CategoryOffload) {
			cat = CategoryOffload
			if cfg.OffloadBucket != "" {
				resource = cfg.OffloadBucket
			}
		}
		allChecks[cat] = append(allChecks[cat], Check{
			Category:    cat,
			Name:        "validation incomplete",
			Resource:    resource,
			Status:      StatusFail,
			Detail:      strings.Join(detailParts, "; "),
			Remediation: "Re-run validation with a longer -timeout or without canceling the run so all checks complete.",
		})
	}
	r := &Report{
		Project:            cfg.Project,
		Dataset:            cfg.Dataset,
		RoutedDestinations: routedLabels,
		SchemaVersion:      cfg.Contract.String(),
		Incomplete:         ctxErr != nil,
		Checks:             []Check{},
	}
	for _, cat := range allCategories {
		r.Checks = append(r.Checks, allChecks[cat]...)
	}
	for _, c := range r.Checks {
		switch c.Status {
		case StatusPass:
			r.Summary.Pass++
		case StatusWarn:
			r.Summary.Warn++
		case StatusFail:
			r.Summary.Fail++
		case StatusSkip:
			r.Summary.Skip++
		}
	}
	r.Conforms = r.Summary.Fail == 0 && !r.Incomplete
	return r
}

// WriteJSON writes r as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText writes r for people: one line per check, each failed check
// followed by its remediation, and a closing verdict.
func (r *Report) WriteText(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "bq-otel-validate: project %s, dataset %s, schema %s\n", r.Project, r.Dataset, r.SchemaVersion)
	if len(r.RoutedDestinations) > 0 {
		fmt.Fprintf(&b, "Routed destinations: %s\n", strings.Join(r.RoutedDestinations, ", "))
	}
	b.WriteString("Permissions are those of the identity running this command; run it as the collector's identity.\n\n")
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "%-4s  %-13s  %s (%s): %s\n", strings.ToUpper(string(c.Status)), c.Category, c.Name, c.Resource, c.Detail)
		if c.Remediation != "" {
			fmt.Fprintf(&b, "      fix: %s\n", c.Remediation)
		}
	}
	verdict := "CONFORMANT"
	if !r.Conforms {
		verdict = "NOT CONFORMANT"
	}
	fmt.Fprintf(&b, "\n%s: %d passed, %d warnings, %d failed, %d skipped\n",
		verdict, r.Summary.Pass, r.Summary.Warn, r.Summary.Fail, r.Summary.Skip)
	_, err := io.WriteString(w, b.String())
	return err
}

// apiError is what Run needs to know about an error from a BigQuery call.
type apiError struct {
	code    int // HTTP status, or 0 when unknown
	message string
}

func describe(err error) apiError {
	if err == nil {
		return apiError{}
	}
	var gerr *googleapi.Error
	if errors.As(err, &gerr) {
		e := apiError{code: gerr.Code, message: gerr.Message}
		if e.message == "" && len(gerr.Errors) > 0 {
			e.message = gerr.Errors[0].Message
		}
		if e.message == "" {
			e.message = err.Error()
		}
		return e
	}
	var jobErr *bq.Error
	if errors.As(err, &jobErr) {
		e := apiError{message: jobErr.Message}
		switch jobErr.Reason {
		case "notFound":
			e.code = http.StatusNotFound
		case "accessDenied":
			e.code = http.StatusForbidden
		case "invalid", "invalidQuery":
			e.code = http.StatusBadRequest
		}
		if e.message == "" {
			e.message = err.Error()
		}
		return e
	}
	return apiError{message: err.Error()}
}

// isPartitionFilterError reports whether BigQuery rejected a query because a
// table it reads requires a partition filter the query does not give it:
// "Cannot query over table '...' without a filter over column(s) '...' that
// can be used for partition elimination".
func isPartitionFilterError(e apiError) bool {
	msg := strings.ToLower(e.message)
	return strings.Contains(msg, "partition elimination") || strings.Contains(msg, "without a filter over column")
}

func (v *validator) iamRemediation(missing []string) string {
	return fmt.Sprintf("Grant the collector's identity %s on dataset %s.%s: either the least-privilege custom role with "+
		"%s, %s, and %s (deploy/terraform grants it as otelCollectorWriter; to create it yourself: "+
		"gcloud iam roles create otelCollectorWriter --project=%s --permissions=%s,%s,%s), "+
		"or the broader predefined role roles/bigquery.dataEditor. Permissions are probed for the identity running "+
		"this command, so run it as the collector's identity.",
		strings.Join(missing, " and "), v.cfg.Project, v.cfg.Dataset,
		permDatasetsGet, permTablesGet, permTablesUpdateData,
		v.cfg.Project, permDatasetsGet, permTablesGet, permTablesUpdateData)
}

func (v *validator) jobsCreateRemediation() string {
	return fmt.Sprintf("The companion view dry runs run as query jobs in project %s, so the identity running this "+
		"command needs %s there (for example roles/bigquery.jobUser). The collector needs it only for "+
		"auto_create.search_indexes or auto_create.companion_tvfs. Rerun as an identity that has it, or leave the view checks out "+
		"(--checks=schema,iam,storage-write).", v.cfg.Project, permJobsCreate)
}

func (v *validator) createDatasetRemediation() string {
	return fmt.Sprintf("Create the dataset: apply deploy/terraform, run bq --location=LOCATION mk --dataset %s:%s, "+
		"or start the exporter with auto_create.dataset: true and location set.", v.cfg.Project, v.cfg.Dataset)
}

func (v *validator) createTableRemediation(t *tableSpec) string {
	ddlRef := t.ddl
	if t.contract == schema.ContractV1_1 {
		ddlRef += "; see " + v11MigrationGuideURL
	}
	return fmt.Sprintf("Create the table before routing traffic: apply deploy/terraform, run the DDL in internal/schema "+
		"(%s), or start the exporter with auto_create.tables: true (needs bigquery.tables.create). %s",
		ddlRef, "Leave a table this deployment does not use out of the run (--signals, --quarantine=false).")
}

const v11MigrationGuideURL = schema.MigrationGuideURL + "#v100--v110"

func labelWarningRemediation(t *tableSpec) string {
	const base = "Ensure otel_schema_* table labels match the target schema contract."
	if t.contract == schema.ContractV1_1 && t.md != nil {
		if _, promotable := schema.PromoteSchemaLabelsUpdate(t.md.Labels, t.contract); promotable {
			return base + " For v1.0.0 to v1.1.0 label promotion, see " + v11MigrationGuideURL + "."
		}
	}
	return base
}

func (v *validator) migrateRemediation(t *tableSpec, schemaDiffs []string) string {
	const inPlaceStem = "Missing NULLABLE or REPEATED columns are added by the exporter at startup when " +
		"auto_create.tables is true (needs bigquery.tables.update), or by ALTER TABLE ... ADD COLUMN for " +
		"top-level columns"
	inPlace := inPlaceStem + "."
	if t.contract == schema.ContractV1_1 && slices.Contains(schemaDiffs, "is_truncated is missing") {
		inPlace = inPlaceStem + " (see " + v11MigrationGuideURL + " for the v1.0.0 to v1.1.0 upgrade steps)."
	}
	return fmt.Sprintf("%s Type, mode, and REQUIRED-column differences cannot be changed in place: create a "+
		"new table from the current DDL (internal/schema %s), copy the rows, and point the exporter at it.", inPlace, t.ddl)
}

// legacyMigrateRemediation is the remediation for a table that still has a
// column v1.0.0 retired.
func (v *validator) legacyMigrateRemediation(t *tableSpec) string {
	return fmt.Sprintf("The exporter refuses to start against a v0alpha2 table, whatever its otel_schema_* labels "+
		"and even with schema_version relaxed to NULLABLE, and never changes it in place. Create a new table from "+
		"the current DDL (internal/schema %s) in a separate dataset or under a new name, copy the rows with the "+
		"v0alpha2 to v1.0.0 SQL migration, and point the exporter at it; see docs/migration.md (%s).",
		t.ddl, schema.MigrationGuideURL)
}

func (v *validator) unprunableConflictRemediation(view string) string {
	spans := v.qualify(v.cfg.TracesTable)
	return fmt.Sprintf("BigQuery rejects every query over this view while %[1]s requires a partition filter, because "+
		"the view joins spans on a time window that depends on each row. Either stop requiring the filter "+
		"(ALTER TABLE `%[1]s` SET OPTIONS (require_partition_filter = false)), or drop the view "+
		"(DROP VIEW `%[2]s`) and keep auto_create.allow_unprunable_views off so the exporter leaves it out; "+
		"use the bounded-window companion TVFs (auto_create.companion_tvfs or deploy/terraform) or join a "+
		"start_time-bounded %[3]s_dedup subquery directly.",
		spans, v.qualify(view), v.cfg.TracesTable)
}

func (v *validator) unprunableSkippedRemediation() string {
	spans := v.qualify(v.cfg.TracesTable)
	return fmt.Sprintf("The exporter skips this view while %[1]s requires a partition filter (unless "+
		"auto_create.allow_unprunable_views is set) because BigQuery would reject every query over it. To use it, "+
		"stop requiring the filter (ALTER TABLE `%[1]s` SET OPTIONS (require_partition_filter = false)) and "+
		"restart the exporter with auto_create.companion_views; otherwise use the bounded-window companion TVFs "+
		"(auto_create.companion_tvfs or deploy/terraform) or join a start_time-bounded %[2]s_dedup "+
		"subquery directly.", spans, v.cfg.TracesTable)
}

const createViewsRemediation = "Create the companion views: start the exporter with auto_create.tables and " +
	"auto_create.companion_views set to true (needs bigquery.tables.create and bigquery.tables.update), or apply " +
	"deploy/terraform. If this deployment does not use companion views, leave the view checks out " +
	"(--checks=schema,iam,storage-write)."

func (v *validator) createDedupViewRemediation() string {
	spansDedup, logsDedup, metricsDedup := v.dedupViewDDLNames()
	return fmt.Sprintf("Create the _dedup view: start the exporter with auto_create.tables set to true "+
		"(needs bigquery.tables.create and bigquery.tables.update), or apply deploy/terraform / internal/schema "+
		"%s, %s, and %s.", spansDedup, logsDedup, metricsDedup)
}

func (v *validator) recreateDedupViewRemediation() string {
	spansDedup, logsDedup, metricsDedup := v.dedupViewDDLNames()
	return fmt.Sprintf("Recreate the _dedup view: restart the exporter with auto_create.tables set to true, "+
		"which reconciles existing _dedup views to the current query, or re-apply deploy/terraform / internal/schema "+
		"%s, %s, and %s. The underlying table must exist and match schema %s.",
		spansDedup, logsDedup, metricsDedup, v.cfg.Contract.String())
}

const wrongTypeDedupViewRemediation = "Drop it and let the exporter (auto_create.tables) or deploy/terraform create the view."

const wrongTypeViewRemediation = "Drop it and let the exporter (auto_create.companion_views) or deploy/terraform create the view."

func (v *validator) recreateTVFRemediation() string {
	return "Recreate the companion table function: restart the exporter with auto_create.tables and " +
		"auto_create.companion_tvfs set to true (needs bigquery.jobs.create, bigquery.routines.create, and bigquery.routines.update), " +
		"or re-apply deploy/terraform / internal/schema CompanionTVFDDLs. " +
		"The underlying _dedup views and companion views must exist and match schema " + v.cfg.Contract.String() + "."
}

func (v *validator) recreateViewRemediation() string {
	return "Recreate the view from the current definition: restart the exporter with " +
		"auto_create.companion_views, which reconciles existing views to the current query, or re-apply " +
		"deploy/terraform. The tables and _dedup views it reads must exist and match schema " + v.cfg.Contract.String() + "."
}

const dryRunAccessRemediation = "Dry runs need bigquery.tables.getData on every table and view the query reads, " +
	"for the identity running this command (for example roles/bigquery.dataViewer on the dataset). The collector " +
	"itself does not need it."

const unauthenticatedRemediation = "Check the credentials of the identity running this command: run gcloud auth " +
	"application-default login, or set GOOGLE_APPLICATION_CREDENTIALS to a valid credential file."

func unreachableRemediation(project string) string {
	return fmt.Sprintf("Allow gRPC (HTTP/2 over TLS) egress to bigquerystorage.googleapis.com:443: check firewall "+
		"and proxy rules, Private Google Access on private subnets, and any VPC Service Controls perimeter around "+
		"project %s.", project)
}
