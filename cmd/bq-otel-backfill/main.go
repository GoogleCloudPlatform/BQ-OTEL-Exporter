// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Command bq-otel-backfill appends historical OTLP JSON archives held in
// Cloud Storage to the exporter's BigQuery tables.
//
//	bq-otel-backfill -source-gcs-prefix=gs://BUCKET/PREFIX/ -project=PROJECT -dataset=DATASET
//
// It reads every object under the prefix whose name ends in .jsonl or
// .jsonl.gz, one OTLP/JSON export request per line, which is what the
// Collector's file exporter writes. Records go through the exporter's own
// pipeline: redaction first, then the row transform with the default
// structural limits, then the Storage Write API default stream. Rows keep
// the times the telemetry carries, so they land in the historical
// partitions those times select.
//
// Before a backfill, run bq-otel-validate against the dataset (the tables
// must already exist) and check each table's partition expiration: rows
// older than it fall in partitions that have already expired, and BigQuery
// does not keep them. Pass the deployment's redaction and log identity
// settings so backfilled rows match exported ones. Delivery is
// at-least-once and running a backfill again appends its rows again; the
// _dedup views collapse the copies.
//
// With -dry-run the command previews the backfill and appends nothing. It
// lists and reads the archive and takes every record through the same
// redaction, row transform, and row encoding, then reports per signal how
// many rows a run would append, their encoded size, and how many records it
// would reject and why. It creates no Storage Write API client, so a dry
// run incurs no Storage Write API ingestion fees. It cannot see what only
// BigQuery decides: a missing table, a schema mismatch, a missing
// permission, or a row the service refuses.
//
// The identity running the command needs storage.objects.list and
// storage.objects.get on the bucket and, unless -dry-run is set,
// bigquery.tables.updateData on the tables.
//
// Exit status: 0 when every object was read to the end and every row that
// could be built was appended (with -dry-run, would be appended), 1 when
// there were failures or the run could not start or stopped early, and 2
// for invalid flags.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"go.opentelemetry.io/collector/config/configopaque"
	"google.golang.org/api/option"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/backfill"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

// storageClientOptions and writeClientOptions return extra options for the
// Cloud Storage client and the Storage Write API client. Tests point them
// at fake servers.
var (
	storageClientOptions = func() []option.ClientOption { return nil }
	writeClientOptions   = func() []option.ClientOption { return nil }

	bqProjectPattern    = regexp.MustCompile(`^(?:[a-z0-9.-]+\.[a-z]{2,}:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	bqIdentifierPattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// patterns collects a repeated flag.
type patterns []string

func (p *patterns) String() string { return strings.Join(*p, ",") }

func (p *patterns) Set(v string) error {
	*p = append(*p, v)
	return nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bq-otel-backfill", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "Usage of bq-otel-backfill:")
		_, _ = fmt.Fprintln(stderr, "  Replays GCS OTLP JSONL via BigQuery Storage Write API (incurs Write API ingestion fees).")
		_, _ = fmt.Fprintln(stderr, "  With -dry-run, reads and validates the archive and reports what would be appended, without appending.")
		fs.PrintDefaults()
	}

	var valuePatterns patterns
	var (
		source                   = fs.String("source-gcs-prefix", "", "gs://bucket/prefix whose .jsonl and .jsonl.gz objects are appended; end it with / to select one folder (required)")
		configPath               = fs.String("config", "", "Path to an OpenTelemetry Collector YAML config file (or /dev/stdin) whose bigquery exporter block supplies defaults; explicit CLI flags override YAML values")
		exporterID               = fs.String("exporter", "", "BigQuery exporter component ID in -config (\"bigquery\" or \"bigquery/<name>\"); required when -config defines multiple bigquery exporters")
		project                  = fs.String("project", "", "BigQuery project that holds -dataset (required unless supplied by -config)")
		dataset                  = fs.String("dataset", "", "BigQuery dataset the exporter writes to (required unless supplied by -config)")
		checkpointFile           = fs.String("checkpoint-file", "", "Path to an append-only JSONL object-completion ledger (mode 0600, 32 MiB cap) for resuming interrupted backfills; under -dry-run, an existing checkpoint is read without creating or modifying it")
		startTimeRaw             = fs.String("start-time", "", "Inclusive lower record timestamp bound in RFC3339 / RFC3339Nano format (ts >= start-time); records with unset zero timestamps are excluded")
		endTimeRaw               = fs.String("end-time", "", "Exclusive upper record timestamp bound in RFC3339 / RFC3339Nano format (ts < end-time); records with unset zero timestamps are excluded")
		signalName               = fs.String("signal", backfill.SignalAuto, "Signal to append: traces, logs, metrics, or auto for every signal found")
		batchSize                = fs.Int("batch-size", backfill.DefaultBatchSize, "Rows per append")
		maxWorkers               = fs.Int("max-workers", backfill.DefaultMaxWorkers, "Objects read and appended at once")
		streamPoolSize           = fs.Int("stream-pool-size", backfill.DefaultStreamPoolSize, "Default-stream ManagedStream slots per destination table (1..16); appends via Storage Write API and incurs Write API ingestion fees")
		tracesTable              = fs.String("traces-table", backfill.DefaultTracesTable, "Span table (the exporter's traces.table)")
		logsTable                = fs.String("logs-table", backfill.DefaultLogsTable, "Log table (the exporter's logs.table)")
		metricsTable             = fs.String("metrics-table", backfill.DefaultMetricsTable, "Metric table (the exporter's metrics.table)")
		redactEnabled            = fs.Bool("redact", false, "Enable client-side redaction (the exporter's redaction.enabled); when omitted, enabled implicitly if any other -redact-* flag is set")
		redactKeys               = fs.String("redact-keys", "", "Comma-separated attribute keys masked in addition to the defaults (the exporter's redaction.blocked_keys)")
		redactDisableDefaultKeys = fs.Bool("redact-disable-default-keys", false, "Disable the built-in blocked key list so only -redact-keys apply (the exporter's redaction.disable_default_keys)")
		redactMaskReplacement    = fs.String("redact-mask-replacement", "", "Replacement text for redacted values (the exporter's redaction.mask_replacement; defaults to [REDACTED])")
		redactLogBody            = fs.Bool("redact-log-body", false, "Apply the value patterns to log bodies (the exporter's redaction.redact_log_body)")
		logNameAttribute         = fs.String("log-name-attribute", "", "The exporter's logs.log_name_attribute")
		insertIDAttribute        = fs.String("insert-id-attribute", "", "The exporter's logs.insert_id_attribute")
		maxAttempts              = fs.Int("max-attempts", backfill.DefaultMaxAttempts, "Attempts at one append or one Cloud Storage request before the object fails")
		maxLineBytes             = fs.Int("max-line-bytes", backfill.DefaultMaxLineBytes, "Longest line read; a longer line is reported and skipped")
		format                   = fs.String("format", "text", "Report format: text or json")
		progress                 = fs.Bool("progress", true, "Print a line to stderr as each object finishes")
		dryRun                   = fs.Bool("dry-run", false, "Preview the run without appending: read, redact, and validate every record and report per signal the rows that would be appended and the records that would be rejected; no Storage Write API client is created and no BigQuery credentials are needed")
	)
	fs.Var(&valuePatterns, "redact-value-pattern", "RE2 expression whose matches are masked inside string values (the exporter's redaction.blocked_value_patterns); repeat for more")
	authFlags := cliauth.RegisterFlags(fs)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	usage := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "bq-otel-backfill: "+format+"\n", a...)
		return 2
	}
	if fs.NArg() > 0 {
		return usage("unexpected arguments %q", fs.Args())
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	if *exporterID != "" && *configPath == "" {
		return usage("-exporter requires -config")
	}

	var (
		yamlExp    *bigqueryexporter.Config
		yamlExtras *yamlAuthExtras
	)
	cliDisableRedact := visited["redact"] && !*redactEnabled
	if *configPath != "" {
		loaded, err := LoadCollectorConfigWithOptions(*configPath, *exporterID, LoadCollectorConfigOptions{
			OverriddenFlags:  visited,
			DisableRedaction: cliDisableRedact,
			Signal:           *signalName,
		})
		if err != nil {
			return usage("%v", err)
		}
		yamlExp = loaded.Exporter
		yamlExtras, err = applyYAMLAuthAndEndpoint(yamlExp, authFlags, visited)
		if err != nil {
			return usage("%v", err)
		}
	}

	effProject := *project
	effDataset := *dataset
	effTracesTable := *tracesTable
	effLogsTable := *logsTable
	effMetricsTable := *metricsTable
	effStreamPoolSize := *streamPoolSize
	streamPoolSource := "-stream-pool-size"
	tracesTableSource := "-traces-table"
	logsTableSource := "-logs-table"
	metricsTableSource := "-metrics-table"
	effLogNameAttribute := *logNameAttribute
	effInsertIDAttribute := *insertIDAttribute
	var (
		effLimits             *transform.Limits
		effSynthesizeInsertID *bool
	)
	if yamlExp != nil {
		if !visited["project"] {
			effProject = yamlExp.Project
		}
		if !visited["dataset"] {
			effDataset = yamlExp.Dataset
		}
		if signalSelected(*signalName, backfill.SignalTraces) && !visited["traces-table"] {
			effTracesTable = yamlExp.Traces.Table
			tracesTableSource = "traces.table"
		}
		if signalSelected(*signalName, backfill.SignalLogs) {
			if !visited["logs-table"] {
				effLogsTable = yamlExp.Logs.Table
				logsTableSource = "logs.table"
			}
			if !visited["log-name-attribute"] {
				effLogNameAttribute = yamlExp.Logs.LogNameAttribute
			}
			if !visited["insert-id-attribute"] {
				effInsertIDAttribute = yamlExp.Logs.InsertIDAttribute
			}
			synth := yamlExp.Logs.SynthesizeInsertID
			effSynthesizeInsertID = &synth
		}
		if signalSelected(*signalName, backfill.SignalMetrics) && !visited["metrics-table"] {
			effMetricsTable = yamlExp.Metrics.Table
			metricsTableSource = "metrics.table"
		}
		if !visited["stream-pool-size"] {
			effStreamPoolSize = yamlExp.Write.StreamPoolSize
			streamPoolSource = "write.stream_pool_size"
		}
		lim := transform.Limits{
			MaxAttributeCount:    yamlExp.Limits.MaxAttributeCount,
			MaxEventCount:        yamlExp.Limits.MaxEventCount,
			MaxLinkCount:         yamlExp.Limits.MaxLinkCount,
			MaxNestingDepth:      yamlExp.Limits.MaxNestingDepth,
			MaxCollectionSize:    yamlExp.Limits.MaxCollectionSize,
			MaxAttributeKeyBytes: yamlExp.Limits.MaxAttributeKeyBytes,
			MaxValueBytes:        yamlExp.Limits.MaxValueBytes,
			OnOversize:           yamlExp.Limits.OnOversize,
		}
		effLimits = &lim
	}

	if *source == "" || effProject == "" || effDataset == "" {
		return usage("-source-gcs-prefix, -project, and -dataset are required")
	}
	if *format != "text" && *format != "json" {
		return usage("invalid -format %q: want text or json", *format)
	}
	for _, n := range []struct {
		name  string
		value int
	}{
		{"-batch-size", *batchSize}, {"-max-workers", *maxWorkers}, {"-max-attempts", *maxAttempts}, {"-max-line-bytes", *maxLineBytes},
	} {
		// Zero would select the library default, which the flag already shows.
		if n.value <= 0 {
			return usage("invalid %s %d: want a positive number", n.name, n.value)
		}
	}
	if effStreamPoolSize < 1 || effStreamPoolSize > backfill.MaxStreamPoolSize {
		return usage("invalid %s %d: want between 1 and %d", streamPoolSource, effStreamPoolSize, backfill.MaxStreamPoolSize)
	}
	for _, tbl := range []struct {
		source string
		value  string
	}{
		{tracesTableSource, effTracesTable},
		{logsTableSource, effLogsTable},
		{metricsTableSource, effMetricsTable},
	} {
		if tbl.value == "" {
			return usage("invalid %s: must not be empty", tbl.source)
		}
	}
	var startTime, endTime *time.Time
	if *startTimeRaw != "" {
		parsed, err := backfill.ParseTimeBound(*startTimeRaw)
		if err != nil {
			return usage("invalid -start-time %q: %v", *startTimeRaw, err)
		}
		startTime = &parsed
	}
	if *endTimeRaw != "" {
		parsed, err := backfill.ParseTimeBound(*endTimeRaw)
		if err != nil {
			return usage("invalid -end-time %q: %v", *endTimeRaw, err)
		}
		endTime = &parsed
	}
	if err := authFlags.Validate(); err != nil {
		return usage("%v", err)
	}
	if err := authFlags.ValidateBigQueryWriteEndpoint(); err != nil {
		return usage("%v", err)
	}

	var keys []string
	for _, k := range strings.Split(*redactKeys, ",") {
		if k = strings.TrimSpace(k); k != "" {
			keys = append(keys, k)
		}
	}
	effBlockedKeys := keys
	effDisableDefaultKeys := *redactDisableDefaultKeys
	effValuePatterns := []string(valuePatterns)
	effMaskReplacement := *redactMaskReplacement
	effRedactLogBody := *redactLogBody
	var (
		effHMACKey           configopaque.String
		effHMACKeyID         string
		effPseudonymizeKeys  []string
		effParseJSONStrings  bool
		effMaxJSONParseBytes int
		effMaxJSONParseDepth int
	)
	redactOn := *redactEnabled
	if yamlExp != nil && !cliDisableRedact {
		// No flag sets the pseudonymization or JSON-string scrubbing settings,
		// so the YAML ones always apply.
		effHMACKey = yamlExp.Redaction.HMACKey
		effHMACKeyID = yamlExp.Redaction.HMACKeyID
		effPseudonymizeKeys = append([]string(nil), yamlExp.Redaction.PseudonymizeKeys...)
		effParseJSONStrings = yamlExp.Redaction.ParseJSONStrings
		effMaxJSONParseBytes = yamlExp.Redaction.MaxJSONParseBytes
		effMaxJSONParseDepth = yamlExp.Redaction.MaxJSONParseDepth
		if !visited["redact-keys"] {
			effBlockedKeys = append([]string(nil), yamlExp.Redaction.BlockedKeys...)
		}
		if !visited["redact-disable-default-keys"] {
			effDisableDefaultKeys = yamlExp.Redaction.DisableDefaultKeys
		}
		if !visited["redact-value-pattern"] {
			effValuePatterns = append([]string(nil), yamlExp.Redaction.BlockedValuePatterns...)
		}
		if !visited["redact-mask-replacement"] {
			effMaskReplacement = yamlExp.Redaction.MaskReplacement
		}
		if !visited["redact-log-body"] {
			effRedactLogBody = yamlExp.Redaction.RedactLogBody
		}
	}
	if !visited["redact"] {
		cliRedactOther := visited["redact-keys"] ||
			visited["redact-disable-default-keys"] ||
			visited["redact-value-pattern"] ||
			visited["redact-mask-replacement"] ||
			visited["redact-log-body"]
		switch {
		case cliRedactOther:
			redactOn = true
		case yamlExp != nil:
			redactOn = yamlExp.Redaction.Enabled
		default:
			redactOn = false
		}
	}

	cfg := backfill.Config{
		Source:               *source,
		Project:              effProject,
		Dataset:              effDataset,
		Signal:               *signalName,
		TracesTable:          effTracesTable,
		LogsTable:            effLogsTable,
		MetricsTable:         effMetricsTable,
		BatchSize:            *batchSize,
		MaxWorkers:           *maxWorkers,
		StreamPoolSize:       effStreamPoolSize,
		DryRun:               *dryRun,
		CheckpointFile:       *checkpointFile,
		StartTime:            startTime,
		EndTime:              endTime,
		Limits:               effLimits,
		SynthesizeInsertID:   effSynthesizeInsertID,
		Redact:               redactOn,
		BlockedKeys:          effBlockedKeys,
		DisableDefaultKeys:   effDisableDefaultKeys,
		BlockedValuePatterns: effValuePatterns,
		MaskReplacement:      effMaskReplacement,
		RedactLogBody:        effRedactLogBody,
		HMACKey:              effHMACKey,
		HMACKeyID:            effHMACKeyID,
		PseudonymizeKeys:     effPseudonymizeKeys,
		ParseJSONStrings:     effParseJSONStrings,
		MaxJSONParseBytes:    effMaxJSONParseBytes,
		MaxJSONParseDepth:    effMaxJSONParseDepth,
		LogNameAttribute:     effLogNameAttribute,
		InsertIDAttribute:    effInsertIDAttribute,
		MaxAttempts:          *maxAttempts,
		MaxLineBytes:         *maxLineBytes,
	}
	if err := cfg.Validate(); err != nil {
		return usage("%v", err)
	}
	if err := validateBigQueryIdentifiers(effProject, effDataset, effTracesTable, effLogsTable, effMetricsTable, tracesTableSource, logsTableSource, metricsTableSource); err != nil {
		return usage("%v", err)
	}

	storageOpts, closeStorageAuth, err := resolveStorageClientOptions(ctx, authFlags, yamlExtras, storageClientOptions()...)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bq-otel-backfill: %v\n", err)
		return 1
	}
	defer closeStorageAuth()
	cfg.StorageClientOptions = storageOpts

	// A dry run appends nothing, so it resolves no Storage Write API client
	// options and loads no BigQuery credentials.
	if !*dryRun {
		writeOpts, closeWriteAuth, werr := resolveWriteClientOptions(ctx, authFlags, yamlExtras, writeClientOptions()...)
		if werr != nil {
			_, _ = fmt.Fprintf(stderr, "bq-otel-backfill: %v\n", werr)
			return 1
		}
		defer closeWriteAuth()
		cfg.WriteClientOptions = writeOpts
	}

	cfg.OnWarning = func(msg string) {
		_, _ = fmt.Fprintf(stderr, "bq-otel-backfill: warning: %s\n", msg)
	}
	if *progress {
		cfg.OnObject = func(r backfill.ObjectResult) {
			status := "done"
			switch {
			case r.Err != nil:
				status = "stopped: " + r.Err.Error()
			case r.Failures > 0:
				status = count(int64(r.Failures), "failure")
			}
			rows := count(r.Appended, "row") + " appended"
			if *dryRun {
				rows = count(r.WouldAppend, "row") + " would be appended"
			}
			_, _ = fmt.Fprintf(stderr, "bq-otel-backfill: %s: %s, %s, %s\n",
				r.Object, count(r.Lines, "line"), rows, status)
		}
	}

	report, err := backfill.Run(ctx, cfg)
	if report == nil {
		// The run could not start, so there is nothing to report.
		if errors.Is(err, backfill.ErrCheckpointMismatch) {
			return usage("%v", err)
		}
		_, _ = fmt.Fprintf(stderr, "bq-otel-backfill: %v\n", err)
		return 1
	}
	write := report.WriteText
	if *format == "json" {
		write = report.WriteJSON
	}
	if werr := write(stdout); werr != nil {
		_, _ = fmt.Fprintf(stderr, "bq-otel-backfill: writing the report: %v\n", werr)
		return 1
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bq-otel-backfill: the run did not finish: %v\n", err)
		return 1
	}
	if !report.Complete() {
		return 1
	}
	return 0
}

// validateBigQueryIdentifiers checks that project, dataset, and signal table
// names are valid BigQuery identifiers and that the three signal tables do not
// collide case-insensitively.
func validateBigQueryIdentifiers(
	project, dataset, tracesTable, logsTable, metricsTable string,
	tracesSrc, logsSrc, metricsSrc string,
) error {
	if !bqProjectPattern.MatchString(project) {
		return fmt.Errorf("invalid project %q: must be a valid GCP project ID", project)
	}
	if !bqIdentifierPattern.MatchString(dataset) {
		return fmt.Errorf("invalid dataset %q: must match %s", dataset, bqIdentifierPattern.String())
	}
	tables := []struct {
		src   string
		value string
	}{
		{tracesSrc, tracesTable},
		{logsSrc, logsTable},
		{metricsSrc, metricsTable},
	}
	for _, t := range tables {
		if !bqIdentifierPattern.MatchString(t.value) {
			return fmt.Errorf("invalid %s %q: must match %s", t.src, t.value, bqIdentifierPattern.String())
		}
	}
	seen := make(map[string]string, len(tables))
	for _, t := range tables {
		lower := strings.ToLower(t.value)
		if prev, dup := seen[lower]; dup {
			return fmt.Errorf("%s %q collides with %s (BigQuery table names are compared case-insensitively)", t.src, t.value, prev)
		}
		seen[lower] = t.src
	}
	return nil
}

// count formats n with noun, made plural unless n is 1.
func count(n int64, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
