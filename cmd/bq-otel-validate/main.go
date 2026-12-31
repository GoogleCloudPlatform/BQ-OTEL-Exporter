// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Command bq-otel-validate checks, before production traffic is routed to
// an exporter deployment, that the BigQuery dataset it writes to is ready:
// the span, log, metric, and quarantine tables match the current schema
// contract, the 15 companion views compile in a dry run with a partition
// filter (which finds require_partition_filter conflicts), the identity
// running the command has bigquery.datasets.get, bigquery.tables.get, and
// bigquery.tables.updateData, and the Storage Write API gRPC endpoint is
// reachable. Opt-in probes (-offload-bucket, -kms-key, -auto-create, or
// -checks=offload,cmek,auto-create) also verify GCS offload bucket permissions,
// Cloud KMS encryption bindings for the BigQuery service agent, and BigQuery
// auto-create permissions. Every failed check comes with a remediation. The
// command never writes to BigQuery or Cloud Storage: the view checks are dry
// runs, which process no data.
//
// The permission checks test the identity running the command, so run it as
// the collector's identity, for example after
//
//	gcloud auth application-default login --impersonate-service-account=SA_EMAIL
//
// With -config, the command reads the destination and the credentials from
// one bigquery exporter block of a Collector configuration file instead of
// from flags: the exporter's project, dataset, table names, quarantine
// switch, credentials, and endpoints become the defaults of the matching
// flags. A flag set on the command line always wins, and a setting it
// replaces is not read at all. -exporter names the exporter when the file
// defines more than one. The signals to check are not read from the file;
// -signals selects them.
//
// Exit status: 0 when the dataset conforms (warnings allowed), 1 when a check
// failed or the run could not finish, and 2 for invalid flags or a -config
// file that cannot be used.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/validate"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

// Client option seams for the BigQuery REST, Storage Write, Cloud Storage,
// Cloud KMS, and Cloud Resource Manager clients. Tests point them at fake
// servers.
var (
	bigQueryClientOptions        = func() []option.ClientOption { return nil }
	writeClientOptions           = func() []option.ClientOption { return nil }
	storageClientOptions         = func() []option.ClientOption { return nil }
	kmsClientOptions             = func() []option.ClientOption { return nil }
	resourceManagerClientOptions = func() []option.ClientOption { return nil }
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// exporterDefaults gives the flags that the command line leaves unset the
// values of the exporter block that -config selects. An exporter setting is
// read only when its flag is unset and the run needs it, so a setting that an
// explicit flag replaces cannot fail the run.
type exporterDefaults struct {
	fs       *flag.FlagSet
	explicit map[string]bool // the flags set on the command line
	exporter *validate.ExporterSettings
	path     string   // the -config file
	applied  []string // the flags that took the exporter's value
}

// set gives the flag the exporter's value for it, unless the command line
// sets the flag or the exporter has no value.
func (d *exporterDefaults) set(name string, read func() (value string, ok bool, err error)) error {
	if d.explicit[name] {
		return nil
	}
	value, ok, err := read()
	if err != nil {
		return d.fail(err, "-"+name)
	}
	if !ok {
		return nil
	}
	if err := d.fs.Set(name, value); err != nil {
		return d.fail(err, "-"+name)
	}
	d.applied = append(d.applied, "-"+name)
	return nil
}

// fail names the file that an unusable exporter setting is in, and the flags
// that replace the setting.
func (d *exporterDefaults) fail(err error, flags string) error {
	return fmt.Errorf("-config %q: %w; fix it or pass %s", d.path, err, flags)
}

// destination sets -project and -dataset.
func (d *exporterDefaults) destination() error {
	if err := d.set("project", d.exporter.Project); err != nil {
		return err
	}
	return d.set("dataset", d.exporter.Dataset)
}

// tablesAndCredentials sets the table flags of the signals the run checks,
// -quarantine, -quarantine-table when quarantine is checked, and the
// credential flags.
func (d *exporterDefaults) tablesAndCredentials(signals []validate.Signal, quarantine *bool) error {
	for _, table := range []struct {
		signal validate.Signal
		flag   string
		read   func() (string, bool, error)
	}{
		{validate.SignalTraces, "traces-table", d.exporter.TracesTable},
		{validate.SignalLogs, "logs-table", d.exporter.LogsTable},
		{validate.SignalMetrics, "metrics-table", d.exporter.MetricsTable},
	} {
		if !slices.Contains(signals, table.signal) {
			continue
		}
		if err := d.set(table.flag, table.read); err != nil {
			return err
		}
	}
	// The exporter writes to the quarantine table only while quarantine is
	// enabled, which it is not by default. As with -signals and the signal
	// table flags, -quarantine controls whether quarantine is checked and
	// -quarantine-table sets the table name only when it is.
	if err := d.set("quarantine", func() (string, bool, error) {
		enabled, err := d.exporter.QuarantineEnabled()
		return strconv.FormatBool(enabled), true, err
	}); err != nil {
		return err
	}
	if *quarantine {
		if err := d.set("quarantine-table", d.exporter.QuarantineTable); err != nil {
			return err
		}
	}
	// The credential source is one setting with two flags: either flag
	// replaces whichever source the exporter names.
	if !d.explicit["credentials-file"] && !d.explicit["impersonate-service-account"] {
		file, serviceAccount, err := d.exporter.CredentialSource()
		if err != nil {
			return d.fail(err, "-credentials-file or -impersonate-service-account")
		}
		if err := d.set("credentials-file", func() (string, bool, error) { return file, file != "", nil }); err != nil {
			return err
		}
		if err := d.set("impersonate-service-account", func() (string, bool, error) { return serviceAccount, serviceAccount != "", nil }); err != nil {
			return err
		}
	}
	if err := d.set("quota-project", d.exporter.QuotaProject); err != nil {
		return err
	}
	return d.set("universe-domain", d.exporter.UniverseDomain)
}

// endpoints returns the -bigquery-endpoint value for the BigQuery REST API
// and for the Storage Write API. The flag has one value for both. The
// exporter has a setting for each (endpoint.admin_url and endpoint.url), so
// with -config the two can differ. An endpoint the run does not need is not
// read. A nil receiver stands for a run without -config.
func (d *exporterDefaults) endpoints(flagValue string, needsREST, needsWrite bool) (rest, write string, err error) {
	if d == nil || d.explicit["bigquery-endpoint"] {
		return flagValue, flagValue, nil
	}
	if err := d.exporter.CheckEndpointAuthenticates(); err != nil {
		return "", "", d.fail(err, "-bigquery-endpoint")
	}
	if needsREST {
		if rest, err = d.exporter.RESTEndpoint(); err != nil {
			return "", "", d.fail(err, "-bigquery-endpoint")
		}
	}
	if needsWrite {
		if write, err = d.exporter.WriteEndpoint(); err != nil {
			return "", "", d.fail(err, "-bigquery-endpoint")
		}
	}
	if rest != "" || write != "" {
		d.applied = append(d.applied, "-bigquery-endpoint")
	}
	return rest, write, nil
}

// serviceAuthOptions builds shared authentication, quota-project, and
// universe-domain options for a non-BigQuery Google Cloud REST service
// (such as Cloud KMS or Cloud Resource Manager) without inheriting
// -bigquery-endpoint or -storage-endpoint.
func serviceAuthOptions(
	ctx context.Context,
	authFlags *cliauth.Config,
	scopes []string,
	defaultHost string,
	extraOpts ...option.ClientOption,
) ([]option.ClientOption, func(), error) {
	svcAuth := *authFlags
	svcAuth.BigQueryEndpoint = ""
	svcAuth.StorageEndpoint = ""
	opts, cleanup, err := svcAuth.StorageOptions(ctx, scopes, extraOpts...)
	if err != nil {
		return nil, nil, err
	}
	// Rewrite any universe-derived default storage endpoint added by cliauth
	// before extraOpts to target defaultHost instead.
	authOptCount := len(opts) - len(extraOpts)
	const storagePrefix = "https://storage."
	for i := 0; i < authOptCount; i++ {
		rt := reflect.TypeOf(opts[i])
		if rt != nil && rt.Name() == "withEndpoint" && rt.Kind() == reflect.String {
			ep := reflect.ValueOf(opts[i]).String()
			if strings.HasPrefix(ep, storagePrefix) {
				opts[i] = option.WithEndpoint("https://" + defaultHost + "." + strings.TrimPrefix(ep, storagePrefix))
			}
		}
	}
	return opts, cleanup, nil
}

// optInDefaults populates -offload-bucket, -kms-key, and -auto-create from the
// Collector config when they were not passed on the command line and are not
// excluded by an explicit -checks flag.
func (d *exporterDefaults) optInDefaults(
	signals []validate.Signal,
	quarantine bool,
	routed bool,
	explicitChecks bool,
	selected []validate.Category,
) (autoCreatePerms, signalKMSKeys, quarantineKMSKeys []string, err error) {
	wantOffload := !explicitChecks || slices.Contains(selected, validate.CategoryOffload)
	wantCMEK := !explicitChecks || slices.Contains(selected, validate.CategoryCMEK)
	wantAutoCreate := !explicitChecks || slices.Contains(selected, validate.CategoryAutoCreate)

	if wantOffload && !d.explicit["offload-bucket"] {
		if !explicitChecks {
			enabled, rErr := d.exporter.OffloadEnabled()
			if rErr != nil {
				return nil, nil, nil, d.fail(rErr, "-offload-bucket")
			}
			if enabled {
				bucket, ok, bErr := d.exporter.OffloadBucket()
				if bErr != nil {
					return nil, nil, nil, d.fail(bErr, "-offload-bucket")
				}
				if !ok {
					return nil, nil, nil, d.fail(
						fmt.Errorf("exporters::%s::offload::bucket is empty while offload.enabled is set", d.exporter.ID()),
						"-offload-bucket",
					)
				}
				if err := d.set("offload-bucket", func() (string, bool, error) { return bucket, true, nil }); err != nil {
					return nil, nil, nil, err
				}
			}
		} else {
			if err := d.set("offload-bucket", d.exporter.OffloadBucket); err != nil {
				return nil, nil, nil, err
			}
		}
	}

	if wantCMEK && !d.explicit["kms-key"] {
		var keys []string
		if routed {
			sigKeys, qKeys, kErr := d.exporter.ScopedKMSKeys(signals, quarantine)
			if kErr != nil {
				return nil, nil, nil, d.fail(kErr, "-kms-key")
			}
			for _, k := range sigKeys {
				if !slices.Contains(keys, k) {
					keys = append(keys, k)
				}
			}
			for _, k := range qKeys {
				if !slices.Contains(keys, k) {
					keys = append(keys, k)
				}
			}
			if len(keys) > 0 {
				signalKMSKeys = sigKeys
				quarantineKMSKeys = qKeys
			}
		} else {
			var kErr error
			keys, kErr = d.exporter.KMSKeys(signals, quarantine)
			if kErr != nil {
				return nil, nil, nil, d.fail(kErr, "-kms-key")
			}
		}
		if len(keys) > 0 {
			joined := strings.Join(keys, ",")
			if err := d.set("kms-key", func() (string, bool, error) { return joined, true, nil }); err != nil {
				return nil, nil, nil, err
			}
		}
	}

	if wantAutoCreate && !d.explicit["auto-create"] {
		perms, aErr := d.exporter.AutoCreatePermissions()
		if aErr != nil {
			return nil, nil, nil, d.fail(aErr, "-auto-create")
		}
		if len(perms) > 0 {
			autoCreatePerms = perms
			if !explicitChecks {
				if err := d.set("auto-create", func() (string, bool, error) { return "true", true, nil }); err != nil {
					return nil, nil, nil, err
				}
			}
		}
	}
	return autoCreatePerms, signalKMSKeys, quarantineKMSKeys, nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bq-otel-validate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		project         = fs.String("project", "", "BigQuery project that holds -dataset; the view dry runs run as query jobs in it (required) unless -config supplies the exporter's project")
		dataset         = fs.String("dataset", "", "BigQuery dataset the exporter writes to (required) unless -config supplies the exporter's dataset")
		signals         = fs.String("signals", "traces,logs,metrics", "Comma-separated signals whose tables and companion views are checked: traces, logs, metrics")
		quarantine      = fs.Bool("quarantine", true, "Check the quarantine table (-quarantine=false when the deployment does not enable quarantine; with -config, defaults to the exporter's quarantine.enabled)")
		tracesTable     = fs.String("traces-table", validate.DefaultTracesTable, "Span table (the exporter's traces.table)")
		logsTable       = fs.String("logs-table", validate.DefaultLogsTable, "Log table (the exporter's logs.table)")
		metricsTable    = fs.String("metrics-table", validate.DefaultMetricsTable, "Metric table (the exporter's metrics.table)")
		quarantineTable = fs.String("quarantine-table", validate.DefaultQuarantineTable, "Quarantine table (the exporter's quarantine.table)")
		checks          = fs.String("checks", "schema,views,iam,storage-write", "Comma-separated checks to run: schema, views, iam, storage-write, plus opt-in offload, cmek, auto-create")
		offloadBucket   = fs.String("offload-bucket", "", "GCS bucket name for the opt-in offload IAM check (enables offload check when -checks is unset; with -config, defaults to offload.bucket when offload.enabled is true)")
		kmsKey          = fs.String("kms-key", "", "Comma-separated Cloud KMS crypto key resource name(s) (projects/{p}/locations/{l}/keyRings/{r}/cryptoKeys/{k}) for the opt-in cmek IAM check (enables cmek check when -checks is unset; with -config, defaults to configured kms_key_name fields)")
		autoCreate      = fs.Bool("auto-create", false, "Run the opt-in auto-create IAM check (project, table, and dataset auto-create permissions; enables auto-create check when -checks is unset; with -config, defaults to true when any auto_create.* setting is enabled)")
		format          = fs.String("format", "text", "Report format: text or json")
		timeout         = fs.Duration("timeout", 5*time.Minute, "Time limit for the whole run")
		probeTimeout    = fs.Duration("probe-timeout", validate.DefaultProbeTimeout, "Time limit for the Storage Write API reachability probe")
		location        = fs.String("location", "", "BigQuery dataset/job location (optional; auto-detected from dataset metadata when empty)")
		configPath      = fs.String("config", "", "Collector configuration YAML file; the project, dataset, table names, quarantine.enabled, routing, offload, KMS keys, auto_create, credentials, and endpoints of its bigquery exporter become the defaults of the matching flags, and a flag set on the command line wins")
		exporterID      = fs.String("exporter", "", "Component ID of the exporter that -config reads, bigquery or bigquery/<name>; needed when the file defines more than one bigquery exporter")
	)
	authFlags := cliauth.RegisterFlags(fs)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	var defaults *exporterDefaults // nil without -config
	usage := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "bq-otel-validate: "+format+"\n", a...)
		return 2
	}
	// invalidValue reports a value that fails validation. With -config the
	// value may be the exporter's rather than a flag's, so the report also
	// lists the flags that took the exporter's value.
	invalidValue := func(err error) int {
		code := usage("%v", err)
		if defaults != nil && len(defaults.applied) > 0 {
			_, _ = fmt.Fprintf(stderr, "bq-otel-validate: -config supplied %s from exporter %q; an explicit flag overrides it\n",
				strings.Join(defaults.applied, ", "), defaults.exporter.ID())
		}
		return code
	}
	if fs.NArg() > 0 {
		return usage("unexpected arguments %q", fs.Args())
	}
	switch {
	case *configPath != "":
		exporter, err := validate.LoadExporterSettings(*configPath, *exporterID)
		if err != nil {
			return usage("-config %q: %v", *configPath, err)
		}
		defaults = &exporterDefaults{fs: fs, explicit: explicit, exporter: exporter, path: *configPath}
		if err := defaults.destination(); err != nil {
			return usage("%v", err)
		}
	case *exporterID != "":
		return usage("-exporter requires -config")
	}
	if *project == "" || *dataset == "" {
		if defaults == nil {
			return usage("-project and -dataset are required")
		}
		return usage("-project and -dataset are required: pass them, or set project and dataset in exporter %q", defaults.exporter.ID())
	}
	sigs, err := validate.ParseSignals(*signals)
	if err != nil {
		return usage("invalid -signals: %v", err)
	}
	explicitChecks := explicit["checks"]
	var cats []validate.Category
	if explicitChecks {
		cats, err = validate.ParseCategories(*checks)
		if err != nil {
			return usage("invalid -checks: %v", err)
		}
	}
	var (
		autoCreatePerms    []string
		signalKMSKeys      []string
		quarantineKMSKeys  []string
		autoCreateTables   bool
		targetContract     = schema.DefaultContract
		routedDestinations []validate.RoutingDestination
	)
	if defaults != nil {
		if !explicit["project"] && !explicit["dataset"] {
			routing, err := defaults.exporter.Routing()
			if err != nil {
				return usage("-config %q: %v", *configPath, err)
			}
			if routing.FromResourceAttribute != "" {
				routedDestinations = routing.AllowedDestinations
				autoCreateTables = routing.AutoCreateTables
			}
		}
		tableSignals := sigs
		if len(routedDestinations) > 0 {
			// Routed validation mirrors exporter startup collision checks across
			// every signal table and auto-created dedup view, even when -signals
			// narrows which BigQuery tables and probes run.
			tableSignals = []validate.Signal{validate.SignalTraces, validate.SignalLogs, validate.SignalMetrics}
		}
		if err := defaults.tablesAndCredentials(tableSignals, quarantine); err != nil {
			return usage("%v", err)
		}
		var err error
		autoCreatePerms, signalKMSKeys, quarantineKMSKeys, err = defaults.optInDefaults(sigs, *quarantine, len(routedDestinations) > 0, explicitChecks, cats)
		if err != nil {
			return usage("%v", err)
		}
		onOversize, ok, err := defaults.exporter.LimitsOnOversize()
		if err != nil {
			return usage("-config %q: %v", *configPath, err)
		}
		if ok && onOversize == "truncate" {
			targetContract = schema.ContractV1_1
		}
	}
	var kmsKeys []string
	if strings.TrimSpace(*kmsKey) != "" {
		kmsKeys, err = validate.ParseKMSKeys(*kmsKey)
		if err != nil {
			return invalidValue(err)
		}
	}
	if !explicitChecks {
		cats = validate.DefaultCategories()
		if strings.TrimSpace(*offloadBucket) != "" {
			cats = append(cats, validate.CategoryOffload)
		}
		if len(kmsKeys) > 0 {
			cats = append(cats, validate.CategoryCMEK)
		}
		if *autoCreate {
			cats = append(cats, validate.CategoryAutoCreate)
		}
	}
	needsREST := slices.Contains(cats, validate.CategorySchema) ||
		slices.Contains(cats, validate.CategoryViews) ||
		slices.Contains(cats, validate.CategoryIAM)
	needsWrite := slices.Contains(cats, validate.CategoryStorageWrite)
	needsOffload := slices.Contains(cats, validate.CategoryOffload)
	needsCMEK := slices.Contains(cats, validate.CategoryCMEK)
	needsAutoCreate := slices.Contains(cats, validate.CategoryAutoCreate)
	needsBQREST := needsREST || needsCMEK || needsAutoCreate
	// The REST checks and the Storage Write probe each get a copy of the
	// credential flags, because with -config their endpoints can differ.
	restAuth, writeAuth := *authFlags, *authFlags
	restAuth.BigQueryEndpoint, writeAuth.BigQueryEndpoint, err = defaults.endpoints(authFlags.BigQueryEndpoint, needsBQREST, needsWrite)
	if err != nil {
		return usage("%v", err)
	}
	if needsWrite {
		if err := writeAuth.ValidateBigQueryWriteEndpoint(); err != nil {
			return invalidValue(err)
		}
	}
	if *format != "text" && *format != "json" {
		return usage("invalid -format %q: want text or json", *format)
	}
	if *timeout <= 0 {
		return usage("invalid -timeout %v: want a positive duration", *timeout)
	}
	if *probeTimeout <= 0 {
		return usage("invalid -probe-timeout %v: want a positive duration", *probeTimeout)
	}
	cfg := validate.Config{
		Project:               *project,
		Dataset:               *dataset,
		Signals:               sigs,
		SkipQuarantine:        !*quarantine,
		TracesTable:           *tracesTable,
		LogsTable:             *logsTable,
		MetricsTable:          *metricsTable,
		QuarantineTable:       *quarantineTable,
		Checks:                cats,
		OffloadBucket:         *offloadBucket,
		KMSKeys:               kmsKeys,
		AutoCreate:            *autoCreate,
		AutoCreatePermissions: autoCreatePerms,
		AutoCreateTables:      autoCreateTables,
		ProbeTimeout:          *probeTimeout,
		Location:              *location,
		Contract:              targetContract,
		RoutedDestinations:    routedDestinations,
	}
	if len(routedDestinations) > 0 {
		cfg.SignalKMSKeys = signalKMSKeys
		cfg.QuarantineKMSKeys = quarantineKMSKeys
	}
	if err := cfg.Validate(); err != nil {
		return invalidValue(err)
	}
	// The two copies share every credential flag, and the write endpoint is
	// checked above, so validating the REST copy covers both.
	if err := restAuth.Validate(); err != nil {
		return invalidValue(err)
	}
	if defaults != nil && (explicit["project"] || explicit["dataset"]) && defaults.exporter.HasRouting() {
		var overrides []string
		if explicit["project"] {
			overrides = append(overrides, "-project")
		}
		if explicit["dataset"] {
			overrides = append(overrides, "-dataset")
		}
		_, _ = fmt.Fprintf(stderr, "bq-otel-validate: note: passing %s skips exporter %q routing.allowed_destinations; validating only %s.%s\n",
			strings.Join(overrides, " and "), defaults.exporter.ID(), *project, *dataset)
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	if needsBQREST {
		bqOpts, closeBQAuth, err := restAuth.BigQueryRESTOptions(ctx, bigQueryClientOptions()...)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "bq-otel-validate: %v\n", err)
			return 1
		}
		defer closeBQAuth()
		cfg.ClientOptions = bqOpts
	}

	if needsWrite {
		writeOpts, closeWriteAuth, err := writeAuth.BigQueryWriteOptions(ctx, writeClientOptions()...)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "bq-otel-validate: %v\n", err)
			return 1
		}
		defer closeWriteAuth()
		cfg.WriteClientOptions = writeOpts
	}

	if needsOffload {
		storageOpts, closeStorageAuth, err := restAuth.StorageOptions(ctx, []string{validate.StorageScope}, storageClientOptions()...)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "bq-otel-validate: %v\n", err)
			return 1
		}
		defer closeStorageAuth()
		cfg.StorageClientOptions = storageOpts
	}

	if needsCMEK {
		kmsOpts, closeKMSAuth, err := serviceAuthOptions(ctx, &restAuth, []string{validate.CloudKMSScope}, "cloudkms", kmsClientOptions()...)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "bq-otel-validate: %v\n", err)
			return 1
		}
		defer closeKMSAuth()
		cfg.KMSClientOptions = kmsOpts
	}

	if needsAutoCreate {
		crmOpts, closeCRMAuth, err := serviceAuthOptions(ctx, &restAuth, []string{validate.CloudPlatformReadOnlyScope}, "cloudresourcemanager", resourceManagerClientOptions()...)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "bq-otel-validate: %v\n", err)
			return 1
		}
		defer closeCRMAuth()
		cfg.ResourceManagerClientOptions = crmOpts
	}

	report, err := validate.Run(ctx, cfg)
	if report != nil {
		write := report.WriteText
		if *format == "json" {
			write = report.WriteJSON
		}
		if werr := write(stdout); werr != nil {
			_, _ = fmt.Fprintf(stderr, "bq-otel-validate: writing the report: %v\n", werr)
			return 1
		}
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bq-otel-validate: the run did not finish: %v\n", err)
		return 1
	}
	if !report.Conforms {
		return 1
	}
	return 0
}
