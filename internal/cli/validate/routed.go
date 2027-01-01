// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package validate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	bq "cloud.google.com/go/bigquery"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

func (d RoutingDestination) tableForSignal(sig Signal, cfg Config) string {
	switch sig {
	case SignalTraces:
		if d.TracesTable != "" {
			return d.TracesTable
		}
		return cfg.TracesTable
	case SignalLogs:
		if d.LogsTable != "" {
			return d.LogsTable
		}
		return cfg.LogsTable
	case SignalMetrics:
		if d.MetricsTable != "" {
			return d.MetricsTable
		}
		return cfg.MetricsTable
	default:
		return ""
	}
}

func (c *Config) normalizeRoutedDestinations() error {
	dests := slices.Clone(c.RoutedDestinations)
	type physicalKey struct {
		project string
		dataset string
		table   string
	}
	type physicalOwner struct {
		signal  Signal
		dataset string
		table   string
	}
	defaultSignalTable := func(sig Signal) string {
		switch sig {
		case SignalTraces:
			return c.TracesTable
		case SignalLogs:
			return c.LogsTable
		case SignalMetrics:
			return c.MetricsTable
		default:
			return ""
		}
	}
	if err := c.checkDistinctTableNamesForSignals(allSignals); err != nil {
		return err
	}
	seenPhysical := make(map[physicalKey]physicalOwner, len(dests)*len(allSignals))
	for i := range dests {
		d := &dests[i]
		if !isValidRoutedProjectID(d.Project) {
			return fmt.Errorf("routed destination[%d]: invalid BigQuery project ID %q", i, d.Project)
		}
		if !datasetIDPattern.MatchString(d.Dataset) {
			return fmt.Errorf("routed destination[%d]: invalid BigQuery dataset ID %q", i, d.Dataset)
		}
		for _, ov := range []struct {
			name *string
			def  string
		}{
			{&d.TracesTable, c.TracesTable},
			{&d.LogsTable, c.LogsTable},
			{&d.MetricsTable, c.MetricsTable},
		} {
			if *ov.name == "" {
				*ov.name = ov.def
			}
			if !tableIDPattern.MatchString(*ov.name) {
				return fmt.Errorf("routed destination[%d]: invalid BigQuery table ID %q", i, *ov.name)
			}
		}

		type checkedTable struct {
			signal Signal
			label  string
			id     string
		}
		var checked []checkedTable
		for _, sig := range allSignals {
			checked = append(checked, checkedTable{
				signal: sig,
				label:  string(sig) + " table",
				id:     d.tableForSignal(sig, *c),
			})
		}
		var collisions []string
		for a := range checked {
			for _, b := range checked[a+1:] {
				if strings.EqualFold(checked[a].id, b.id) {
					collisions = append(collisions, fmt.Sprintf(
						"%s %q and %s %q must differ case-insensitively in %s.%s",
						checked[a].label, checked[a].id, b.label, b.id, d.Project, d.Dataset))
				}
			}
		}
		if len(collisions) > 0 {
			return errors.New(strings.Join(collisions, "; "))
		}
		for _, t := range checked {
			pk := physicalKey{
				project: d.Project,
				dataset: strings.ToLower(d.Dataset),
				table:   strings.ToLower(t.id),
			}
			if prev, exists := seenPhysical[pk]; exists {
				if prev.signal != t.signal {
					return fmt.Errorf("%s %q and %s %q must differ case-insensitively in %s.%s",
						prev.signal+" table", prev.table, t.label, t.id, d.Project, d.Dataset)
				}
				if prev.dataset != d.Dataset || prev.table != t.id {
					return fmt.Errorf("%s (%s.%s.%s) differs only by case from %s.%s.%s",
						t.label, d.Project, d.Dataset, t.id, d.Project, prev.dataset, prev.table)
				}
			} else {
				seenPhysical[pk] = physicalOwner{signal: t.signal, dataset: d.Dataset, table: t.id}
			}
			if defaultTable := defaultSignalTable(t.signal); defaultTable != "" &&
				d.Project == c.Project &&
				strings.EqualFold(d.Dataset, c.Dataset) &&
				strings.EqualFold(t.id, defaultTable) &&
				(d.Dataset != c.Dataset || t.id != defaultTable) {
				return fmt.Errorf(
					"%s (%s.%s.%s) differs only by case from default %s destination (%s.%s.%s); use identical casing if targeting the same table or choose distinct names",
					t.label, d.Project, d.Dataset, t.id, t.signal, c.Project, c.Dataset, defaultTable)
			}
			if !c.SkipQuarantine &&
				d.Project == c.Project &&
				strings.EqualFold(d.Dataset, c.Dataset) &&
				strings.EqualFold(t.id, c.QuarantineTable) {
				return fmt.Errorf("%s %q and quarantine table %q must differ case-insensitively in %s.%s",
					t.label, t.id, c.QuarantineTable, c.Project, c.Dataset)
			}
		}
	}
	if c.AutoCreateTables {
		for _, d := range dests {
			for _, sig := range allSignals {
				tbl := d.tableForSignal(sig, *c)
				dedupView := tbl + "_dedup"
				dedupPK := physicalKey{
					project: d.Project,
					dataset: strings.ToLower(d.Dataset),
					table:   strings.ToLower(dedupView),
				}
				if owner, exists := seenPhysical[dedupPK]; exists {
					return fmt.Errorf("%s %q auto-created dedup view %q collides case-insensitively with %s table %q in %s.%s",
						string(sig)+" table", tbl, dedupView, owner.signal, owner.table, d.Project, d.Dataset)
				}
				if d.Project == c.Project && strings.EqualFold(d.Dataset, c.Dataset) {
					for _, defSig := range allSignals {
						defTbl := defaultSignalTable(defSig)
						if strings.EqualFold(dedupView, defTbl) {
							return fmt.Errorf("%s %q auto-created dedup view %q collides case-insensitively with default %s table %q in %s.%s",
								string(sig)+" table", tbl, dedupView, defSig, defTbl, c.Project, c.Dataset)
						}
						if strings.EqualFold(tbl, defTbl+"_dedup") {
							return fmt.Errorf("%s %q collides case-insensitively with default %s auto-created dedup view %q in %s.%s",
								string(sig)+" table", tbl, defSig, defTbl+"_dedup", c.Project, c.Dataset)
						}
					}
					if !c.SkipQuarantine && strings.EqualFold(dedupView, c.QuarantineTable) {
						return fmt.Errorf("%s %q auto-created dedup view %q collides case-insensitively with quarantine table %q in %s.%s",
							string(sig)+" table", tbl, dedupView, c.QuarantineTable, c.Project, c.Dataset)
					}
				}
			}
		}
	}
	c.RoutedDestinations = dests
	return nil
}

type routedTarget struct {
	project    string
	dataset    string
	hasSignals bool
	tables     []*tableSpec
	seenTables map[string]bool
	firstTable map[Signal]string
}

func buildRoutedTargets(cfg Config) ([]*routedTarget, []string, error) {
	byKey := map[string]*routedTarget{}
	var targets []*routedTarget
	var routedLabels []string
	seenLabels := map[string]bool{}

	getTarget := func(project, dataset string) *routedTarget {
		key := project + "\x00" + dataset
		if t, ok := byKey[key]; ok {
			return t
		}
		t := &routedTarget{
			project:    project,
			dataset:    dataset,
			seenTables: map[string]bool{},
			firstTable: map[Signal]string{},
		}
		byKey[key] = t
		targets = append(targets, t)
		return t
	}

	dummy := &validator{cfg: cfg}
	spansDedup, logsDedup, metricsDedup := dummy.dedupViewDDLNames()
	c := cfg.Contract

	for _, d := range cfg.RoutedDestinations {
		label := d.Project + "." + d.Dataset
		if !seenLabels[label] {
			seenLabels[label] = true
			routedLabels = append(routedLabels, label)
		}
		target := getTarget(d.Project, d.Dataset)
		for _, sig := range cfg.Signals {
			tblID := d.tableForSignal(sig, cfg)
			tblKey := strings.ToLower(tblID)
			if target.seenTables[tblKey] {
				continue
			}
			target.seenTables[tblKey] = true
			target.hasSignals = true
			if _, ok := target.firstTable[sig]; !ok {
				target.firstTable[sig] = tblID
			}
			switch sig {
			case SignalTraces:
				want := schema.SpansTableSchemaForContract(c)
				wantLayout, err := destinationMetadataForContract(want, d.Project, d.Dataset, DefaultTracesTable, c)
				if err != nil {
					return nil, nil, err
				}
				target.tables = append(target.tables, &tableSpec{
					label:      "traces table",
					signal:     SignalTraces,
					contract:   c,
					id:         tblID,
					want:       want,
					wantLayout: wantLayout,
					ddl:        dummy.tableDDLRef("SpansDDL", spansDedup),
				})
			case SignalLogs:
				want := schema.LogsTableSchemaForContract(c)
				wantLayout, err := destinationMetadataForContract(want, d.Project, d.Dataset, DefaultLogsTable, c)
				if err != nil {
					return nil, nil, err
				}
				target.tables = append(target.tables, &tableSpec{
					label:      "logs table",
					signal:     SignalLogs,
					contract:   c,
					id:         tblID,
					want:       want,
					wantLayout: wantLayout,
					ddl:        dummy.tableDDLRef("LogsDDL", logsDedup),
				})
			case SignalMetrics:
				want := schema.MetricsTableSchemaForContract(c)
				wantLayout, err := destinationMetadataForContract(want, d.Project, d.Dataset, DefaultMetricsTable, c)
				if err != nil {
					return nil, nil, err
				}
				target.tables = append(target.tables, &tableSpec{
					label:      "metrics table",
					signal:     SignalMetrics,
					contract:   c,
					id:         tblID,
					want:       want,
					wantLayout: wantLayout,
					ddl:        dummy.tableDDLRef("MetricsDDL", metricsDedup),
				})
			}
		}
	}

	if !cfg.SkipQuarantine {
		target := getTarget(cfg.Project, cfg.Dataset)
		qKey := strings.ToLower(cfg.QuarantineTable)
		if !target.seenTables[qKey] {
			wantLayout, err := quarantineDestinationMetadataForContract(c)
			if err != nil {
				return nil, nil, err
			}
			target.seenTables[qKey] = true
			target.tables = append(target.tables, &tableSpec{
				label:      "quarantine table",
				contract:   c,
				id:         cfg.QuarantineTable,
				want:       schema.QuarantineTableSchemaForContract(c),
				wantLayout: wantLayout,
				ddl:        dummy.quarantineDDLRef(),
			})
		}
	}

	return targets, routedLabels, nil
}

func targetKMSKeys(target *routedTarget, cfg Config, scopedCMEK bool) []string {
	if !scopedCMEK {
		return cfg.KMSKeys
	}
	var keys []string
	if target.hasSignals {
		keys = append(keys, cfg.SignalKMSKeys...)
	}
	if !cfg.SkipQuarantine && target.project == cfg.Project && target.dataset == cfg.Dataset {
		keys = append(keys, cfg.QuarantineKMSKeys...)
	}
	return keys
}

type projectKMSKey struct {
	project string
	key     string
}

func assignRoutedKMSKeys(targets []*routedTarget, cfg Config) map[*routedTarget][]string {
	assigned := map[*routedTarget][]string{}
	if !slices.Contains(cfg.Checks, CategoryCMEK) {
		return assigned
	}
	scopedCMEK := len(cfg.SignalKMSKeys) > 0 || len(cfg.QuarantineKMSKeys) > 0
	seen := map[projectKMSKey]bool{}
	for _, target := range targets {
		for _, k := range targetKMSKeys(target, cfg, scopedCMEK) {
			pk := projectKMSKey{project: target.project, key: k}
			if seen[pk] {
				continue
			}
			seen[pk] = true
			assigned[target] = append(assigned[target], k)
		}
	}
	return assigned
}

func targetNeedsRESTClient(target *routedTarget, cfg Config) bool {
	return slices.Contains(cfg.Checks, CategorySchema) ||
		slices.Contains(cfg.Checks, CategoryIAM) ||
		(target.hasSignals && slices.Contains(cfg.Checks, CategoryViews))
}

func targetHasPendingWork(
	target *routedTarget,
	cfg Config,
	assignedKMSKeys map[*routedTarget][]string,
) bool {
	if targetNeedsRESTClient(target, cfg) ||
		slices.Contains(cfg.Checks, CategoryStorageWrite) ||
		(slices.Contains(cfg.Checks, CategoryAutoCreate) && hasAutoCreateWork(cfg.AutoCreatePermissions, !target.hasSignals, true)) {
		return true
	}
	return slices.Contains(cfg.Checks, CategoryCMEK) && len(assignedKMSKeys[target]) > 0
}

func remainingPendingTargets(
	remaining []*routedTarget,
	cfg Config,
	assignedKMSKeys map[*routedTarget][]string,
) []string {
	var out []string
	for _, rem := range remaining {
		if !targetHasPendingWork(rem, cfg, assignedKMSKeys) {
			continue
		}
		out = append(out, rem.project+"."+rem.dataset)
	}
	return out
}

func runRouted(ctx context.Context, cfg Config) (*Report, error) {
	targets, routedLabels, err := buildRoutedTargets(cfg)
	if err != nil {
		return nil, err
	}

	assignedKMSKeys := assignRoutedKMSKeys(targets, cfg)

	preClientIncompleteReport := func(ctxErr error) (*Report, error) {
		var unchecked []string
		if hasNonOffloadChecks(cfg.Checks) {
			unchecked = remainingPendingTargets(targets, cfg, assignedKMSKeys)
		}
		return buildReport(
			cfg,
			routedLabels,
			map[Category][]Check{},
			ctxErr,
			"",
			unchecked,
			slices.Contains(cfg.Checks, CategoryOffload),
			len(unchecked) > 0,
			"",
		), ctxErr
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return preClientIncompleteReport(ctxErr)
	}

	clients := map[string]*bq.Client{}
	var cleanups []func()
	defer func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}()
	if cfg.needsRESTClient() {
		for _, target := range targets {
			if !targetNeedsRESTClient(target, cfg) {
				continue
			}
			if _, ok := clients[target.project]; ok {
				continue
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return preClientIncompleteReport(ctxErr)
			}
			client, closeClient, err := newValidatorBQClient(ctx, target.project, cfg.ClientOptions)
			if err != nil {
				if isCtxInterrupted(ctx, err) {
					return preClientIncompleteReport(ctx.Err())
				}
				return nil, err
			}
			clients[target.project] = client
			cleanups = append(cleanups, closeClient)
		}
	}

	allChecks := map[Category][]Check{}
	projectJobsOK := map[string]bool{}
	projectJobsChecked := map[string]bool{}
	crmCache := map[string]*crmProbeCacheEntry{}
	if slices.Contains(cfg.Checks, CategoryAutoCreate) {
		for _, target := range targets {
			entry := crmCache[target.project]
			if entry == nil {
				entry = &crmProbeCacheEntry{emittedPerms: map[string]bool{}}
				crmCache[target.project] = entry
			}
			for _, p := range autoCreateWantPerms(cfg.AutoCreatePermissions, true, !target.hasSignals, true) {
				if !slices.Contains(entry.projectWant, p) {
					entry.projectWant = append(entry.projectWant, p)
				}
			}
		}
	}
	cmekSACache := map[string]*cmekSACacheEntry{}

	var (
		interruptedTarget   string
		uncheckedTargets    []string
		offloadSkipped      bool
		targetChecksSkipped bool
		lastTarget          string
	)
	hasTargetChecks := hasNonOffloadChecks(cfg.Checks)
	if hasTargetChecks {
		for i, target := range targets {
			if !targetHasPendingWork(target, cfg, assignedKMSKeys) {
				continue
			}
			if ctx.Err() != nil {
				targetChecksSkipped = true
				uncheckedTargets = append(uncheckedTargets, remainingPendingTargets(targets[i:], cfg, assignedKMSKeys)...)
				break
			}
			lastTarget = target.project + "." + target.dataset
			targetCfg := cfg
			targetCfg.Project = target.project
			targetCfg.Dataset = target.dataset
			targetCfg.RoutedDestinations = nil
			if t, ok := target.firstTable[SignalTraces]; ok {
				targetCfg.TracesTable = t
			}
			if t, ok := target.firstTable[SignalLogs]; ok {
				targetCfg.LogsTable = t
			}
			if t, ok := target.firstTable[SignalMetrics]; ok {
				targetCfg.MetricsTable = t
			}

			v := &validator{
				cfg:                targetCfg,
				client:             clients[target.project],
				location:           strings.TrimSpace(cfg.Location),
				tables:             target.tables,
				checks:             allChecks,
				dedupViewsOnly:     true,
				quarantineOnly:     !target.hasSignals,
				autoCreateCRMCache: crmCache,
				cmekSACache:        cmekSACache,
			}
			project := target.project
			v.jobsCreateCheck = func(callCtx context.Context) bool {
				if projectJobsChecked[project] {
					return projectJobsOK[project]
				}
				ok := v.checkJobsCreate(callCtx)
				if !v.interrupted && callCtx.Err() == nil {
					projectJobsChecked[project] = true
					projectJobsOK[project] = ok
				}
				return ok
			}

			targetIncomplete := false
			if targetNeedsRESTClient(target, cfg) && v.checkDataset(ctx) {
				fetchedCount := 0
				for _, t := range v.tables {
					if ctx.Err() != nil {
						targetIncomplete = true
						break
					}
					t.md, t.err = v.client.Dataset(v.cfg.Dataset).Table(t.id).Metadata(ctx)
					if isCtxInterrupted(ctx, t.err) {
						targetIncomplete = true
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
					if v.enabled(CategoryViews) && target.hasSignals {
						if ctx.Err() != nil {
							targetIncomplete = true
						} else {
							v.checkViews(ctx)
						}
					}
					if v.enabled(CategoryIAM) {
						for _, t := range v.tables {
							if ctx.Err() != nil {
								targetIncomplete = true
								break
							}
							v.checkTablePermissions(ctx, t)
							if v.interrupted {
								targetIncomplete = true
								break
							}
						}
					}
				}
			}
			if v.enabled(CategoryStorageWrite) {
				if ctx.Err() != nil {
					targetIncomplete = true
				} else {
					v.checkStorageWrite(ctx)
				}
			}
			if v.enabled(CategoryAutoCreate) && hasAutoCreateWork(v.cfg.AutoCreatePermissions, v.quarantineOnly, v.dedupViewsOnly) {
				if ctx.Err() != nil {
					targetIncomplete = true
				} else {
					v.checkAutoCreate(ctx)
				}
			}
			if v.enabled(CategoryCMEK) {
				if keys := assignedKMSKeys[target]; len(keys) > 0 {
					if ctx.Err() != nil {
						targetIncomplete = true
					} else {
						v.cfg.KMSKeys = keys
						v.checkCMEK(ctx)
					}
				}
			}
			if targetIncomplete || v.interrupted {
				targetChecksSkipped = true
				interruptedTarget = target.project + "." + target.dataset
				uncheckedTargets = append(uncheckedTargets, remainingPendingTargets(targets[i+1:], cfg, assignedKMSKeys)...)
				break
			}
		}
	}

	if slices.Contains(cfg.Checks, CategoryOffload) {
		if ctx.Err() != nil {
			offloadSkipped = true
		} else {
			v := &validator{cfg: cfg, checks: allChecks}
			v.checkOffload(ctx)
			if v.interrupted {
				offloadSkipped = true
			}
		}
	}

	ctxErr := ctx.Err()
	return buildReport(cfg, routedLabels, allChecks, ctxErr, interruptedTarget, uncheckedTargets, offloadSkipped, targetChecksSkipped, lastTarget), ctxErr
}
