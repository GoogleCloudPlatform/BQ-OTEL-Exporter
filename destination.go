// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	stdhttp "net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"go.uber.org/zap"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"
	htransport "google.golang.org/api/transport/http"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

// destinationAdmin is the narrow control-plane boundary used during Start.
// It deliberately excludes row writes so provisioning cannot accidentally
// become part of the data path.
type destinationAdmin interface {
	DatasetMetadata(context.Context) (*bq.DatasetMetadata, error)
	CreateDataset(context.Context, *bq.DatasetMetadata) error
	TableMetadata(context.Context, string) (*bq.TableMetadata, error)
	CreateTable(context.Context, string, *bq.TableMetadata) error
	UpdateTable(context.Context, string, bq.TableMetadataToUpdate, string) error
	RoutineMetadata(context.Context, string) (*bq.RoutineMetadata, error)
	RunDDL(context.Context, string) error
	Close() error
}

type bigQueryDestinationAdmin struct {
	client            *bq.Client
	httpBase          *stdhttp.Transport
	dataset           *bq.Dataset
	mu                sync.Mutex
	location          string
	fallbackLocation  string
	datasetMetaDenied bool
}

func (a *bigQueryDestinationAdmin) setLocation(loc string) {
	if loc == "" {
		return
	}
	a.mu.Lock()
	a.location = loc
	a.mu.Unlock()
}

func (a *bigQueryDestinationAdmin) setLocationIfEmpty(loc string) {
	if loc == "" {
		return
	}
	a.mu.Lock()
	if a.location == "" {
		a.location = loc
	}
	a.mu.Unlock()
}

func (a *bigQueryDestinationAdmin) setFallbackLocation(loc string) {
	if loc == "" {
		return
	}
	a.mu.Lock()
	a.fallbackLocation = loc
	a.mu.Unlock()
}

func (a *bigQueryDestinationAdmin) setFallbackLocationIfEmpty(loc string) {
	if loc == "" {
		return
	}
	a.mu.Lock()
	if a.fallbackLocation == "" {
		a.fallbackLocation = loc
	}
	a.mu.Unlock()
}

func setDestinationFallbackLocation(admin destinationAdmin, loc string) {
	if loc == "" {
		return
	}
	for {
		switch a := admin.(type) {
		case *bigQueryDestinationAdmin:
			a.setFallbackLocation(loc)
			return
		case *timedDestinationAdmin:
			admin = a.inner
		default:
			return
		}
	}
}

func destinationNeedsPostCreateLocationProbe(admin destinationAdmin) bool {
	for {
		switch a := admin.(type) {
		case *bigQueryDestinationAdmin:
			a.mu.Lock()
			need := a.location == "" && a.datasetMetaDenied
			a.mu.Unlock()
			return need
		case *timedDestinationAdmin:
			admin = a.inner
		default:
			return false
		}
	}
}

func destinationLocationUnresolved(admin destinationAdmin) bool {
	for {
		switch a := admin.(type) {
		case *bigQueryDestinationAdmin:
			a.mu.Lock()
			unresolved := a.location == "" && a.datasetMetaDenied && a.fallbackLocation == ""
			a.mu.Unlock()
			return unresolved
		case *timedDestinationAdmin:
			admin = a.inner
		default:
			return false
		}
	}
}

func (a *bigQueryDestinationAdmin) DatasetMetadata(ctx context.Context) (*bq.DatasetMetadata, error) {
	md, err := a.dataset.Metadata(ctx)
	a.mu.Lock()
	if md != nil && md.Location != "" {
		a.location = md.Location
	}
	switch {
	case err == nil:
		a.datasetMetaDenied = false
	case isPermissionDeniedRead(err):
		a.datasetMetaDenied = true
	}
	a.mu.Unlock()
	return md, err
}

func (a *bigQueryDestinationAdmin) CreateDataset(ctx context.Context, md *bq.DatasetMetadata) error {
	err := a.dataset.Create(ctx, md)
	if md != nil && md.Location != "" {
		switch {
		case err == nil:
			a.setLocationIfEmpty(md.Location)
		case isAlreadyExists(err):
			// A concurrent creator may have provisioned the dataset in a
			// different location; keep location unset so RunDDL can still
			// read authoritative metadata when datasets.get is allowed, and
			// fall back to md.Location only if metadata remains unavailable.
			a.setFallbackLocationIfEmpty(md.Location)
		}
	}
	return err
}

func (a *bigQueryDestinationAdmin) TableMetadata(ctx context.Context, id string) (*bq.TableMetadata, error) {
	md, err := a.dataset.Table(id).Metadata(ctx)
	if err == nil && md != nil && md.Location != "" {
		a.setLocation(md.Location)
	}
	return md, err
}

func (a *bigQueryDestinationAdmin) CreateTable(ctx context.Context, id string, md *bq.TableMetadata) error {
	return a.dataset.Table(id).Create(ctx, md)
}

func (a *bigQueryDestinationAdmin) UpdateTable(
	ctx context.Context, id string, md bq.TableMetadataToUpdate, etag string,
) error {
	_, err := a.dataset.Table(id).Update(ctx, md, etag)
	return err
}

func (a *bigQueryDestinationAdmin) RoutineMetadata(ctx context.Context, id string) (*bq.RoutineMetadata, error) {
	return a.dataset.Routine(id).Metadata(ctx)
}

func (a *bigQueryDestinationAdmin) RunDDL(ctx context.Context, sql string) error {
	a.mu.Lock()
	loc := a.location
	denied := a.datasetMetaDenied
	fallback := a.fallbackLocation
	a.mu.Unlock()
	if loc == "" && !denied {
		if md, err := a.dataset.Metadata(ctx); err == nil && md != nil && md.Location != "" {
			loc = md.Location
			a.mu.Lock()
			a.location = loc
			a.datasetMetaDenied = false
			a.mu.Unlock()
		} else if isPermissionDeniedRead(err) {
			a.mu.Lock()
			a.datasetMetaDenied = true
			a.mu.Unlock()
		}
	}
	if loc == "" {
		loc = fallback
	}
	q := a.client.Query(sql)
	q.Labels = clientinfo.JobLabels(clientinfo.JobLabelDDL)
	if loc != "" {
		q.Location = loc
	}
	job, err := q.Run(ctx)
	if err != nil {
		return err
	}
	st, err := job.Wait(ctx)
	if err != nil {
		return err
	}
	return st.Err()
}

func (a *bigQueryDestinationAdmin) Close() error {
	err := a.client.Close()
	// The API client's auth middleware does not forward pool cleanup.
	a.httpBase.CloseIdleConnections()
	return err
}

// timedDestinationAdmin bounds each individual BigQuery metadata or DDL RPC
// with the configured timeout while still honoring cancellation of the parent
// Start context. That prevents a cold-start provisioning sequence (dataset,
// signal table, dedup view, companion views, companion TVFs, quarantine table,
// search index) from exhausting a single shared 5s deadline across 14+
// sequential calls.
type timedDestinationAdmin struct {
	inner   destinationAdmin
	timeout time.Duration
}

func withPerCallTimeout(admin destinationAdmin, timeout time.Duration) destinationAdmin {
	if timeout <= 0 {
		return admin
	}
	return &timedDestinationAdmin{inner: admin, timeout: timeout}
}

func (a *timedDestinationAdmin) DatasetMetadata(ctx context.Context) (*bq.DatasetMetadata, error) {
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	return a.inner.DatasetMetadata(callCtx)
}

func (a *timedDestinationAdmin) CreateDataset(ctx context.Context, md *bq.DatasetMetadata) error {
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	return a.inner.CreateDataset(callCtx, md)
}

func (a *timedDestinationAdmin) TableMetadata(ctx context.Context, id string) (*bq.TableMetadata, error) {
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	return a.inner.TableMetadata(callCtx, id)
}

func (a *timedDestinationAdmin) CreateTable(ctx context.Context, id string, md *bq.TableMetadata) error {
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	return a.inner.CreateTable(callCtx, id, md)
}

func (a *timedDestinationAdmin) UpdateTable(
	ctx context.Context, id string, md bq.TableMetadataToUpdate, etag string,
) error {
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	return a.inner.UpdateTable(callCtx, id, md, etag)
}

func (a *timedDestinationAdmin) RoutineMetadata(ctx context.Context, id string) (*bq.RoutineMetadata, error) {
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	return a.inner.RoutineMetadata(callCtx, id)
}

func (a *timedDestinationAdmin) RunDDL(ctx context.Context, sql string) error {
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	return a.inner.RunDDL(callCtx, sql)
}

func (a *timedDestinationAdmin) Close() error {
	return a.inner.Close()
}

const (
	impersonationResponseHeaderTimeout = googlehttp.ImpersonationResponseHeaderTimeout
	// impersonationClientTimeout bounds end-to-end IAM Credentials calls and
	// any nested source-token minting (including executable-sourced
	// external_account ADC; see googlehttp.ImpersonationClientTimeout).
	impersonationClientTimeout = googlehttp.ImpersonationClientTimeout
)

var newBigQueryHTTPClient = func(
	ctx context.Context, opts ...option.ClientOption,
) (*stdhttp.Client, *stdhttp.Transport, error) {
	defaultTransport, ok := stdhttp.DefaultTransport.(*stdhttp.Transport)
	if !ok {
		return nil, nil, errors.New("default HTTP transport is not configurable")
	}
	base := defaultTransport.Clone()
	googlehttp.EnsureTransportTLS12Floor(base)
	if err := googlehttp.ConfigureAPICertificate(base, opts); err != nil {
		base.CloseIdleConnections()
		return nil, nil, err
	}
	googlehttp.ApplyTLSConfig(base, opts)
	authenticated, err := htransport.NewTransport(ctx, base, googlehttp.TransportOptionsWithExplicitClientCert(opts)...)
	if err != nil {
		base.CloseIdleConnections()
		return nil, nil, err
	}
	return &stdhttp.Client{
		Transport: authenticated,
		// Refuse redirects so authTransport never re-sends bearer tokens to a
		// redirect target (matching cloud.google.com/go/auth DisableRedirects).
		CheckRedirect: func(*stdhttp.Request, []*stdhttp.Request) error { return stdhttp.ErrUseLastResponse },
	}, base, nil
}

func newImpersonationHTTPClient(
	ctx context.Context, opts ...option.ClientOption,
) (*stdhttp.Client, *stdhttp.Transport, error) {
	return newImpersonationHTTPClientWithTimeouts(
		ctx,
		impersonationResponseHeaderTimeout,
		impersonationClientTimeout,
		opts...,
	)
}

func newImpersonationHTTPClientWithTimeouts(
	ctx context.Context,
	responseHeaderTimeout time.Duration,
	clientTimeout time.Duration,
	opts ...option.ClientOption,
) (*stdhttp.Client, *stdhttp.Transport, error) {
	if responseHeaderTimeout <= 0 {
		responseHeaderTimeout = impersonationResponseHeaderTimeout
	}
	if clientTimeout <= 0 {
		clientTimeout = impersonationClientTimeout
	}
	client, base, err := newBigQueryHTTPClient(ctx, opts...)
	if err != nil {
		return nil, nil, err
	}
	if base != nil {
		googlehttp.EnsureTransportTLS12Floor(base)
		if base.ResponseHeaderTimeout <= 0 {
			base.ResponseHeaderTimeout = responseHeaderTimeout
		}
	}
	if client != nil {
		if client.Timeout <= 0 {
			client.Timeout = clientTimeout
		}
		if client.CheckRedirect == nil {
			client.CheckRedirect = func(*stdhttp.Request, []*stdhttp.Request) error { return stdhttp.ErrUseLastResponse }
		}
	}
	return client, base, nil
}

const maxTableCreateLocationCaptureBytes = 4 << 20

type tableCreateLocationTransport struct {
	base       stdhttp.RoundTripper
	tablesPath string
	onLocation func(string)
}

type prefixReadCloser struct {
	r io.Reader
	c io.Closer
}

func (p *prefixReadCloser) Read(b []byte) (int, error) { return p.r.Read(b) }
func (p *prefixReadCloser) Close() error               { return p.c.Close() }

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func (t *tableCreateLocationTransport) RoundTrip(req *stdhttp.Request) (*stdhttp.Response, error) {
	base := t.base
	if base == nil {
		base = stdhttp.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil || req == nil || req.URL == nil {
		return resp, err
	}
	if req.Method != stdhttp.MethodPost ||
		resp.StatusCode < stdhttp.StatusOK || resp.StatusCode >= stdhttp.StatusMultipleChoices ||
		!strings.HasSuffix(req.URL.Path, t.tablesPath) {
		return resp, nil
	}
	origBody := resp.Body
	buf, readErr := io.ReadAll(io.LimitReader(origBody, maxTableCreateLocationCaptureBytes+1))
	switch {
	case readErr != nil:
		resp.Body = &prefixReadCloser{
			r: io.MultiReader(bytes.NewReader(buf), errReader{err: readErr}),
			c: origBody,
		}
		return resp, nil
	case len(buf) > maxTableCreateLocationCaptureBytes:
		resp.Body = &prefixReadCloser{
			r: io.MultiReader(bytes.NewReader(buf), origBody),
			c: origBody,
		}
		return resp, nil
	}
	_ = origBody.Close()
	resp.Body = io.NopCloser(bytes.NewReader(buf))
	var payload struct {
		Location string `json:"location"`
	}
	if json.Unmarshal(buf, &payload) == nil {
		if loc := strings.TrimSpace(payload.Location); loc != "" && t.onLocation != nil {
			t.onLocation(loc)
		}
	}
	return resp, nil
}

var newDestinationAdmin = func(
	ctx context.Context, project, dataset string, opts ...option.ClientOption,
) (destinationAdmin, error) {
	httpClient, httpBase, err := newBigQueryHTTPClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	admin := &bigQueryDestinationAdmin{httpBase: httpBase}
	httpClient.Transport = &tableCreateLocationTransport{
		base:       httpClient.Transport,
		tablesPath: "/projects/" + project + "/datasets/" + dataset + "/tables",
		onLocation: admin.setLocation,
	}
	bqOpts := []option.ClientOption{option.WithHTTPClient(httpClient)}
	hasEndpoint := false
	for _, opt := range opts {
		if rt := reflect.TypeOf(opt); rt != nil {
			switch rt.Name() {
			case "withEndpoint":
				if rv := reflect.ValueOf(opt); rv.Kind() == reflect.String && rv.String() != "" {
					hasEndpoint = true
				}
				bqOpts = append(bqOpts, opt)
			case "withUniverseDomain":
				bqOpts = append(bqOpts, opt)
			}
		}
	}
	if certSrc := googlehttp.ExplicitClientCertSource(opts); certSrc != nil {
		if !hasEndpoint {
			universe := googlehttp.ConfiguredUniverseDomain(opts)
			if universe == "" {
				universe = "googleapis.com"
			}
			defaultEndpoint := "https://bigquery." + universe + "/bigquery/v2/"
			if universe == "googleapis.com" && googlehttp.IsMTLSAlwaysMode() {
				defaultEndpoint = "https://bigquery.mtls.googleapis.com/bigquery/v2/"
			}
			bqOpts = append(bqOpts, option.WithEndpoint(defaultEndpoint))
		}
		bqOpts = append(bqOpts, option.WithClientCertSource(certSrc), internaloption.SkipDialSettingsValidation())
	}
	client, err := bq.NewClient(ctx, project, bqOpts...)
	if err != nil {
		httpBase.CloseIdleConnections()
		return nil, err
	}
	admin.client = client
	admin.dataset = client.Dataset(dataset)
	return admin, nil
}

// prepareDestination checks, and where enabled creates, everything this
// exporter writes to: the dataset, the signal table and its views, and the
// quarantine table when quarantine is enabled.
func (e *signalExporter) prepareDestination(ctx context.Context, admin destinationAdmin) error {
	if err := e.prepareSignalDestination(ctx, admin); err != nil {
		return err
	}
	if !e.cfg.Quarantine.Enabled {
		return nil
	}
	return e.prepareQuarantineTable(ctx, admin)
}

func (e *signalExporter) effectiveKMSKeyName(override string) string {
	if override != "" {
		return override
	}
	return e.cfg.KMSKeyName
}

func (e *signalExporter) effectiveLabels(override map[string]string) map[string]string {
	return mergeLabels(e.cfg.Labels, override)
}

func mergeLabels(base, override map[string]string) map[string]string {
	if len(base) == 0 && len(override) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(override))
	maps.Copy(out, base)
	maps.Copy(out, override)
	return out
}

func mustParseDurationOrZero(raw string) time.Duration {
	if raw == "" {
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0
	}
	return d
}

func (e *signalExporter) destinationOptions() schema.DestinationOptions {
	sig, _, ok := schema.ClassifyTableSchema(e.schema)
	if !ok {
		return schema.DestinationOptions{}
	}
	switch sig {
	case schema.SignalSpans:
		return schema.DestinationOptions{
			PartitionExpirationDays: e.cfg.Traces.PartitionExpirationDays,
			PartitionGranularity:    bq.TimePartitioningType(e.cfg.Traces.PartitionGranularity),
			Clustering:              e.cfg.Traces.Clustering,
			RequirePartitionFilter:  e.cfg.Traces.RequirePartitionFilter,
			KMSKeyName:              e.effectiveKMSKeyName(e.cfg.Traces.KMSKeyName),
			Labels:                  e.effectiveLabels(e.cfg.Traces.Labels),
			MaxStaleness:            mustParseDurationOrZero(e.cfg.Traces.MaxStaleness),
		}
	case schema.SignalLogs:
		return schema.DestinationOptions{
			PartitionExpirationDays: e.cfg.Logs.PartitionExpirationDays,
			PartitionGranularity:    bq.TimePartitioningType(e.cfg.Logs.PartitionGranularity),
			Clustering:              e.cfg.Logs.Clustering,
			RequirePartitionFilter:  e.cfg.Logs.RequirePartitionFilter,
			KMSKeyName:              e.effectiveKMSKeyName(e.cfg.Logs.KMSKeyName),
			Labels:                  e.effectiveLabels(e.cfg.Logs.Labels),
			MaxStaleness:            mustParseDurationOrZero(e.cfg.Logs.MaxStaleness),
		}
	case schema.SignalMetrics:
		return schema.DestinationOptions{
			PartitionExpirationDays: e.cfg.Metrics.PartitionExpirationDays,
			PartitionGranularity:    bq.TimePartitioningType(e.cfg.Metrics.PartitionGranularity),
			Clustering:              e.cfg.Metrics.Clustering,
			RequirePartitionFilter:  e.cfg.Metrics.RequirePartitionFilter,
			KMSKeyName:              e.effectiveKMSKeyName(e.cfg.Metrics.KMSKeyName),
			Labels:                  e.effectiveLabels(e.cfg.Metrics.Labels),
			MaxStaleness:            mustParseDurationOrZero(e.cfg.Metrics.MaxStaleness),
		}
	default:
		return schema.DestinationOptions{}
	}
}

func (e *signalExporter) destinationMetadata() (*bq.TableMetadata, string, error) {
	return schema.DestinationMetadataWithOptions(
		e.schema, e.cfg.Project, e.cfg.Dataset, e.table, e.destinationOptions())
}

func (e *signalExporter) prepareSignalDestination(ctx context.Context, admin destinationAdmin) error {
	_, _, err := e.prepareSignalDestinationWithOutcome(ctx, admin, false)
	return err
}

// isPermissionDeniedRead reports whether a metadata read error is specifically
// a BigQuery non-quota authorization denial suitable for write-only deferral
// rather than a credential/token-minting HTTP 403 or a transient outage (503,
// 500, 429, 408, timeouts, network errors).
func isPermissionDeniedRead(err error) bool {
	if err == nil {
		return false
	}
	branches := bqi.SplitJoinedErrors(err)
	if len(branches) == 0 {
		return false
	}
	for _, branch := range branches {
		if isSingleAuthTokenCarrierError(branch) {
			return false
		}
		perm, label := classifySingleDestinationPrepareError(branch)
		if !perm || label != bqi.LabelPermission {
			return false
		}
	}
	return true
}

// prepareSignalDestinationWithOutcome validates (and where enabled reconciles)
// the destination dataset and signal table. validated is true when the target
// table metadata was read and verified or created; deferred is true when an
// unreadable table metadata probe defers validation to the real Storage Write
// append (either because auto_create.tables is disabled, or because
// auto_create.tables hit 409 AlreadyExists and the follow-up metadata read
// remained unreadable). When strictMetadataErrors is
// true (routed on-demand delivery), only non-quota permission-denied metadata
// reads defer so transient outages propagate to the routed retry path before
// dependent DDL or readiness caching; when false (static startup), non-context
// metadata read failures warn and defer to the real append.
func (e *signalExporter) prepareSignalDestinationWithOutcome(
	ctx context.Context, admin destinationAdmin, strictMetadataErrors bool,
) (validated, deferred bool, err error) {
	dsDeferred, err := e.ensureDatasetWithOutcome(ctx, admin, strictMetadataErrors)
	if err != nil {
		return false, false, err
	}

	tableMD, tableErr := admin.TableMetadata(ctx, e.table)
	if tableErr != nil && isContextError(tableErr) {
		return false, false, fmt.Errorf("reading destination table metadata for %s: %w", e.tableID(), tableErr)
	}
	createTable := false
	initialProbeUnreadable := false
	switch {
	case tableErr == nil:
		if e.cfg.AutoCreate.Tables {
			reconciled, err := e.reconcileTableSchema(ctx, admin, e.table, tableMD, e.schema, "destination table "+e.tableID())
			if err != nil {
				return false, false, err
			}
			tableMD = reconciled
		}
		if err := e.validateTableMetadata(tableMD); err != nil {
			return false, false, err
		}
	case isNotFound(tableErr):
		if !e.cfg.AutoCreate.Tables {
			return false, false, wrapPermanentPrepareError(bqi.LabelInvalidStream, fmt.Errorf(
				"destination table %s does not exist; create it or enable auto_create.tables",
				e.tableID()))
		}
		createTable = true
	case !strictMetadataErrors || isPermissionDeniedRead(tableErr):
		if !e.cfg.AutoCreate.Tables {
			e.logger.Warn("table metadata is unreadable; deferring authorization to the real append",
				zap.String("destination", e.tableID()), zap.Error(tableErr))
			return false, true, nil
		}
		e.logger.Warn("table metadata is unreadable; attempting idempotent creation because auto_create.tables is enabled",
			zap.String("destination", e.tableID()), zap.Error(tableErr))
		createTable = true
		initialProbeUnreadable = true
	default:
		return false, false, fmt.Errorf("reading destination table metadata for %s: %w", e.tableID(), tableErr)
	}

	if !e.cfg.AutoCreate.Tables {
		return true, false, nil
	}

	createMD, viewQuery, err := e.destinationMetadata()
	if err != nil {
		return false, false, fmt.Errorf("deriving destination metadata: %w", err)
	}
	effectiveTableMD := tableMD
	tableDeferred := false
	createdTable := false
	if createTable {
		createdMD, deferredRead, err := e.createDestinationTable(
			ctx, admin, createMD, initialProbeUnreadable, strictMetadataErrors)
		if err != nil {
			if dsDeferred && isNotFound(err) {
				// Dataset existence was unresolved (403 on DatasetMetadata), so
				// a 404 on child table creation must not be treated as a
				// permanent cacheable failure.
				return false, false, wrapTransientPrepareError(bqi.LabelUnavailable, err)
			}
			return false, false, err
		}
		effectiveTableMD = createdMD
		tableDeferred = deferredRead
		createdTable = !deferredRead
	}
	dedupProbe, err := e.createDedupView(ctx, admin, viewQuery)
	if err != nil {
		if (dsDeferred || createdTable) && isNotFound(err) {
			return false, false, wrapTransientPrepareError(bqi.LabelUnavailable, err)
		}
		return false, false, err
	}
	if e.cfg.AutoCreate.SearchIndexes {
		if err := e.createSearchIndex(ctx, admin); err != nil {
			switch {
			case isNotFound(err) && tableDeferred && destinationLocationUnresolved(admin):
				if e.logger != nil {
					e.logger.Warn(
						"skipping search index creation because dataset location is unreadable under write-only permissions and DDL job returned not found; configure location or grant bigquery.datasets.get or bigquery.tables.get",
						zap.String("destination", e.tableID()),
						zap.Error(err),
					)
				}
			case isNotFound(err) && (dsDeferred || createdTable):
				return false, false, wrapTransientPrepareError(bqi.LabelUnavailable, err)
			default:
				return false, false, err
			}
		}
	}
	knownViews := map[string]viewProbe{
		e.table + "_dedup": dedupProbe,
	}
	if e.cfg.AutoCreate.CompanionViews {
		if err := e.createCompanionViews(ctx, admin, effectiveTableMD, knownViews); err != nil {
			if (dsDeferred || createdTable) && isNotFound(err) {
				return false, false, wrapTransientPrepareError(bqi.LabelUnavailable, err)
			}
			return false, false, err
		}
	}
	if e.cfg.AutoCreate.CompanionTVFs {
		if err := e.createCompanionTVFs(ctx, admin, knownViews); err != nil {
			switch {
			case isNotFound(err) && tableDeferred && destinationLocationUnresolved(admin):
				if e.logger != nil {
					e.logger.Warn(
						"skipping companion TVF creation because dataset location is unreadable under write-only permissions and DDL job returned not found; configure location or grant bigquery.datasets.get or bigquery.tables.get",
						zap.String("destination", e.cfg.Project+"."+e.cfg.Dataset),
						zap.Error(err),
					)
				}
			case isNotFound(err) && (dsDeferred || createdTable):
				return false, false, wrapTransientPrepareError(bqi.LabelUnavailable, err)
			default:
				return false, false, err
			}
		}
	}
	if tableDeferred {
		return false, true, nil
	}
	return true, false, nil
}

func (e *signalExporter) reconcileTableSchema(
	ctx context.Context,
	admin destinationAdmin,
	table string,
	md *bq.TableMetadata,
	want *storagepb.TableSchema,
	subject string,
) (*bq.TableMetadata, error) {
	return e.reconcileTableSchemaForContract(ctx, admin, table, md, want, schema.ContractForSchema(want), subject)
}

func (e *signalExporter) reconcileTableSchemaForContract(
	ctx context.Context,
	admin destinationAdmin,
	table string,
	md *bq.TableMetadata,
	want *storagepb.TableSchema,
	contract schema.Contract,
	subject string,
) (*bq.TableMetadata, error) {
	if md == nil {
		return nil, nil
	}
	for attempt := range 2 {
		if _, labelErr := schema.ValidateTableLabels(contract, md, subject); labelErr != nil {
			return nil, wrapPermanentPrepareError(bqi.LabelSchemaMismatch, labelErr)
		}
		if have, err := schema.FromBigQuery(md.Schema); err == nil {
			if col, legacy := schema.FirstV0Alpha2Column(have); legacy {
				e.logger.Warn("additive schema reconciliation skipped for older v0alpha2 table shape",
					zap.String("table", table), zap.String("legacy_column", col))
				return md, nil
			}
		}
		merged, schemaChanged, err := schema.ReconcileAdditiveSchema(md.Schema, want)
		if err != nil {
			e.logger.Warn("additive schema reconciliation skipped due to incompatible existing schema",
				zap.String("table", table), zap.Error(err))
			return md, nil
		}
		promotedLabels, labelsChanged := schema.PromoteSchemaLabelsUpdate(md.Labels, contract)
		if !schemaChanged && !labelsChanged {
			return md, nil
		}
		targetSchema := md.Schema
		if schemaChanged {
			targetSchema = merged
		}
		haveTarget, err := schema.FromBigQuery(targetSchema)
		if err != nil {
			e.logger.Warn("additive schema reconciliation skipped due to incompatible existing schema",
				zap.String("table", table), zap.Error(err))
			return md, nil
		}
		if diffs := schema.CompatibilityDifferences(want, haveTarget); len(diffs) > 0 {
			e.logger.Warn("additive schema reconciliation skipped due to incompatible existing schema",
				zap.String("table", table), zap.Strings("differences", diffs))
			return md, nil
		}
		var update bq.TableMetadataToUpdate
		if schemaChanged {
			update.Schema = merged
		}
		if labelsChanged {
			for k, v := range promotedLabels {
				if md.Labels[k] != v {
					update.SetLabel(k, v)
				}
			}
		}
		err = admin.UpdateTable(ctx, table, update, md.ETag)
		if err == nil {
			updated := *md
			if schemaChanged {
				updated.Schema = merged
			}
			if labelsChanged {
				updated.Labels = promotedLabels
			}
			return &updated, nil
		}
		if attempt == 0 && isPreconditionFailed(err) {
			freshMD, readErr := admin.TableMetadata(ctx, table)
			if readErr != nil {
				return nil, fmt.Errorf("re-reading %s metadata after ETag precondition failure: %w", subject, readErr)
			}
			if freshMD == nil {
				return nil, fmt.Errorf("re-reading %s metadata after ETag precondition failure returned nil metadata", subject)
			}
			md = freshMD
			continue
		}
		return nil, fmt.Errorf("updating %s schema: %w", subject, err)
	}
	return md, nil
}

func (e *signalExporter) createSearchIndex(ctx context.Context, admin destinationAdmin) error {
	sig, _, ok := schema.ClassifyTableSchema(e.schema)
	if !ok {
		return nil
	}
	var siCfg schema.SearchIndexConfig
	switch sig {
	case schema.SignalSpans:
		siCfg = e.cfg.Traces.SearchIndex.toSchema()
	case schema.SignalLogs:
		siCfg = e.cfg.Logs.SearchIndex.toSchema()
	case schema.SignalMetrics:
		siCfg = e.cfg.Metrics.SearchIndex.toSchema()
	default:
		return nil
	}
	ddl, err := schema.BuildSearchIndexDDL(e.schema, e.cfg.Project, e.cfg.Dataset, e.table, siCfg)
	if err != nil {
		return fmt.Errorf("building search index DDL for %s: %w", e.tableID(), err)
	}
	if err := admin.RunDDL(ctx, ddl); err != nil {
		if isSearchIndexAlreadyExists(err) {
			if e.logger != nil {
				e.logger.Warn(
					"destination table already has a search index; leaving existing index untouched (create-only policy, BigQuery limit 1 index per table)",
					zap.String("destination", e.tableID()),
					zap.Error(err),
				)
			}
			return nil
		}
		return fmt.Errorf("creating search index on %s: %w", e.tableID(), err)
	}
	return nil
}

func (e *signalExporter) ensureDataset(ctx context.Context, admin destinationAdmin) error {
	_, err := e.ensureDatasetWithOutcome(ctx, admin, false)
	return err
}

func (e *signalExporter) ensureDatasetWithOutcome(ctx context.Context, admin destinationAdmin, strictMetadataErrors bool) (deferred bool, err error) {
	_, datasetErr := admin.DatasetMetadata(ctx)
	if datasetErr != nil && isContextError(datasetErr) {
		return false, fmt.Errorf("reading destination dataset metadata for %s.%s: %w",
			e.cfg.Project, e.cfg.Dataset, datasetErr)
	}
	switch {
	case datasetErr == nil:
		return false, nil
	case isNotFound(datasetErr):
		if !e.cfg.AutoCreate.Dataset {
			return false, wrapPermanentPrepareError(bqi.LabelInvalidStream, fmt.Errorf(
				"destination dataset %s.%s does not exist; create it or enable auto_create.dataset",
				e.cfg.Project, e.cfg.Dataset))
		}
		dsMD := &bq.DatasetMetadata{Location: e.cfg.Location}
		if e.cfg.KMSKeyName != "" {
			dsMD.DefaultEncryptionConfig = &bq.EncryptionConfig{KMSKeyName: e.cfg.KMSKeyName}
		}
		if len(e.cfg.Labels) > 0 {
			dsMD.Labels = maps.Clone(e.cfg.Labels)
		}
		if err := admin.CreateDataset(ctx, dsMD); err != nil {
			if !isAlreadyExists(err) {
				return false, fmt.Errorf("creating destination dataset %s.%s: %w", e.cfg.Project, e.cfg.Dataset, err)
			}
			return false, nil
		}
		e.createdDataset.Store(true)
		return false, nil
	case !strictMetadataErrors || isPermissionDeniedRead(datasetErr):
		e.logger.Warn("dataset metadata is unreadable; deferring authorization to the real append",
			zap.String("dataset", e.cfg.Project+"."+e.cfg.Dataset), zap.Error(datasetErr))
		return true, nil
	default:
		return false, fmt.Errorf("reading destination dataset metadata for %s.%s: %w",
			e.cfg.Project, e.cfg.Dataset, datasetErr)
	}
}

func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (e *signalExporter) createDestinationTable(
	ctx context.Context,
	admin destinationAdmin,
	md *bq.TableMetadata,
	initialProbeUnreadable bool,
	strictMetadataErrors bool,
) (*bq.TableMetadata, bool, error) {
	if err := admin.CreateTable(ctx, e.table, md); err != nil {
		if !isAlreadyExists(err) {
			return nil, false, fmt.Errorf("creating destination table %s: %w", e.tableID(), err)
		}
		winner, metadataErr := admin.TableMetadata(ctx, e.table)
		if metadataErr != nil {
			if !isContextError(metadataErr) && !isNotFound(metadataErr) && initialProbeUnreadable &&
				(!strictMetadataErrors || isPermissionDeniedRead(metadataErr)) {
				if e.logger != nil {
					e.logger.Warn(
						"destination table already exists and metadata remains unreadable; deferring schema and authorization validation to the real append",
						zap.String("destination", e.tableID()),
						zap.Error(metadataErr),
					)
				}
				return nil, true, nil
			}
			reReadErr := fmt.Errorf(
				"validating concurrently created destination table %s: %w", e.tableID(), metadataErr)
			if isNotFound(metadataErr) {
				return nil, false, wrapTransientPrepareError(bqi.LabelUnavailable, reReadErr)
			}
			return nil, false, reReadErr
		}
		if err := e.validateTableMetadata(winner); err != nil {
			return nil, false, err
		}
		return winner, false, nil
	}
	if (e.cfg.AutoCreate.SearchIndexes || e.cfg.AutoCreate.CompanionTVFs) &&
		!initialProbeUnreadable &&
		destinationNeedsPostCreateLocationProbe(admin) {
		if created, metaErr := admin.TableMetadata(ctx, e.table); metaErr == nil && created != nil {
			if created.Location != "" && md != nil && md.Location == "" {
				updated := *md
				updated.Location = created.Location
				return &updated, false, nil
			}
		} else if isContextError(metaErr) {
			return nil, false, fmt.Errorf(
				"reading newly created destination table metadata for %s: %w", e.tableID(), metaErr)
		}
	}
	return md, false, nil
}

// viewAvailability summarizes what startup observed about a view so later
// provisioning steps (such as companion TVF creation) can skip redundant
// metadata probes and handle unreadable or preserved prerequisites safely.
type viewAvailability uint8

const (
	viewUnknown viewAvailability = iota
	viewReady
	viewMissing
	viewUnreadable
	viewPreserved
)

// viewProbe records a view's observed availability along with any non-fatal
// read error returned while probing it.
type viewProbe struct {
	status viewAvailability
	err    error
}

const (
	companionTVFMaxAttempts   = 3
	companionTVFRetryBaseWait = 100 * time.Millisecond
)

// ensureView creates the view id, or reconciles an existing one to the wanted
// definition in md, so a collector upgraded to a release with newer view SQL
// replaces the stale definition on its next start. kind names the view in
// errors, as in "creating deduplication view".
//
// Only the query is reconciled; labels and every other property of an
// existing view are left alone, and an existing view that has the wanted query
// is not touched. Reconciliation is best effort: a view that cannot be read, is
// not a view, or cannot be updated (for lack of permission, or because its
// query no longer validates) is kept as it is with a warning, and ensureView
// reports its viewProbe status (viewUnreadable on read failure, viewPreserved
// on non-view or update failure, or viewReady when created/current), because a
// view is a convenience and must not block export. A context error always fails,
// like every other metadata call, and so does any error from creating a view
// that does not yet exist.
func (e *signalExporter) ensureView(
	ctx context.Context, admin destinationAdmin, kind, id string, md *bq.TableMetadata,
) (viewProbe, error) {
	name := e.cfg.Project + "." + e.cfg.Dataset + "." + id
	createErr := admin.CreateTable(ctx, id, md)
	if createErr == nil {
		return viewProbe{status: viewReady}, nil
	}
	if !isAlreadyExists(createErr) {
		return viewProbe{}, fmt.Errorf("creating %s %s: %w", kind, name, createErr)
	}

	// The view exists. A concurrent collector may reconcile it at the same
	// moment, in which case the first update fails its ETag precondition and
	// the retry finds the definition already current.
	for attempt := range 2 {
		existing, readErr := admin.TableMetadata(ctx, id)
		switch {
		case readErr != nil && isContextError(readErr):
			return viewProbe{}, fmt.Errorf("reading existing %s %s: %w", kind, name, readErr)
		case readErr != nil:
			e.logger.Warn("existing view is unreadable; leaving it as it is",
				zap.String("view", name), zap.Error(readErr))
			return viewProbe{status: viewUnreadable, err: readErr}, nil
		case existing == nil || existing.ViewQuery == "":
			e.logger.Warn("existing object is not a view; leaving it as it is",
				zap.String("view", name))
			return viewProbe{status: viewPreserved}, nil
		case !existing.UseLegacySQL && sameViewQuery(existing.ViewQuery, md.ViewQuery):
			return viewProbe{status: viewReady}, nil
		}

		updateErr := admin.UpdateTable(ctx, id, bq.TableMetadataToUpdate{
			ViewQuery:    md.ViewQuery,
			UseLegacySQL: false,
		}, existing.ETag)
		switch {
		case updateErr == nil:
			e.logger.Info("replaced the stale view definition with this release's",
				zap.String("view", name))
			return viewProbe{status: viewReady}, nil
		case isContextError(updateErr):
			return viewProbe{}, fmt.Errorf("updating existing %s %s: %w", kind, name, updateErr)
		case attempt == 0 && isPreconditionFailed(updateErr):
			continue
		default:
			e.logger.Warn("view definition differs from this release's but could not be updated; leaving it as it is",
				zap.String("view", name), zap.Error(updateErr))
			return viewProbe{status: viewPreserved}, nil
		}
	}
	return viewProbe{status: viewPreserved}, nil
}

// sameViewQuery reports whether two view queries differ at most in whitespace.
func sameViewQuery(a, b string) bool {
	return strings.Join(strings.Fields(a), " ") == strings.Join(strings.Fields(b), " ")
}

// createDedupView creates the deduplication view of the active signal, or
// reconciles an existing one to the current definition. See ensureView.
func (e *signalExporter) createDedupView(
	ctx context.Context, admin destinationAdmin, query string,
) (viewProbe, error) {
	md := &bq.TableMetadata{ViewQuery: query, UseLegacySQL: false}
	if labels := e.destinationOptions().Labels; len(labels) > 0 {
		md.Labels = maps.Clone(labels)
	}
	return e.ensureView(ctx, admin, "deduplication view", e.table+"_dedup", md)
}

// createCompanionViews creates the optional companion views of the active
// signal when enabled. Like the dedup view, an existing companion view is
// reconciled to the current definition rather than left stale: when its query
// differs it is updated, and when it already matches nothing is written. See
// ensureView for how a view that cannot be read or updated is handled. With
// this option on, the exporter therefore owns these fixed-name views, and a
// customized definition under one of their names is replaced.
//
// v_gen_ai_logs joins the log and span dedup views, and
// v_gen_ai_metric_exemplars joins v_gen_ai_metrics with the span dedup view.
// Their inputs belong to separate signal exporters, so whichever exporter
// starts second creates the cross-signal view once the peer signal's dedup view
// exists. When a peer dedup view does not exist yet (or in a single-signal
// deployment), the cross-signal view is skipped with a notice rather than
// failing startup, and a later start creates it. An unreadable peer dedup view
// is skipped with a warning because companion views are a convenience and must
// not block export.
//
// The cross-signal views join spans on a window that depends on each row, and
// v_gen_ai_agent_trajectory joins each span to its parent and child spans on
// such a window, so BigQuery cannot use it to skip span partitions and rejects
// every query over these views when the spans table requires a partition
// filter. Unless auto_create.allow_unprunable_views is set, these three views
// are therefore skipped with a warning when the spans table in effect requires
// one or its metadata is unreadable: for the traces exporter the existing
// table, the table it created, or the winner of a concurrent creation (and
// skipped when post-409 metadata remains unreadable); for the logs and metrics
// exporters the table's metadata, or traces.require_partition_filter while the
// table does not exist yet. The other companion views are created either way,
// and this never fails startup.
func (e *signalExporter) createCompanionViews(
	ctx context.Context, admin destinationAdmin, effectiveTableMD *bq.TableMetadata, known map[string]viewProbe,
) error {
	sig, contract, ok := schema.ClassifyTableSchema(e.schema)
	if !ok {
		return nil
	}
	if sig == schema.SignalMetrics {
		views := schema.MetricsCompanionViewsMetadataForContract(contract, e.cfg.Project, e.cfg.Dataset, e.table)
		order := slices.Sorted(maps.Keys(views))
		preserved, err := e.ensureCompanionViews(ctx, admin,
			order, views, e.destinationOptions().Labels, false, known)
		if err != nil {
			return err
		}
		ok, err := e.probePeerDedupView(ctx, admin, "span", e.cfg.Traces.Table, schema.GenAIMetricExemplarsViewName, known)
		if err != nil || !ok {
			return err
		}
		ok, err = e.peerSpanTableAllowsCrossSignalView(ctx, admin, e.cfg.Traces.Table, schema.GenAIMetricExemplarsViewName)
		if err != nil || !ok {
			return err
		}
		exemplarViews := map[string]*bq.TableMetadata{
			schema.GenAIMetricExemplarsViewName: schema.MetricExemplarsCompanionViewMetadataForContract(
				contract, e.cfg.Project, e.cfg.Dataset, e.cfg.Traces.Table),
		}
		_, err = e.ensureCompanionViews(ctx, admin,
			[]string{schema.GenAIMetricExemplarsViewName}, exemplarViews, e.destinationOptions().Labels, preserved, known)
		return err
	}
	isSpans := sig == schema.SignalSpans
	spansTable, logsTable := e.table, e.cfg.Logs.Table
	if !isSpans {
		spansTable, logsTable = e.cfg.Traces.Table, e.table
	}

	views := schema.CompanionViewsMetadataForContract(contract, e.cfg.Project, e.cfg.Dataset, spansTable, logsTable, isSpans)
	order := slices.Sorted(maps.Keys(views))
	spansRequireFilter := false
	spansMetaUnreadable := false
	if isSpans {
		order = schema.SpanCompanionViewOrder
		if effectiveTableMD == nil {
			spansMetaUnreadable = true
		} else {
			spansRequireFilter = tableRequiresPartitionFilter(effectiveTableMD)
		}
		// ensureCompanionViews passes over an id without metadata, so the other
		// span views are still created when the trajectory view is skipped.
		if e.skipUnprunableSpanView(spansTable, schema.GenAIAgentTrajectoryViewName, spansRequireFilter, spansMetaUnreadable) {
			delete(views, schema.GenAIAgentTrajectoryViewName)
		}
	} else {
		// otel_logs_as_alllogs reads raw otel_logs and has no span dependency;
		// only cross-signal v_gen_ai_logs needs a readable span dedup view and
		// a spans table that allows cross-signal joins.
		ok, err := e.probePeerDedupView(ctx, admin, "span", spansTable, schema.GenAILogsViewName, known)
		if err != nil {
			return err
		}
		if ok {
			ok, err = e.peerSpanTableAllowsCrossSignalView(ctx, admin, spansTable, schema.GenAILogsViewName)
			if err != nil {
				return err
			}
		}
		if !ok {
			delete(views, schema.GenAILogsViewName)
		}
	}
	if _, err := e.ensureCompanionViews(ctx, admin, order, views, e.destinationOptions().Labels, false, known); err != nil {
		return err
	}

	if isSpans {
		ok, err := e.probePeerDedupView(ctx, admin, "log", logsTable, schema.GenAILogsViewName, known)
		if err != nil {
			return err
		}
		if ok && !e.skipUnprunableSpanView(spansTable, schema.GenAILogsViewName, spansRequireFilter, spansMetaUnreadable) {
			allLogViews := schema.CompanionViewsMetadataForContract(contract, e.cfg.Project, e.cfg.Dataset, spansTable, logsTable, false)
			if v, ok := allLogViews[schema.GenAILogsViewName]; ok {
				logViews := map[string]*bq.TableMetadata{schema.GenAILogsViewName: v}
				if _, err := e.ensureCompanionViews(ctx, admin,
					[]string{schema.GenAILogsViewName}, logViews, e.effectiveLabels(e.cfg.Logs.Labels), false, known); err != nil {
					return err
				}
			}
		}

		ok, err = e.probePeerDedupView(ctx, admin, "metric", e.cfg.Metrics.Table, schema.GenAIMetricExemplarsViewName, known)
		if err != nil || !ok {
			return err
		}
		// v_gen_ai_metrics reads only the metric dedup view, so it is ensured
		// whatever the spans table requires; only the exemplar view joins spans.
		metricViews := schema.MetricsCompanionViewsMetadataForContract(contract, e.cfg.Project, e.cfg.Dataset, e.cfg.Metrics.Table)
		order := []string{schema.GenAIMetricsViewName}
		if !e.skipUnprunableSpanView(spansTable, schema.GenAIMetricExemplarsViewName, spansRequireFilter, spansMetaUnreadable) {
			metricViews[schema.GenAIMetricExemplarsViewName] = schema.MetricExemplarsCompanionViewMetadataForContract(
				contract, e.cfg.Project, e.cfg.Dataset, spansTable)
			order = append(order, schema.GenAIMetricExemplarsViewName)
		}
		_, err = e.ensureCompanionViews(ctx, admin, order, metricViews, e.effectiveLabels(e.cfg.Metrics.Labels), false, known)
		return err
	}
	return nil
}

// createCompanionTVFs provisions and reconciles the bounded-window companion
// Table-Valued Functions (tvf_gen_ai_agent_trajectory, tvf_gen_ai_logs, and
// tvf_gen_ai_metric_exemplars) for the active signal using idempotent
// CREATE OR REPLACE TABLE FUNCTION DDL. Unlike the three unprunable companion
// views, these TVFs accept static timestamp window parameters and remain
// partition-prunable when require_partition_filter = true is enabled.
//
// Each TVF is executed only once its prerequisite views exist (reusing views
// ensured or probed during createDedupView and createCompanionViews, or
// probing via TableMetadata otherwise). Unreadable prerequisites skip that TVF
// with a warning without re-probing. A prerequisite is preserved when it is a
// view that startup could not update to this release's definition, or an
// object that is not a view at all, such as a regular table under the active
// or a peer signal's *_dedup name. When any prerequisite was preserved,
// creation is still attempted so compatible preserved objects work, while
// non-context DDL errors warn and skip instead of blocking startup. Before
// running DDL, startup checks RoutineMetadata so a routine that already
// matches is skipped without issuing a DDL job, avoiding redundant
// replacements across multi-signal or rolling restarts. Transient 409 /
// serialization conflicts from concurrent startups are retried with a short
// bounded backoff.
func (e *signalExporter) createCompanionTVFs(
	ctx context.Context, admin destinationAdmin, knownViews map[string]viewProbe,
) error {
	sig, contract, ok := schema.ClassifyTableSchema(e.schema)
	if !ok {
		return nil
	}
	isSpans := sig == schema.SignalSpans
	isLogs := sig == schema.SignalLogs
	isMetrics := sig == schema.SignalMetrics
	if !isSpans && !isLogs && !isMetrics {
		return nil
	}

	spansTable := e.cfg.Traces.Table
	logsTable := e.cfg.Logs.Table
	if isSpans {
		spansTable = e.table
	}
	if isLogs {
		logsTable = e.table
	}
	ddls := schema.CompanionTVFDDLsForContract(contract, e.cfg.Project, e.cfg.Dataset, spansTable, logsTable)
	queries := schema.CompanionTVFQueriesForContract(contract, e.cfg.Project, e.cfg.Dataset, spansTable, logsTable)

	type tvfSpec struct {
		name          string
		args          []string
		requiredViews []string
	}
	var specs []tvfSpec
	switch {
	case isSpans:
		specs = []tvfSpec{
			{
				name:          schema.GenAIAgentTrajectoryTVFName,
				args:          []string{"start_ts", "end_ts", "context_start_ts", "context_end_ts"},
				requiredViews: []string{spansTable + "_dedup", schema.GenAISpansViewName},
			},
			{
				name:          schema.GenAILogsTVFName,
				args:          []string{"start_ts", "end_ts"},
				requiredViews: []string{spansTable + "_dedup", logsTable + "_dedup"},
			},
			{
				name:          schema.GenAIMetricExemplarsTVFName,
				args:          []string{"start_ts", "end_ts"},
				requiredViews: []string{spansTable + "_dedup", schema.GenAIMetricsViewName},
			},
		}
	case isLogs:
		specs = []tvfSpec{
			{
				name:          schema.GenAILogsTVFName,
				args:          []string{"start_ts", "end_ts"},
				requiredViews: []string{logsTable + "_dedup", spansTable + "_dedup"},
			},
		}
	case isMetrics:
		specs = []tvfSpec{
			{
				name:          schema.GenAIMetricExemplarsTVFName,
				args:          []string{"start_ts", "end_ts"},
				requiredViews: []string{e.table + "_dedup", schema.GenAIMetricsViewName, spansTable + "_dedup"},
			},
		}
	}

	for _, spec := range specs {
		ready := true
		hasPreservedPrereq := false
		for _, reqView := range spec.requiredViews {
			if probe, ok := knownViews[reqView]; ok {
				switch probe.status {
				case viewReady:
					continue
				case viewMissing:
					e.logMissingCompanionTVFPrereq(reqView, spec.name)
					ready = false
				case viewUnreadable:
					e.logUnreadableCompanionTVFPrereq(reqView, spec.name, probe.err)
					ready = false
				case viewPreserved:
					hasPreservedPrereq = true
					continue
				}
				if !ready {
					break
				}
				continue
			}
			status, err := e.probeCompanionTVFPrereq(ctx, admin, reqView, spec.name)
			if err != nil {
				return err
			}
			if status == viewPreserved {
				hasPreservedPrereq = true
				continue
			}
			if status != viewReady {
				ready = false
				break
			}
		}
		if !ready {
			continue
		}
		if err := e.ensureCompanionTVF(ctx, admin, spec.name, spec.args, queries[spec.name], ddls[spec.name]); err != nil {
			if hasPreservedPrereq && !isContextError(err) {
				if e.logger != nil {
					e.logger.Warn("skipping companion TVF creation over preserved prerequisite view",
						zap.String("tvf", e.cfg.Project+"."+e.cfg.Dataset+"."+spec.name),
						zap.Error(err))
				}
				continue
			}
			return err
		}
	}
	return nil
}

func (e *signalExporter) ensureCompanionTVF(
	ctx context.Context, admin destinationAdmin, tvfID string, wantArgs []string, wantBody, ddl string,
) error {
	tvfName := e.cfg.Project + "." + e.cfg.Dataset + "." + tvfID
	var lastErr error
	// Any attempt may be the first to find the routine's metadata unreadable
	// (for example after a concurrent startup installed it), so the warning is
	// tracked across attempts and logged at most once per routine.
	warnedUnreadable := false
	for attempt := range companionTVFMaxAttempts {
		matched, readErr := e.companionTVFMatches(ctx, admin, tvfID, wantArgs, wantBody, &warnedUnreadable)
		if readErr != nil {
			return readErr
		}
		if matched {
			return nil
		}
		lastErr = admin.RunDDL(ctx, ddl)
		if lastErr == nil {
			return nil
		}
		if !isCompanionTVFConflict(lastErr) {
			return fmt.Errorf("creating companion TVF %s: %w", tvfName, lastErr)
		}
		if attempt < companionTVFMaxAttempts-1 {
			if e.logger != nil {
				e.logger.Info("concurrent companion TVF DDL conflict; retrying",
					zap.String("tvf", tvfName),
					zap.Int("attempt", attempt+1),
					zap.Error(lastErr))
			}
			if err := waitWithContext(ctx, e.companionTVFWait(attempt)); err != nil {
				return fmt.Errorf("creating companion TVF %s: %w", tvfName, err)
			}
		}
	}
	// One final metadata check in case a concurrent replica finished installing
	// the matching routine during our last attempt. It runs no DDL, so it does
	// not warn about unreadable metadata.
	matched, readErr := e.companionTVFMatches(ctx, admin, tvfID, wantArgs, wantBody, nil)
	if readErr != nil {
		return readErr
	}
	if matched {
		return nil
	}
	return fmt.Errorf("creating companion TVF %s: %w", tvfName, lastErr)
}

// companionTVFMatches reports whether the routine tvfID already matches the
// wanted definition, and returns an error only for a context error. A missing
// routine does not match, and neither does one whose metadata cannot be read;
// the latter logs a warning that the DDL will run unless warnedUnreadable is
// nil or already true, and then sets it.
func (e *signalExporter) companionTVFMatches(
	ctx context.Context, admin destinationAdmin, tvfID string, wantArgs []string, wantBody string, warnedUnreadable *bool,
) (bool, error) {
	tvfName := e.cfg.Project + "." + e.cfg.Dataset + "." + tvfID
	existing, err := admin.RoutineMetadata(ctx, tvfID)
	switch {
	case err == nil:
		return routineMatches(existing, wantArgs, wantBody), nil
	case isContextError(err):
		return false, fmt.Errorf("reading companion TVF metadata %s: %w", tvfName, err)
	case isNotFound(err):
		return false, nil
	default:
		if warnedUnreadable != nil && !*warnedUnreadable {
			*warnedUnreadable = true
			if e.logger != nil {
				e.logger.Warn("companion TVF metadata is unreadable; running CREATE OR REPLACE TABLE FUNCTION",
					zap.String("tvf", tvfName), zap.Error(err))
			}
		}
		return false, nil
	}
}

func (e *signalExporter) companionTVFWait(attempt int) time.Duration {
	if e.tvfRetryDelay != nil {
		return e.tvfRetryDelay(attempt)
	}
	return companionTVFRetryBaseWait << attempt
}

func waitWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// routineMatches reports whether md already is the companion TVF that the DDL
// would install: a SQL table-valued function with the wanted TIMESTAMP
// arguments and body, and no declared result schema.
func routineMatches(md *bq.RoutineMetadata, wantArgs []string, wantBody string) bool {
	if md == nil || md.RemoteFunctionOptions != nil || md.DataGovernanceType != "" {
		return false
	}
	if !strings.EqualFold(md.Type, bq.TableValuedFunctionRoutine) {
		return false
	}
	// The DDL declares no RETURNS TABLE<...>, so BigQuery infers the result
	// schema from the body at query time. A routine that declares one has its
	// result cast to that schema, so it differs even when its body matches.
	if md.ReturnTableType != nil && len(md.ReturnTableType.Columns) > 0 {
		return false
	}
	if md.Language != "" && !strings.EqualFold(md.Language, "SQL") {
		return false
	}
	if len(md.Arguments) != len(wantArgs) {
		return false
	}
	for i, arg := range md.Arguments {
		if arg == nil || !strings.EqualFold(arg.Name, wantArgs[i]) {
			return false
		}
		if arg.Kind != "" &&
			!strings.EqualFold(arg.Kind, "FIXED_TYPE") &&
			!strings.EqualFold(arg.Kind, "ARGUMENT_KIND_UNSPECIFIED") {
			return false
		}
		if arg.Mode != "" &&
			!strings.EqualFold(arg.Mode, "IN") &&
			!strings.EqualFold(arg.Mode, "MODE_UNSPECIFIED") {
			return false
		}
		if arg.DataType == nil || !strings.EqualFold(arg.DataType.TypeKind, "TIMESTAMP") {
			return false
		}
	}
	return sameViewQuery(md.Body, wantBody)
}

func (e *signalExporter) logMissingCompanionTVFPrereq(viewID, tvfID string) {
	if e.logger == nil {
		return
	}
	e.logger.Info("prerequisite view does not exist; skipping companion TVF until a later start",
		zap.String("tvf", e.cfg.Project+"."+e.cfg.Dataset+"."+tvfID),
		zap.String("requires", e.cfg.Project+"."+e.cfg.Dataset+"."+viewID))
}

func (e *signalExporter) logUnreadableCompanionTVFPrereq(viewID, tvfID string, err error) {
	if e.logger == nil {
		return
	}
	e.logger.Warn("prerequisite view metadata is unreadable; skipping companion TVF",
		zap.String("tvf", e.cfg.Project+"."+e.cfg.Dataset+"."+tvfID),
		zap.String("requires", e.cfg.Project+"."+e.cfg.Dataset+"."+viewID),
		zap.Error(err))
}

// probeCompanionTVFPrereq reads a prerequisite of the companion TVF tvfID that
// no earlier startup step read, and reports its availability. A missing or
// unreadable prerequisite is logged here.
func (e *signalExporter) probeCompanionTVFPrereq(
	ctx context.Context, admin destinationAdmin, viewID, tvfID string,
) (viewAvailability, error) {
	viewName := e.cfg.Project + "." + e.cfg.Dataset + "." + viewID
	tvfName := e.cfg.Project + "." + e.cfg.Dataset + "." + tvfID
	md, err := admin.TableMetadata(ctx, viewID)
	if err != nil {
		switch {
		case isContextError(err):
			return viewUnknown, fmt.Errorf("reading prerequisite view metadata %s for companion TVF %s: %w", viewName, tvfName, err)
		case isNotFound(err):
			e.logMissingCompanionTVFPrereq(viewID, tvfID)
			return viewMissing, nil
		default:
			e.logUnreadableCompanionTVFPrereq(viewID, tvfID, err)
			return viewUnreadable, nil
		}
	}
	return readableViewAvailability(md), nil
}

// readableViewAvailability classifies an existing object that a companion view
// or TVF reads, as ensureView does: an object that is not a view, such as a
// regular table under a *_dedup name, is preserved rather than ready.
func readableViewAvailability(md *bq.TableMetadata) viewAvailability {
	if md == nil || md.ViewQuery == "" {
		return viewPreserved
	}
	return viewReady
}

// tableRequiresPartitionFilter reports whether a table's metadata, in either of
// the two places BigQuery reports it, requires a partition filter on queries.
func tableRequiresPartitionFilter(md *bq.TableMetadata) bool {
	return md != nil && (md.RequirePartitionFilter ||
		(md.TimePartitioning != nil && md.TimePartitioning.RequirePartitionFilter))
}

func (e *signalExporter) skipUnprunableSpanView(
	spansTable, view string, spansRequireFilter, spansMetaUnreadable bool,
) bool {
	if e.cfg.AutoCreate.AllowUnprunableViews {
		return false
	}
	if spansMetaUnreadable {
		if e.logger != nil {
			e.logger.Warn("span table metadata is unreadable; skipping companion view",
				zap.String("view", e.cfg.Project+"."+e.cfg.Dataset+"."+view),
				zap.String("requires", e.cfg.Project+"."+e.cfg.Dataset+"."+spansTable))
		}
		return true
	}
	return e.skipCrossSignalView(spansTable, view, spansRequireFilter)
}

// skipCrossSignalView reports whether a companion view that joins spansTable on
// a window that depends on each row (a cross-signal view or
// v_gen_ai_agent_trajectory) is skipped: when that table requires a partition
// filter and auto_create.allow_unprunable_views is off, BigQuery would reject
// every query over the view, so it is left out with a warning instead of
// failing startup.
func (e *signalExporter) skipCrossSignalView(spansTable, view string, spansRequireFilter bool) bool {
	if !spansRequireFilter || e.cfg.AutoCreate.AllowUnprunableViews {
		return false
	}
	e.logger.Warn(crossSignalViewSkippedMessage,
		zap.String("view", e.cfg.Project+"."+e.cfg.Dataset+"."+view),
		zap.String("spans_table", e.cfg.Project+"."+e.cfg.Dataset+"."+spansTable))
	return true
}

// crossSignalViewSkippedMessage is the warning logged when a companion view
// that BigQuery cannot prune by span partition (see skipCrossSignalView) is
// skipped because the spans table requires a partition filter.
const crossSignalViewSkippedMessage = "skipping unprunable companion view because the spans table requires a partition filter; " +
	"set auto_create.allow_unprunable_views: true to create it anyway"

// peerSpanTableAllowsCrossSignalView reads the spans table that a cross-signal
// view of the logs or metrics exporter joins, and reports whether to create the
// view. The table's metadata decides whether it requires a partition filter;
// traces.require_partition_filter decides only while the table does not exist
// yet, because it applies only when the table is created. A view over a table
// that requires one is skipped with a warning (see skipCrossSignalView), and so
// is a view over a table whose metadata cannot be read, which is never taken to
// require no filter. Only a context error fails startup.
func (e *signalExporter) peerSpanTableAllowsCrossSignalView(
	ctx context.Context, admin destinationAdmin, peerSpanTable, dependentView string,
) (bool, error) {
	if e.cfg.AutoCreate.AllowUnprunableViews {
		return true, nil
	}
	spanTableID := e.cfg.Project + "." + e.cfg.Dataset + "." + peerSpanTable
	viewName := e.cfg.Project + "." + e.cfg.Dataset + "." + dependentView
	spanMD, err := admin.TableMetadata(ctx, peerSpanTable)
	switch {
	case err == nil:
		return !e.skipCrossSignalView(peerSpanTable, dependentView, tableRequiresPartitionFilter(spanMD)), nil
	case isContextError(err):
		return false, fmt.Errorf("reading span table metadata for %s: %w", spanTableID, err)
	case isNotFound(err):
		return !e.skipCrossSignalView(peerSpanTable, dependentView, e.cfg.Traces.RequirePartitionFilter), nil
	default:
		e.logger.Warn("span table metadata is unreadable; skipping companion view",
			zap.String("view", viewName), zap.String("requires", spanTableID), zap.Error(err))
		return false, nil
	}
}

// ensureCompanionViews creates or reconciles the companion views in order,
// giving each view it creates the labels. A rollup view whose creation fails
// after an earlier companion view was preserved is skipped with a warning
// instead of failing startup: the preserved view may lack a column the rollup
// needs, and a later start can retry.
func (e *signalExporter) ensureCompanionViews(
	ctx context.Context,
	admin destinationAdmin,
	order []string,
	views map[string]*bq.TableMetadata,
	labels map[string]string,
	companionViewsPreserved bool,
	known map[string]viewProbe,
) (bool, error) {
	for _, id := range order {
		md, ok := views[id]
		if !ok {
			continue
		}
		if len(labels) > 0 {
			md.Labels = maps.Clone(labels)
		}
		probe, err := e.ensureView(ctx, admin, "companion view", id, md)
		if err != nil {
			if isRollupView(id) && companionViewsPreserved && !isContextError(err) {
				e.logger.Warn("skipping rollup view creation over preserved companion view",
					zap.String("view", e.cfg.Project+"."+e.cfg.Dataset+"."+id),
					zap.Error(err))
				continue
			}
			return companionViewsPreserved, err
		}
		if known != nil {
			known[id] = probe
		}
		if probe.status != viewReady {
			companionViewsPreserved = true
		}
	}
	return companionViewsPreserved, nil
}

func isRollupView(id string) bool {
	switch id {
	case schema.GenAIModelCostsViewName,
		schema.GenAISessionsViewName,
		schema.GenAIToolUsageViewName,
		schema.GenAIAgentTrajectoryViewName,
		schema.GenAIMetricExemplarsViewName,
		schema.MCPToolUsageViewName:
		return true
	default:
		return false
	}
}

// probePeerDedupView reads the peer signal's deduplication view that the
// cross-signal companion view dependentView joins, records its availability in
// known for the companion TVF step, and reports whether to create the
// companion view. A missing or unreadable peer skips the companion view with a
// notice or a warning. A readable peer that is not a view, such as a regular
// table under the *_dedup name, is still used, but recorded as preserved.
func (e *signalExporter) probePeerDedupView(
	ctx context.Context, admin destinationAdmin, peerSignal, peerTable, dependentView string, known map[string]viewProbe,
) (bool, error) {
	peerID := peerTable + "_dedup"
	peerView := e.cfg.Project + "." + e.cfg.Dataset + "." + peerID
	viewName := e.cfg.Project + "." + e.cfg.Dataset + "." + dependentView
	md, err := admin.TableMetadata(ctx, peerID)
	if err != nil {
		switch {
		case isContextError(err):
			return false, fmt.Errorf("reading %s deduplication view metadata for %s: %w", peerSignal, peerView, err)
		case isNotFound(err):
			if known != nil {
				known[peerID] = viewProbe{status: viewMissing, err: err}
			}
			if e.logger != nil {
				e.logger.Info(peerSignal+" deduplication view does not exist; skipping companion view until a later start",
					zap.String("view", viewName), zap.String("requires", peerView))
			}
		default:
			if known != nil {
				known[peerID] = viewProbe{status: viewUnreadable, err: err}
			}
			if e.logger != nil {
				e.logger.Warn(peerSignal+" deduplication view metadata is unreadable; skipping companion view",
					zap.String("view", viewName), zap.String("requires", peerView), zap.Error(err))
			}
		}
		return false, nil
	}
	if known != nil {
		known[peerID] = viewProbe{status: readableViewAvailability(md)}
	}
	return true, nil
}

// prepareQuarantineTable checks the quarantine table, and creates it when
// auto_create.tables is enabled. The rules match the signal table's: a
// missing table needs auto_create.tables, a table that cannot take quarantine
// rows fails startup, and unreadable metadata defers to the first quarantine
// append unless creation is enabled. All signal exporters share the table, so
// a concurrent creation by another signal exporter is validated like any
// existing table.
func (e *signalExporter) prepareQuarantineTable(ctx context.Context, admin destinationAdmin) error {
	table := e.cfg.Quarantine.Table
	subject := "quarantine table " + e.quarantineTableID()
	contract := schema.ContractForSchema(e.schema)
	want := schema.QuarantineTableSchemaForContract(contract)

	md, err := admin.TableMetadata(ctx, table)
	initialProbeUnreadable := false
	switch {
	case err == nil:
		if e.cfg.AutoCreate.Tables {
			md, err = e.reconcileTableSchemaForContract(ctx, admin, table, md, want, contract, subject)
			if err != nil {
				return err
			}
		}
		return e.validateSchemaLabelsAndStructureForContract(md, want, contract, subject)
	case isContextError(err):
		return fmt.Errorf("reading %s metadata: %w", subject, err)
	case isNotFound(err):
		if !e.cfg.AutoCreate.Tables {
			return fmt.Errorf("%s does not exist; create it or enable auto_create.tables", subject)
		}
	default:
		if !e.cfg.AutoCreate.Tables {
			e.logger.Warn("quarantine table metadata is unreadable; deferring authorization to the first quarantine append",
				zap.String("destination", e.quarantineTableID()), zap.Error(err))
			return nil
		}
		e.logger.Warn("quarantine table metadata is unreadable; attempting idempotent creation because auto_create.tables is enabled",
			zap.String("destination", e.quarantineTableID()), zap.Error(err))
		initialProbeUnreadable = true
	}

	createMD, err := schema.QuarantineDestinationMetadataForContract(contract, schema.DestinationOptions{
		PartitionExpirationDays: e.cfg.Quarantine.PartitionExpirationDays,
		RequirePartitionFilter:  e.cfg.Quarantine.RequirePartitionFilter,
		KMSKeyName:              e.effectiveKMSKeyName(e.cfg.Quarantine.KMSKeyName),
		Labels:                  e.effectiveLabels(e.cfg.Quarantine.Labels),
		MaxStaleness:            mustParseDurationOrZero(e.cfg.Quarantine.MaxStaleness),
	})
	if err != nil {
		return fmt.Errorf("deriving quarantine table metadata: %w", err)
	}
	if err := admin.CreateTable(ctx, table, createMD); err != nil {
		if !isAlreadyExists(err) {
			return fmt.Errorf("creating %s: %w", subject, err)
		}
		winner, readErr := admin.TableMetadata(ctx, table)
		if readErr != nil {
			if !isContextError(readErr) && !isNotFound(readErr) && initialProbeUnreadable {
				if e.logger != nil {
					e.logger.Warn(
						"quarantine table already exists and metadata remains unreadable; deferring schema and authorization validation to the first quarantine append",
						zap.String("destination", e.quarantineTableID()),
						zap.Error(readErr),
					)
				}
				return nil
			}
			return fmt.Errorf("validating concurrently created %s: %w", subject, readErr)
		}
		return e.validateSchemaLabelsAndStructureForContract(winner, want, contract, subject)
	}
	return nil
}

// The notes of the layout drift warning. BigQuery cannot change the time
// partitioning of an existing table, but it can change the clustering columns
// in place; the exporter changes neither.
const (
	partitioningDriftNote = "BigQuery cannot change the time partitioning of an existing table; to apply the configured partitioning, recreate the table or copy its data into a new one"
	clusteringDriftNote   = "the exporter does not change the clustering of an existing table; BigQuery can update clustering columns in place without recreating the table (tables.update, bq update --clustering_fields, or Terraform), and clusters data written after the update by the new columns"
)

func (e *signalExporter) validateTableMetadata(md *bq.TableMetadata) error {
	if err := e.validateSchemaLabelsAndStructure(md, e.schema, "destination table "+e.tableID()); err != nil {
		return err
	}
	if wantMD, _, err := e.destinationMetadata(); err == nil && e.logger != nil {
		partitioning, clustering := tableLayoutDifferences(wantMD, md)
		if diffs := slices.Concat(partitioning, clustering); len(diffs) > 0 {
			e.logger.Warn(
				"existing destination table layout differs from canonical partitioning or clustering; queries over views may not prune partitions or clusters",
				zap.String("destination", e.tableID()),
				zap.Strings("differences", diffs),
				zap.String("note", layoutDriftNote(len(partitioning) > 0, len(clustering) > 0)),
			)
		}
	}
	return nil
}

// layoutDriftNote says what applying each kind of layout drift takes:
// partitioning needs a new table, while clustering can change in place.
func layoutDriftNote(partitioning, clustering bool) string {
	var notes []string
	if partitioning {
		notes = append(notes, partitioningDriftNote)
	}
	if clustering {
		notes = append(notes, clusteringDriftNote)
	}
	return strings.Join(notes, "; ")
}

// tableLayoutDifferences compares an existing destination table's time
// partitioning and clustering against the canonical metadata so startup can
// warn operators without blocking export. It returns the partitioning and the
// clustering differences separately because only clustering can be changed on
// an existing table.
func tableLayoutDifferences(want, have *bq.TableMetadata) (partitioning, clustering []string) {
	if want == nil || have == nil {
		return nil, nil
	}
	if want.TimePartitioning != nil {
		wantType, wantField := formatTimePartitioning(want.TimePartitioning)
		switch {
		case have.TimePartitioning == nil:
			partitioning = append(partitioning, fmt.Sprintf(
				"time partitioning is missing (<none>), want %s on %s",
				wantType, wantField))
		case !strings.EqualFold(string(have.TimePartitioning.Type), string(want.TimePartitioning.Type)) ||
			!strings.EqualFold(have.TimePartitioning.Field, want.TimePartitioning.Field):
			haveType, haveField := formatTimePartitioning(have.TimePartitioning)
			partitioning = append(partitioning, fmt.Sprintf(
				"time partitioning is %s on %s, want %s on %s",
				haveType, haveField, wantType, wantField))
		}
	}
	if want.Clustering != nil && len(want.Clustering.Fields) > 0 {
		switch {
		case have.Clustering == nil || len(have.Clustering.Fields) == 0:
			clustering = append(clustering, fmt.Sprintf(
				"clustering is missing, want %v", want.Clustering.Fields))
		case !slices.EqualFunc(have.Clustering.Fields, want.Clustering.Fields, strings.EqualFold):
			clustering = append(clustering, fmt.Sprintf(
				"clustering fields are %v, want %v",
				have.Clustering.Fields, want.Clustering.Fields))
		}
	}
	return partitioning, clustering
}

func formatTimePartitioning(tp *bq.TimePartitioning) (string, string) {
	typ := string(tp.Type)
	if typ == "" {
		typ = "<unset>"
	}
	field := tp.Field
	if field == "" {
		field = "<ingestion-time>"
	}
	return typ, field
}

func (e *signalExporter) validateSchemaLabelsAndStructure(
	md *bq.TableMetadata, want *storagepb.TableSchema, subject string,
) error {
	return e.validateSchemaLabelsAndStructureForContract(md, want, schema.ContractForSchema(want), subject)
}

func (e *signalExporter) validateSchemaLabelsAndStructureForContract(
	md *bq.TableMetadata, want *storagepb.TableSchema, contract schema.Contract, subject string,
) error {
	warnings, err := schema.ValidateTableLabelsAndStructure(contract, want, md, subject)
	if err != nil {
		return wrapPermanentPrepareError(bqi.LabelSchemaMismatch, err)
	}
	if e.logger != nil {
		for _, w := range warnings {
			e.logger.Warn(w, zap.String("destination", subject))
		}
	}
	return nil
}

// validateSchemaOf checks that a table described by md can take rows of the
// want schema. subject names the table in errors.
func validateSchemaOf(md *bq.TableMetadata, want *storagepb.TableSchema, subject string) error {
	_, err := schema.ValidateTableLabelsAndStructure(schema.ContractForSchema(want), want, md, subject)
	return err
}

func isNotFound(err error) bool {
	return errorCodeIs(err, stdhttp.StatusNotFound, codes.NotFound)
}

func isAlreadyExists(err error) bool {
	return errorCodeIs(err, stdhttp.StatusConflict, codes.AlreadyExists)
}

func isPreconditionFailed(err error) bool {
	return errorCodeIs(err, stdhttp.StatusPreconditionFailed, codes.FailedPrecondition)
}

func isSearchIndexAlreadyExists(err error) bool {
	if isAlreadyExists(err) {
		return true
	}
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already exists") ||
		strings.Contains(msg, "duplicate search index") ||
		strings.Contains(msg, "already has 1 search index")
}

func isCompanionTVFConflict(err error) bool {
	if err == nil || isContextError(err) {
		return false
	}
	if errorCodeIs(err, stdhttp.StatusConflict, codes.AlreadyExists) ||
		errorCodeIs(err, stdhttp.StatusConflict, codes.Aborted) {
		return true
	}
	var googleErr *googleapi.Error
	if errors.As(err, &googleErr) {
		for _, item := range googleErr.Errors {
			if isConflictReason(item.Reason) {
				return true
			}
		}
	}
	var jobErrPtr *bq.Error
	if errors.As(err, &jobErrPtr) && jobErrPtr != nil && isConflictBQError(*jobErrPtr) {
		return true
	}
	var jobErrVal bq.Error
	if errors.As(err, &jobErrVal) && isConflictBQError(jobErrVal) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "could not serialize access") ||
		strings.Contains(msg, "concurrent update")
}

func isConflictReason(reason string) bool {
	switch strings.ToLower(reason) {
	case "conflict", "duplicate", "aborted":
		return true
	default:
		return false
	}
}

func isConflictBQError(e bq.Error) bool {
	if isConflictReason(e.Reason) {
		return true
	}
	msg := strings.ToLower(e.Message)
	return strings.Contains(msg, "could not serialize access") ||
		strings.Contains(msg, "concurrent update") ||
		strings.Contains(msg, "already exists")
}

func errorCodeIs(err error, httpCode int, grpcCode codes.Code) bool {
	var googleErr *googleapi.Error
	if errors.As(err, &googleErr) && googleErr.Code == httpCode {
		return true
	}
	if status.Code(err) == grpcCode {
		return true
	}
	apiErr, ok := bqi.ExtractAPIError(err)
	return ok && (apiErr.HTTPCode() == httpCode || (apiErr.GRPCStatus() != nil && apiErr.GRPCStatus().Code() == grpcCode))
}
