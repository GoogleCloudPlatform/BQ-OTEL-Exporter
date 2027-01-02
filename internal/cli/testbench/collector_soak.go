// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/pmetric/pmetricotlp"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const (
	collectorStartupTimeout       = 20 * time.Second
	collectorShutdownTimeout      = 30 * time.Second
	linuxUserHZ                   = 100.0
	maxCollectorEnvExpansionDepth = 16
	// maxCollectorMetricsScrapeBytes caps Prometheus metrics scrape responses
	// read from the local collector telemetry endpoint.
	maxCollectorMetricsScrapeBytes = int64(16 << 20)
	// maxCollectorDiscardBytes caps drained response bytes on readiness probes
	// and non-200 metrics responses before closing the body.
	maxCollectorDiscardBytes = int64(64 << 10)
)

var (
	collectorMinDrainTimeout    = 15 * time.Second
	collectorMetricsScrapeLimit = maxCollectorMetricsScrapeBytes
)

type collectorEndpointOverride struct {
	otlpAddr       string
	extraOTLPAddrs []string
	healthAddr     string
	metricsHost    string
	metricsPort    int
	storageRoot    string
	useBQFake      bool
	fakeGRPCURL    string
	fakeRESTURL    string
	dryRun         bool
}

type ephemeralTableSpec struct {
	signal              string
	exporterID          string
	table               string
	contract            schema.Contract
	provisionsDedupView bool
	destOpts            schema.DestinationOptions
}

type collectorRewriteMeta struct {
	hasHealthCheck                   bool
	healthCheckPath                  string
	activePipelineKey                string
	activeExporterID                 string
	activeExporterDiagnosticID       string
	activeExporterBodyEnvSourced     bool
	sqConfmapNullSizers              collectorSQConfmapNullSizers
	effectiveTable                   string
	effectiveLocation                string
	effectiveEndpoint                bigqueryexporter.EndpointConfig
	effectiveCredentials             bigqueryexporter.CredentialsConfig
	effectiveKMSKeyName              string
	effectiveLabels                  map[string]string
	effectiveRedaction               bool
	effectiveRedactionConfig         bigqueryexporter.RedactionConfig
	effectiveLimits                  bigqueryexporter.LimitsConfig
	effectiveOffloadConfig           bigqueryexporter.OffloadConfig
	effectiveBackpressure            bool
	effectiveStreamPoolSize          int
	effectiveConnectionPoolSize      int
	effectiveMaxInflightRequests     int
	effectiveMaxRequestBytes         int
	extraOTLPAddrs                   []string
	batchProcessorTimeout            time.Duration
	batchProcessorSendSize           int
	queueBatchFlushTimeout           time.Duration
	queueBatchMinItems               int
	effectiveLogsLogNameAttr         string
	effectiveLogsInsertIDAttr        string
	effectiveLogsSynthesizeInsertID  bool
	pipelineAltersIdentityKeys       bool
	pipelineModifiesNonIdentityAttrs bool
	canSimulateNonIdentityAttrs      bool
	nonIdentityAttrOps               []collectorAttrOp
	rawCredentialSecrets             []string
	adcCredentialPaths               []string
	hasPersistentSendingQueueStorage bool
	effectiveQuarantineEnabled       bool
	effectiveQuarantineTable         string
	destinationTables                []ephemeralTableSpec
	ephemeralTables                  []ephemeralTableSpec
}

func (m collectorRewriteMeta) exporterDiagnosticID() string {
	if m.activeExporterDiagnosticID != "" {
		return m.activeExporterDiagnosticID
	}
	return m.activeExporterID
}

type collectorBatchWaitConfig struct {
	batchProcTimeout       time.Duration
	batchProcSendSize      int
	queueBatchFlushTimeout time.Duration
	queueBatchMinItems     int
}

type collectorMetricsSample struct {
	Telemetry                TelemetrySnapshot
	QueueSize                int64
	InflightRequests         int64
	Sent                     int64
	HasSentMetric            bool
	HasAppendBytesMetric     bool
	HasExporterSeries        bool
	UnresolvedResults        int64
	SendFailed               int64
	EnqueueFailed            int64
	RejectedRequestPermanent int64
	RejectedRowError         int64
	RejectedOffloadPermanent int64
	HeapAllocBytes           uint64
	MemoryRSSBytes           uint64
	Goroutines               int
	HasGoroutines            bool
}

type collectorProcessSampler struct {
	now                   func() time.Time
	readMemMB             func(pid int) (vmRSSMB, vmHWMMB float64, ok bool)
	readFDs               func(pid int) (int, bool)
	postRestartWarmSettle time.Duration
}

// rssTracker computes post-warmup RSS start/end, OLS linear-regression slope
// (MiB/hr), and end-to-end percentage drift in O(1) memory using Welford's
// online covariance recurrence.
type rssTracker struct {
	count    int
	t0       time.Time
	firstRSS float64
	lastRSS  float64
	meanX    float64
	meanY    float64
	m2X      float64
	cXY      float64
}

func (r *rssTracker) Add(at time.Time, rssMB float64) {
	if math.IsNaN(rssMB) || math.IsInf(rssMB, 0) || rssMB <= 0 {
		return
	}
	if r.count == 0 {
		r.count = 1
		r.t0 = at
		r.firstRSS = rssMB
		r.lastRSS = rssMB
		r.meanX = 0
		r.meanY = rssMB
		return
	}
	x := at.Sub(r.t0).Seconds() / 3600.0
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return
	}
	r.count++
	dx := x - r.meanX
	r.meanX += dx / float64(r.count)
	dy := rssMB - r.meanY
	r.meanY += dy / float64(r.count)
	dx2 := x - r.meanX
	r.m2X += dx * dx2
	r.cXY += dx * (rssMB - r.meanY)
	r.lastRSS = rssMB
}

func normalizeZeroFloat(v float64) float64 {
	if v == 0 {
		return 0
	}
	return v
}

func float64Ptr(v float64) *float64 {
	v = normalizeZeroFloat(v)
	return &v
}

func intPtr(v int) *int {
	return &v
}

func int64Ptr(v int64) *int64 {
	return &v
}

func (r *rssTracker) Summary() (startMB, endMB, slopeMBPerHr, driftPct *float64) {
	if r.count < 2 || r.firstRSS <= 0 || r.lastRSS <= 0 {
		return nil, nil, nil, nil
	}
	startMB = float64Ptr(round2(r.firstRSS))
	endMB = float64Ptr(round2(r.lastRSS))

	rawDrift := ((r.lastRSS - r.firstRSS) / r.firstRSS) * 100.0
	if !math.IsNaN(rawDrift) && !math.IsInf(rawDrift, 0) {
		driftPct = float64Ptr(round2(rawDrift))
	}
	if r.m2X > 0 && !math.IsNaN(r.m2X) && !math.IsInf(r.m2X, 0) {
		rawSlope := r.cXY / r.m2X
		if !math.IsNaN(rawSlope) && !math.IsInf(rawSlope, 0) {
			slopeMBPerHr = float64Ptr(round2(rawSlope))
		}
	}
	return startMB, endMB, slopeMBPerHr, driftPct
}

type collectorPreparedBatch struct {
	tracesReq   ptraceotlp.ExportRequest
	logsReq     plogotlp.ExportRequest
	metricsReq  pmetricotlp.ExportRequest
	sourceBytes int64
	otlpBytes   int64
	recordCount int64
}

type collectorLaunchSpec struct {
	collectorBin    string
	collectorBinArg string
	rawYAML         []byte
	cfg             RunnerConfig
	signal          string
	useBQFake       bool
	fakeSrv         *bqfake.Server
	extraOTLPCount  int
	maxProcs        int
	reuseStorageDir string
	// beforeStart, when non-nil, is invoked once on attempt 1 after
	// rewriteCollectorLoopbackConfig succeeds and while the initial loopback
	// reservation listeners are still held.
	beforeStart func(meta collectorRewriteMeta) error
}

type startedCollectorProcess struct {
	cmd                *exec.Cmd
	doneCh             <-chan struct{}
	cmdWaitErr         *error
	diag               diagredact.DiagSource
	meta               collectorRewriteMeta
	otlpAddr           string
	healthAddr         string
	metricsAddr        string
	childDone          bool
	tempCfg            string
	storageDir         string
	preserveStorageDir bool
	expectedExit       atomic.Bool
}

func (s *startedCollectorProcess) terminate() {
	if s == nil {
		return
	}
	if !s.childDone && s.cmd != nil && s.cmd.Process != nil {
		stopCollectorProcess(s.cmd.Process)
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-s.doneCh:
		case <-timer.C:
			_ = s.cmd.Process.Kill()
			<-s.doneCh
		}
		s.childDone = true
	}
}

func (s *startedCollectorProcess) finalizeShutdown(ctxErr error) error {
	var shutdownErr error
	s.childDone, shutdownErr = finalizeCollectorShutdown(s.cmd.Process, s.doneCh, s.cmdWaitErr, ctxErr, s.diag)
	return shutdownErr
}

func (s *startedCollectorProcess) cleanup() {
	if s == nil {
		return
	}
	s.terminate()
	if s.tempCfg != "" {
		_ = os.Remove(s.tempCfg)
		s.tempCfg = ""
	}
	if s.storageDir != "" && !s.preserveStorageDir {
		_ = os.RemoveAll(s.storageDir)
		s.storageDir = ""
	}
}

func startCollectorWithLoopbackRetry(ctx context.Context, spec collectorLaunchSpec) (*startedCollectorProcess, error) {
	return startCollectorWithLoopbackRetryWithMaxAttempts(ctx, spec, collectorPortBindMaxAttempts)
}

func startCollectorWithLoopbackRetryWithMaxAttempts(ctx context.Context, spec collectorLaunchSpec, maxAttempts int) (*startedCollectorProcess, error) {
	binArg := spec.collectorBinArg
	if binArg == "" {
		binArg = spec.collectorBin
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var (
			storageRoot        string
			preserveStorageDir bool
			err                error
		)
		if spec.reuseStorageDir != "" {
			storageRoot = spec.reuseStorageDir
			preserveStorageDir = true
		} else {
			storageRoot, err = os.MkdirTemp("", "bq-otel-collector-storage-*")
			if err != nil {
				return nil, fmt.Errorf("creating temporary collector storage directory: %w", err)
			}
		}
		cleanupStorageRoot := func() {
			if !preserveStorageDir && storageRoot != "" {
				_ = os.RemoveAll(storageRoot)
			}
		}

		otlpLis, otlpAddr, err := reserveLoopbackAddr(ctx)
		if err != nil {
			cleanupStorageRoot()
			return nil, err
		}
		healthLis, healthAddr, err := reserveLoopbackAddr(ctx)
		if err != nil {
			_ = otlpLis.Close()
			cleanupStorageRoot()
			return nil, err
		}
		metricsLis, metricsAddr, err := reserveLoopbackAddr(ctx)
		if err != nil {
			_ = otlpLis.Close()
			_ = healthLis.Close()
			cleanupStorageRoot()
			return nil, err
		}

		extraCount := max(0, spec.extraOTLPCount)
		extraListeners := make([]net.Listener, 0, extraCount)
		extraOTLPAddrs := make([]string, 0, extraCount)
		closeReservedListeners := func() {
			_ = otlpLis.Close()
			_ = healthLis.Close()
			_ = metricsLis.Close()
			for _, l := range extraListeners {
				_ = l.Close()
			}
		}
		for range extraCount {
			exLis, exAddr, exErr := reserveLoopbackAddr(ctx)
			if exErr != nil {
				closeReservedListeners()
				cleanupStorageRoot()
				return nil, exErr
			}
			extraListeners = append(extraListeners, exLis)
			extraOTLPAddrs = append(extraOTLPAddrs, exAddr)
		}

		metricsHost, metricsPortStr, splitErr := net.SplitHostPort(metricsAddr)
		if splitErr != nil {
			closeReservedListeners()
			cleanupStorageRoot()
			return nil, fmt.Errorf("splitting metrics address %q: %w", metricsAddr, splitErr)
		}
		metricsPort, portErr := strconv.Atoi(metricsPortStr)
		if portErr != nil {
			closeReservedListeners()
			cleanupStorageRoot()
			return nil, fmt.Errorf("parsing metrics port %q: %w", metricsPortStr, portErr)
		}

		override := collectorEndpointOverride{
			otlpAddr:       otlpAddr,
			extraOTLPAddrs: extraOTLPAddrs,
			healthAddr:     healthAddr,
			metricsHost:    metricsHost,
			metricsPort:    metricsPort,
			storageRoot:    storageRoot,
			useBQFake:      spec.useBQFake,
		}
		if spec.fakeSrv != nil {
			override.fakeGRPCURL = spec.fakeSrv.Addr()
			override.fakeRESTURL = strings.TrimRight(spec.fakeSrv.RESTURL(), "/") + "/bigquery/v2/"
		}

		rewrittenYAML, meta, err := rewriteCollectorLoopbackConfig(spec.rawYAML, spec.cfg, spec.signal, override)
		if err != nil {
			closeReservedListeners()
			cleanupStorageRoot()
			return nil, err
		}

		if attempt == 1 && spec.beforeStart != nil {
			if bErr := spec.beforeStart(meta); bErr != nil {
				closeReservedListeners()
				cleanupStorageRoot()
				return nil, bErr
			}
		}

		tempCfgFile, err := os.CreateTemp("", "bq-otel-collector-*.yaml")
		if err != nil {
			closeReservedListeners()
			cleanupStorageRoot()
			return nil, fmt.Errorf("creating temporary collector config: %w", err)
		}
		tempCfgPath := tempCfgFile.Name()
		if _, writeErr := tempCfgFile.Write(rewrittenYAML); writeErr != nil {
			_ = tempCfgFile.Close()
			closeReservedListeners()
			_ = os.Remove(tempCfgPath)
			cleanupStorageRoot()
			return nil, fmt.Errorf("writing temporary collector config: %w", writeErr)
		}
		if closeErr := tempCfgFile.Close(); closeErr != nil {
			closeReservedListeners()
			_ = os.Remove(tempCfgPath)
			cleanupStorageRoot()
			return nil, fmt.Errorf("closing temporary collector config: %w", closeErr)
		}

		reservedAddrs := make([]string, 0, 3+len(extraOTLPAddrs))
		reservedAddrs = append(reservedAddrs, otlpAddr, healthAddr, metricsAddr)
		reservedAddrs = append(reservedAddrs, extraOTLPAddrs...)

		closeReservedListeners()

		stdoutDiag, stderrDiag := diagredact.NewCollectorDiagBuffers()
		configureCollectorDiagRedactions(stdoutDiag, meta, spec.cfg.CollectorAllowLive)
		configureCollectorDiagRedactions(stderrDiag, meta, spec.cfg.CollectorAllowLive)
		diag := &diagredact.CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		stderrMatcher := newCollectorPortBindLatch(reservedAddrs)
		cmd := exec.CommandContext(ctx, spec.collectorBin, "--config="+tempCfgPath)
		cmd.Env = buildCollectorEnv(spec.maxProcs)
		cmd.Stdout = stdoutDiag
		cmd.Stderr = io.MultiWriter(stderrDiag, stderrMatcher)
		cmd.Cancel = func() error {
			stopCollectorProcess(cmd.Process)
			return nil
		}
		cmd.WaitDelay = 10 * time.Second

		if startErr := cmd.Start(); startErr != nil {
			_ = os.Remove(tempCfgPath)
			cleanupStorageRoot()
			return nil, fmt.Errorf("starting collector %q: %w", binArg, startErr)
		}

		doneCh := make(chan struct{})
		var cmdWaitErr error
		go func() {
			cmdWaitErr = cmd.Wait()
			close(doneCh)
		}()

		proc := &startedCollectorProcess{
			cmd:                cmd,
			doneCh:             doneCh,
			cmdWaitErr:         &cmdWaitErr,
			diag:               diag,
			meta:               meta,
			otlpAddr:           otlpAddr,
			healthAddr:         healthAddr,
			metricsAddr:        metricsAddr,
			tempCfg:            tempCfgPath,
			storageDir:         storageRoot,
			preserveStorageDir: preserveStorageDir,
		}

		readyErr := waitCollectorReady(ctx, doneCh, &cmdWaitErr, diag, healthAddr, meta.healthCheckPath, metricsAddr, otlpAddr, meta.hasHealthCheck)
		if readyErr == nil {
			return proc, nil
		}

		earlyExit := isCollectorEarlyExitErr(readyErr)
		proc.cleanup()
		_ = stderrMatcher.Close()
		if attempt < maxAttempts && shouldRetryCollectorStartupMatched(ctx.Err(), readyErr, earlyExit, stderrMatcher.Matched()) {
			timer := time.NewTimer(collectorPortBindRetryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		return nil, readyErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("collector startup port-bind retries exhausted (maxAttempts=%d)", maxAttempts)
}

func signalTableSchemaForContract(signal string, contract schema.Contract) *storagepb.TableSchema {
	switch signal {
	case "traces":
		return schema.SpansTableSchemaForContract(contract)
	case "metrics":
		return schema.MetricsTableSchemaForContract(contract)
	default:
		return schema.LogsTableSchemaForContract(contract)
	}
}

func rejectCollectorHealthCheckTLS(hc map[string]any, extID string, lookupEnv func(string) (string, bool)) error {
	rawTLS, hasTLS := hc["tls"]
	if !hasTLS || rawTLS == nil {
		return nil
	}
	if tlsStr, isStr := rawTLS.(string); isStr && hasUnescapedConfmapInterpolation(tlsStr) {
		resolvedTLS, rErr := resolveCollectorEnvYAMLValueWithOptions(tlsStr, "extensions."+extID+".tls", lookupEnv, true)
		if rErr != nil {
			return fmt.Errorf("resolving collector extension %q tls: %w", extID, rErr)
		}
		if resolvedTLS == nil {
			return nil
		}
		if s, ok := resolvedTLS.(string); ok && strings.TrimSpace(s) == "" {
			return nil
		}
	}
	return fmt.Errorf("collector extension %q configures tls, which is not supported by plaintext loopback health probes", extID)
}

func countActiveSignalOTLPReceivers(rawYAML []byte, signal string) int {
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil || len(doc) == 0 {
		return 1
	}
	if signal == "" {
		signal = "logs"
	}
	svc, _ := doc["service"].(map[string]any)
	pipelines, _ := svc["pipelines"].(map[string]any)
	var matched []string
	for k := range pipelines {
		if k == signal || strings.HasPrefix(k, signal+"/") {
			matched = append(matched, k)
		}
	}
	if len(matched) != 1 {
		return 1
	}
	pipe, _ := pipelines[matched[0]].(map[string]any)
	recvIDs, err := extractYAMLStringSlice(pipe["receivers"])
	if err != nil || len(recvIDs) == 0 {
		return 1
	}
	return len(recvIDs)
}

func formatCollectorExitErr(prefix string, waitErr error, diag diagredact.DiagSource) error {
	diagStr := diagredact.ReadCollectorDiag(diag)
	if waitErr == nil {
		return fmt.Errorf("%s (exit status 0): %s", prefix, diagStr)
	}
	return fmt.Errorf("%s (%w): %s", prefix, waitErr, diagStr)
}

func buildCollectorEphemeralTableSpecs(signal, exporterID string, provisionsDedupView bool, expCfg *bigqueryexporter.Config) []ephemeralTableSpec {
	if expCfg == nil {
		return nil
	}
	tableContract := schema.ContractV1
	if expCfg.Limits.OnOversize == transform.OnOversizeTruncate {
		tableContract = schema.ContractV1_1
	}
	var specs []ephemeralTableSpec
	switch signal {
	case "traces":
		specs = append(specs, ephemeralTableSpec{
			signal:              "traces",
			exporterID:          exporterID,
			table:               expCfg.Traces.Table,
			contract:            tableContract,
			provisionsDedupView: provisionsDedupView,
			destOpts: schema.DestinationOptions{
				PartitionExpirationDays: expCfg.Traces.PartitionExpirationDays,
				PartitionGranularity:    bigquery.TimePartitioningType(expCfg.Traces.PartitionGranularity),
				Clustering:              slices.Clone(expCfg.Traces.Clustering),
				RequirePartitionFilter:  expCfg.Traces.RequirePartitionFilter,
				KMSKeyName:              collectorEffectiveKMSKey(expCfg, expCfg.Traces.KMSKeyName),
				Labels:                  mergeCollectorLabels(expCfg.Labels, expCfg.Traces.Labels),
				MaxStaleness:            parseCollectorDurationOrZero(expCfg.Traces.MaxStaleness),
			},
		})
	case "metrics":
		specs = append(specs, ephemeralTableSpec{
			signal:              "metrics",
			exporterID:          exporterID,
			table:               expCfg.Metrics.Table,
			contract:            tableContract,
			provisionsDedupView: provisionsDedupView,
			destOpts: schema.DestinationOptions{
				PartitionExpirationDays: expCfg.Metrics.PartitionExpirationDays,
				PartitionGranularity:    bigquery.TimePartitioningType(expCfg.Metrics.PartitionGranularity),
				Clustering:              slices.Clone(expCfg.Metrics.Clustering),
				RequirePartitionFilter:  expCfg.Metrics.RequirePartitionFilter,
				KMSKeyName:              collectorEffectiveKMSKey(expCfg, expCfg.Metrics.KMSKeyName),
				Labels:                  mergeCollectorLabels(expCfg.Labels, expCfg.Metrics.Labels),
				MaxStaleness:            parseCollectorDurationOrZero(expCfg.Metrics.MaxStaleness),
			},
		})
	default:
		specs = append(specs, ephemeralTableSpec{
			signal:              "logs",
			exporterID:          exporterID,
			table:               expCfg.Logs.Table,
			contract:            tableContract,
			provisionsDedupView: provisionsDedupView,
			destOpts: schema.DestinationOptions{
				PartitionExpirationDays: expCfg.Logs.PartitionExpirationDays,
				PartitionGranularity:    bigquery.TimePartitioningType(expCfg.Logs.PartitionGranularity),
				Clustering:              slices.Clone(expCfg.Logs.Clustering),
				RequirePartitionFilter:  expCfg.Logs.RequirePartitionFilter,
				KMSKeyName:              collectorEffectiveKMSKey(expCfg, expCfg.Logs.KMSKeyName),
				Labels:                  mergeCollectorLabels(expCfg.Labels, expCfg.Logs.Labels),
				MaxStaleness:            parseCollectorDurationOrZero(expCfg.Logs.MaxStaleness),
			},
		})
	}
	if expCfg.Quarantine.Enabled && strings.TrimSpace(expCfg.Quarantine.Table) != "" {
		specs = append(specs, ephemeralTableSpec{
			signal:     "quarantine",
			exporterID: exporterID,
			table:      expCfg.Quarantine.Table,
			contract:   tableContract,
			destOpts: schema.DestinationOptions{
				PartitionExpirationDays: expCfg.Quarantine.PartitionExpirationDays,
				RequirePartitionFilter:  expCfg.Quarantine.RequirePartitionFilter,
				KMSKeyName:              collectorEffectiveKMSKey(expCfg, expCfg.Quarantine.KMSKeyName),
				Labels:                  mergeCollectorLabels(expCfg.Labels, expCfg.Quarantine.Labels),
				MaxStaleness:            parseCollectorDurationOrZero(expCfg.Quarantine.MaxStaleness),
			},
		})
	}
	return specs
}

func seedCollectorBQFakeTable(fakeSrv *bqfake.Server, projectID, datasetID, signal string, meta collectorRewriteMeta) error {
	if fakeSrv == nil {
		return nil
	}
	tableContract := schema.ContractV1
	if meta.effectiveLimits.OnOversize == transform.OnOversizeTruncate {
		tableContract = schema.ContractV1_1
	}
	if meta.effectiveTable == collectorTargetTable(signal) && tableContract == schema.ContractV1 {
		return nil
	}
	if seedErr := fakeSrv.SeedTable(projectID, datasetID, meta.effectiveTable, signalTableSchemaForContract(signal, tableContract)); seedErr != nil {
		return fmt.Errorf("seeding table %q in bqfake: %w", meta.effectiveTable, seedErr)
	}
	return nil
}

func resolveCollectorBinaryPath(rawBin string) (string, error) {
	bin := strings.TrimSpace(rawBin)
	if bin == "" {
		return "", errors.New("collector binary path is empty")
	}
	hasSep := strings.ContainsRune(bin, os.PathSeparator) ||
		(os.PathSeparator != '/' && strings.ContainsRune(bin, '/')) ||
		filepath.VolumeName(bin) != ""
	var candidate string
	if hasSep {
		candidate = bin
	} else {
		lookedUp, err := exec.LookPath(bin)
		if err != nil {
			if errors.Is(err, exec.ErrDot) {
				return "", fmt.Errorf("collector binary %q resolved to current working directory; specify an explicit relative path (e.g. %q): %w", rawBin, "./"+bin, err)
			}
			return "", fmt.Errorf("looking up collector binary %q in PATH: %w", rawBin, err)
		}
		candidate = lookedUp
	}
	abs, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("resolving absolute path for collector binary %q: %w", rawBin, err)
	}
	binInfo, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat collector binary %q: %w", rawBin, err)
	}
	if binInfo.IsDir() {
		return "", fmt.Errorf("collector binary %q is a directory", rawBin)
	}
	if !binInfo.Mode().IsRegular() {
		return "", fmt.Errorf("collector binary %q is not a regular file", rawBin)
	}
	if runtime.GOOS != "windows" && binInfo.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("collector binary %q is not executable", rawBin)
	}
	return abs, nil
}

func resolveCollectorConfigPath(cfgPath string) string {
	if filepath.IsAbs(cfgPath) {
		return cfgPath
	}
	if _, err := os.Stat(cfgPath); err == nil {
		return cfgPath
	}
	wd, err := os.Getwd()
	if err != nil {
		return cfgPath
	}
	dir := wd
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
			candidate := filepath.Join(dir, cfgPath)
			if _, cErr := os.Stat(candidate); cErr == nil {
				return candidate
			}
			return cfgPath
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return cfgPath
		}
		dir = parent
	}
}

func readPIDCPUSeconds(pid int) (float64, bool) {
	if pid <= 0 {
		return 0, false
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	s := string(raw)
	closeParen := strings.LastIndexByte(s, ')')
	if closeParen < 0 || closeParen+1 >= len(s) {
		return 0, false
	}
	fields := strings.Fields(s[closeParen+1:])
	if len(fields) <= 12 {
		return 0, false
	}
	utimeTicks, err := strconv.ParseUint(fields[11], 10, 64)
	if err != nil {
		return 0, false
	}
	stimeTicks, err := strconv.ParseUint(fields[12], 10, 64)
	if err != nil {
		return 0, false
	}
	return float64(utimeTicks+stimeTicks) / linuxUserHZ, true
}

func readProcPIDMemoryMB(pid int) (vmRSSMB, vmHWMMB float64, ok bool) {
	if pid <= 0 {
		return 0, 0, false
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return 0, 0, false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			vmRSSMB = parseProcStatusKBToMB(strings.TrimPrefix(line, "VmRSS:"))
		case strings.HasPrefix(line, "VmHWM:"):
			vmHWMMB = parseProcStatusKBToMB(strings.TrimPrefix(line, "VmHWM:"))
		}
	}
	if vmHWMMB < vmRSSMB {
		vmHWMMB = vmRSSMB
	}
	if vmRSSMB <= 0 && vmHWMMB <= 0 {
		return 0, 0, false
	}
	return vmRSSMB, vmHWMMB, true
}

func readPIDMemoryMB(pid int) (vmRSSMB, vmHWMMB float64, ok bool) {
	if rss, hwm, ok := readProcPIDMemoryMB(pid); ok {
		return rss, hwm, true
	}
	if pid > 0 && pid == os.Getpid() {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		sysMB := float64(ms.Sys) / (1024.0 * 1024.0)
		return sysMB, sysMB, sysMB > 0
	}
	return 0, 0, false
}

func readPIDOpenFDsFromProcRoot(procRoot string, pid int) (int, bool) {
	if pid <= 0 || procRoot == "" {
		return 0, false
	}
	entries, err := os.ReadDir(filepath.Join(procRoot, strconv.Itoa(pid), "fd"))
	if err != nil {
		return 0, false
	}
	return len(entries), true
}

func readPIDOpenFDs(pid int) (int, bool) {
	if runtime.GOOS != "linux" {
		return 0, false
	}
	return readPIDOpenFDsFromProcRoot("/proc", pid)
}

func parseProcStatusKBToMB(rawVal string) float64 {
	fields := strings.Fields(rawVal)
	if len(fields) == 0 {
		return 0
	}
	kb, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0
	}
	return float64(kb) / 1024.0
}

func cloneCollectorPreparedBatch(src collectorPreparedBatch) collectorPreparedBatch {
	out := collectorPreparedBatch{
		sourceBytes: src.sourceBytes,
		otlpBytes:   src.otlpBytes,
		recordCount: src.recordCount,
	}
	if src.logsReq != (plogotlp.ExportRequest{}) {
		dst := plog.NewLogs()
		src.logsReq.Logs().CopyTo(dst)
		out.logsReq = plogotlp.NewExportRequestFromLogs(dst)
	}
	if src.tracesReq != (ptraceotlp.ExportRequest{}) {
		dst := ptrace.NewTraces()
		src.tracesReq.Traces().CopyTo(dst)
		out.tracesReq = ptraceotlp.NewExportRequestFromTraces(dst)
	}
	if src.metricsReq != (pmetricotlp.ExportRequest{}) {
		dst := pmetric.NewMetrics()
		src.metricsReq.Metrics().CopyTo(dst)
		out.metricsReq = pmetricotlp.NewExportRequestFromMetrics(dst)
	}
	return out
}

func selectEarliestSliceKeepMask(tsNanos []int64, targetRows int) []bool {
	type slicePointRef struct {
		tsNano int64
		ord    int
	}
	refs := make([]slicePointRef, len(tsNanos))
	for i, ts := range tsNanos {
		refs[i] = slicePointRef{tsNano: ts, ord: i}
	}
	slices.SortFunc(refs, func(a, b slicePointRef) int {
		if c := cmp.Compare(a.tsNano, b.tsNano); c != 0 {
			return c
		}
		return cmp.Compare(a.ord, b.ord)
	})
	keep := make([]bool, len(tsNanos))
	for idx := 0; idx < len(refs) && idx < targetRows; idx++ {
		keep[refs[idx].ord] = true
	}
	return keep
}

func sliceCollectorPreparedBatch(src collectorPreparedBatch, signal string, targetRows int) (collectorPreparedBatch, error) {
	if targetRows <= 0 {
		return collectorPreparedBatch{}, fmt.Errorf("cannot slice collector %s batch to %d rows", signal, targetRows)
	}
	if int64(targetRows) >= src.recordCount {
		return cloneCollectorPreparedBatch(src), nil
	}
	out := cloneCollectorPreparedBatch(src)
	switch signal {
	case "traces":
		td := out.tracesReq.Traces()
		rss := td.ResourceSpans()
		var tsNanos []int64
		for i := 0; i < rss.Len(); i++ {
			sss := rss.At(i).ScopeSpans()
			for j := 0; j < sss.Len(); j++ {
				spans := sss.At(j).Spans()
				for k := 0; k < spans.Len(); k++ {
					tsNanos = append(tsNanos, spans.At(k).StartTimestamp().AsTime().UnixNano())
				}
			}
		}
		keep := selectEarliestSliceKeepMask(tsNanos, targetRows)
		curOrd := 0
		for i := 0; i < rss.Len(); i++ {
			sss := rss.At(i).ScopeSpans()
			for j := 0; j < sss.Len(); j++ {
				spans := sss.At(j).Spans()
				spans.RemoveIf(func(ptrace.Span) bool {
					keepThis := curOrd < len(keep) && keep[curOrd]
					curOrd++
					return !keepThis
				})
			}
			sss.RemoveIf(func(ss ptrace.ScopeSpans) bool {
				return ss.Spans().Len() == 0
			})
		}
		rss.RemoveIf(func(rs ptrace.ResourceSpans) bool {
			return rs.ScopeSpans().Len() == 0
		})
		out.sourceBytes = tracesSourceContentBytes(td)
		raw, err := out.tracesReq.MarshalProto()
		if err != nil {
			return collectorPreparedBatch{}, err
		}
		out.otlpBytes = int64(len(raw))
		out.recordCount = int64(td.SpanCount())
	case "logs":
		ld := out.logsReq.Logs()
		rls := ld.ResourceLogs()
		var tsNanos []int64
		for i := 0; i < rls.Len(); i++ {
			sls := rls.At(i).ScopeLogs()
			for j := 0; j < sls.Len(); j++ {
				lrs := sls.At(j).LogRecords()
				for k := 0; k < lrs.Len(); k++ {
					tsNanos = append(tsNanos, lrs.At(k).Timestamp().AsTime().UnixNano())
				}
			}
		}
		keep := selectEarliestSliceKeepMask(tsNanos, targetRows)
		curOrd := 0
		for i := 0; i < rls.Len(); i++ {
			sls := rls.At(i).ScopeLogs()
			for j := 0; j < sls.Len(); j++ {
				lrs := sls.At(j).LogRecords()
				lrs.RemoveIf(func(plog.LogRecord) bool {
					keepThis := curOrd < len(keep) && keep[curOrd]
					curOrd++
					return !keepThis
				})
			}
			sls.RemoveIf(func(sl plog.ScopeLogs) bool {
				return sl.LogRecords().Len() == 0
			})
		}
		rls.RemoveIf(func(rl plog.ResourceLogs) bool {
			return rl.ScopeLogs().Len() == 0
		})
		out.sourceBytes = logsSourceContentBytes(ld)
		raw, err := out.logsReq.MarshalProto()
		if err != nil {
			return collectorPreparedBatch{}, err
		}
		out.otlpBytes = int64(len(raw))
		out.recordCount = int64(ld.LogRecordCount())
	case "metrics":
		md := out.metricsReq.Metrics()
		rms := md.ResourceMetrics()
		var tsNanos []int64
		collectPoint := func(ts pcommon.Timestamp) {
			tsNanos = append(tsNanos, ts.AsTime().UnixNano())
		}
		for i := 0; i < rms.Len(); i++ {
			sms := rms.At(i).ScopeMetrics()
			for j := 0; j < sms.Len(); j++ {
				ms := sms.At(j).Metrics()
				for k := 0; k < ms.Len(); k++ {
					m := ms.At(k)
					switch m.Type() {
					case pmetric.MetricTypeHistogram:
						dps := m.Histogram().DataPoints()
						for l := 0; l < dps.Len(); l++ {
							collectPoint(dps.At(l).Timestamp())
						}
					case pmetric.MetricTypeGauge:
						dps := m.Gauge().DataPoints()
						for l := 0; l < dps.Len(); l++ {
							collectPoint(dps.At(l).Timestamp())
						}
					case pmetric.MetricTypeSum:
						dps := m.Sum().DataPoints()
						for l := 0; l < dps.Len(); l++ {
							collectPoint(dps.At(l).Timestamp())
						}
					case pmetric.MetricTypeSummary:
						dps := m.Summary().DataPoints()
						for l := 0; l < dps.Len(); l++ {
							collectPoint(dps.At(l).Timestamp())
						}
					case pmetric.MetricTypeExponentialHistogram:
						dps := m.ExponentialHistogram().DataPoints()
						for l := 0; l < dps.Len(); l++ {
							collectPoint(dps.At(l).Timestamp())
						}
					}
				}
			}
		}
		keep := selectEarliestSliceKeepMask(tsNanos, targetRows)
		curOrd := 0
		nextKept := func() bool {
			keepThis := curOrd < len(keep) && keep[curOrd]
			curOrd++
			return keepThis
		}
		for i := 0; i < rms.Len(); i++ {
			sms := rms.At(i).ScopeMetrics()
			for j := 0; j < sms.Len(); j++ {
				ms := sms.At(j).Metrics()
				ms.RemoveIf(func(m pmetric.Metric) bool {
					var remaining int
					switch m.Type() {
					case pmetric.MetricTypeHistogram:
						dps := m.Histogram().DataPoints()
						dps.RemoveIf(func(pmetric.HistogramDataPoint) bool {
							return !nextKept()
						})
						remaining = dps.Len()
					case pmetric.MetricTypeGauge:
						dps := m.Gauge().DataPoints()
						dps.RemoveIf(func(pmetric.NumberDataPoint) bool {
							return !nextKept()
						})
						remaining = dps.Len()
					case pmetric.MetricTypeSum:
						dps := m.Sum().DataPoints()
						dps.RemoveIf(func(pmetric.NumberDataPoint) bool {
							return !nextKept()
						})
						remaining = dps.Len()
					case pmetric.MetricTypeSummary:
						dps := m.Summary().DataPoints()
						dps.RemoveIf(func(pmetric.SummaryDataPoint) bool {
							return !nextKept()
						})
						remaining = dps.Len()
					case pmetric.MetricTypeExponentialHistogram:
						dps := m.ExponentialHistogram().DataPoints()
						dps.RemoveIf(func(pmetric.ExponentialHistogramDataPoint) bool {
							return !nextKept()
						})
						remaining = dps.Len()
					}
					return remaining == 0
				})
			}
			sms.RemoveIf(func(sm pmetric.ScopeMetrics) bool {
				return sm.Metrics().Len() == 0
			})
		}
		rms.RemoveIf(func(rm pmetric.ResourceMetrics) bool {
			return rm.ScopeMetrics().Len() == 0
		})
		out.sourceBytes = metricsSourceContentBytes(md)
		raw, err := out.metricsReq.MarshalProto()
		if err != nil {
			return collectorPreparedBatch{}, err
		}
		out.otlpBytes = int64(len(raw))
		out.recordCount = int64(md.DataPointCount())
	default:
		return collectorPreparedBatch{}, fmt.Errorf("unsupported signal %q", signal)
	}
	return out, nil
}

func stampCollectorPreparedBatchIdentity(signal string, b collectorPreparedBatch, baseTime time.Time, startSeq uint64, upstreamInsertID bool) {
	switch signal {
	case "logs":
		if b.logsReq != (plogotlp.ExportRequest{}) {
			stampFreshLogsIdentity(b.logsReq.Logs(), baseTime, startSeq, upstreamInsertID)
		}
	case "traces":
		if b.tracesReq != (ptraceotlp.ExportRequest{}) {
			stampFreshTracesIdentity(b.tracesReq.Traces(), baseTime, startSeq)
		}
	case "metrics":
		if b.metricsReq != (pmetricotlp.ExportRequest{}) {
			stampFreshMetricsIdentity(b.metricsReq.Metrics(), baseTime, startSeq)
		}
	}
}

func stampCollectorPreparedBatchTreeEpoch(
	signal string,
	b collectorPreparedBatch,
	baseTime time.Time,
	treeStride, treeDelta uint64,
	fallbackSeq *atomic.Uint64,
	upstreamInsertID bool,
) {
	switch signal {
	case "logs":
		if b.logsReq != (plogotlp.ExportRequest{}) {
			stampLogsTreeEpoch(b.logsReq.Logs(), baseTime, treeStride, treeDelta, fallbackSeq, upstreamInsertID)
		}
	case "traces":
		if b.tracesReq != (ptraceotlp.ExportRequest{}) {
			stampTracesTreeEpoch(b.tracesReq.Traces(), baseTime, treeStride, treeDelta, fallbackSeq)
		}
	case "metrics":
		if b.metricsReq != (pmetricotlp.ExportRequest{}) {
			stampMetricsTreeEpoch(b.metricsReq.Metrics(), baseTime, treeStride, treeDelta, fallbackSeq)
		}
	}
}

func dialCollectorOTLPClient(otlpAddr string) (*grpc.ClientConn, error) {
	return grpc.NewClient(
		otlpAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(math.MaxInt32)),
	)
}

// connectCollectorOTLPClient eagerly establishes the persistent OTLP gRPC
// HTTP/2 connection before FD and goroutine baselines are sampled so the
// harness's own client socket and server transport goroutines are not miscounted
// as post-restart leaks. Best-effort with a bounded timeout.
func connectCollectorOTLPClient(ctx context.Context, conn *grpc.ClientConn, timeout time.Duration) {
	if conn == nil {
		return
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn.ResetConnectBackoff()
	conn.Connect()
	for {
		state := conn.GetState()
		if state == connectivity.Ready || state == connectivity.Shutdown {
			return
		}
		if state == connectivity.Idle {
			conn.Connect()
		}
		if !conn.WaitForStateChange(waitCtx, state) {
			return
		}
	}
}

func scrapeCollectorMetricsWithRetry(
	ctx context.Context,
	httpClient *http.Client,
	metricsAddr, signal, exporterID string,
	maxAttempts int,
) (collectorMetricsSample, error) {
	if maxAttempts <= 0 {
		maxAttempts = 1
	}
	var (
		sample collectorMetricsSample
		err    error
	)
	for attempt := range maxAttempts {
		if ctx.Err() != nil {
			return collectorMetricsSample{}, ctx.Err()
		}
		sample, err = scrapeCollectorMetrics(ctx, httpClient, metricsAddr, signal, exporterID)
		if err == nil {
			return sample, nil
		}
		if isNonRetryableScrapeError(err) {
			return collectorMetricsSample{}, err
		}
		if attempt < maxAttempts-1 {
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return collectorMetricsSample{}, ctx.Err()
			case <-timer.C:
			}
		}
	}
	return sample, err
}

func newCollectorBatchBuilder(cfg RunnerConfig, signal string) (func(int) (collectorPreparedBatch, error), error) {
	return newCollectorBatchBuilderWithSeed(cfg, signal, 0)
}

func newCollectorBatchBuilderWithSeed(cfg RunnerConfig, signal string, seed uint64) (func(int) (collectorPreparedBatch, error), error) {
	gen := NewGenerator(GeneratorConfig{
		Seed:             seed,
		BaseTime:         benchmarkGeneratorBaseTime(cfg),
		WorkloadProfile:  cfg.WorkloadProfile,
		PayloadBytes:     cfg.PayloadBytes,
		UniquePayloads:   cfg.UniquePayloads,
		PlantSecrets:     cfg.Redaction || cfg.PlantSecrets,
		ResourceAttrs:    cfg.ResourceAttrs,
		UpstreamInsertID: cfg.UpstreamInsertID,
	})
	switch signal {
	case "logs":
		return func(n int) (collectorPreparedBatch, error) {
			ld := gen.LogsBatch(n)
			if cfg.UpstreamInsertID && cfg.WorkloadProfile != WorkloadProfileAccessLogs {
				populateLogsUpstreamInsertIDPlaceholder(ld)
			}
			srcBytes := logsSourceContentBytes(ld)
			req := plogotlp.NewExportRequestFromLogs(ld)
			raw, err := req.MarshalProto()
			if err != nil {
				return collectorPreparedBatch{}, err
			}
			return collectorPreparedBatch{
				logsReq:     req,
				sourceBytes: srcBytes,
				otlpBytes:   int64(len(raw)),
				recordCount: int64(ld.LogRecordCount()),
			}, nil
		}, nil
	case "traces":
		return func(n int) (collectorPreparedBatch, error) {
			td := gen.TracesBatch(n)
			srcBytes := tracesSourceContentBytes(td)
			req := ptraceotlp.NewExportRequestFromTraces(td)
			raw, err := req.MarshalProto()
			if err != nil {
				return collectorPreparedBatch{}, err
			}
			return collectorPreparedBatch{
				tracesReq:   req,
				sourceBytes: srcBytes,
				otlpBytes:   int64(len(raw)),
				recordCount: int64(td.SpanCount()),
			}, nil
		}, nil
	case "metrics":
		return func(n int) (collectorPreparedBatch, error) {
			md := gen.MetricsBatch(n)
			srcBytes := metricsSourceContentBytes(md)
			req := pmetricotlp.NewExportRequestFromMetrics(md)
			raw, err := req.MarshalProto()
			if err != nil {
				return collectorPreparedBatch{}, err
			}
			return collectorPreparedBatch{
				metricsReq:  req,
				sourceBytes: srcBytes,
				otlpBytes:   int64(len(raw)),
				recordCount: int64(md.DataPointCount()),
			}, nil
		}, nil
	default:
		return nil, fmt.Errorf("unsupported signal %q", signal)
	}
}

func buildCollectorEnv(maxProcs int) []string {
	base := os.Environ()
	if maxProcs <= 0 {
		return base
	}
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if runtime.GOOS == "windows" {
			if strings.EqualFold(k, "GOMAXPROCS") {
				continue
			}
		} else if k == "GOMAXPROCS" {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, fmt.Sprintf("GOMAXPROCS=%d", maxProcs))
	return out
}

// refuseCollectorRedirects prevents local collector probe and metrics clients
// from following HTTP redirects to unintended destinations.
func refuseCollectorRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newCollectorHTTPClient(timeout time.Duration, transport http.RoundTripper) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: refuseCollectorRedirects,
	}
}

func newCollectorMetricsHTTPClient() (*http.Client, *http.Transport) {
	var metricsTransport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		metricsTransport = base.Clone()
	} else {
		metricsTransport = &http.Transport{}
	}
	metricsTransport.MaxConnsPerHost = 1
	metricsTransport.MaxIdleConnsPerHost = 1
	return newCollectorHTTPClient(2*time.Second, metricsTransport), metricsTransport
}

// sanitizedHTTPProbeError wraps HTTP probe errors with an allowlisted
// URL-free message while preserving the underlying error chain for
// errors.Is / errors.As (with any *url.Error wrappers stripped).
type sanitizedHTTPProbeError struct {
	op       string
	cause    error
	fixedMsg string
}

func (e *sanitizedHTTPProbeError) Error() string {
	msg := e.fixedMsg
	if msg == "" {
		msg = safeHTTPProbeErrorText(e.cause)
	}
	if e.op != "" {
		return e.op + ": " + msg
	}
	return msg
}

func (e *sanitizedHTTPProbeError) Unwrap() error {
	return e.cause
}

func unwrapURLErrors(err error) (op string, cause error) {
	var uerr *url.Error
	for errors.As(err, &uerr) && uerr != nil {
		if op == "" {
			op = uerr.Op
		}
		if uerr.Err == nil {
			return op, errors.New("request failed")
		}
		err = uerr.Err
		uerr = nil
	}
	return op, err
}

func isMalformedRedirectLocationError(err error) bool {
	for cur := err; cur != nil; cur = errors.Unwrap(cur) {
		if strings.HasPrefix(cur.Error(), "failed to parse Location header ") {
			return true
		}
	}
	return false
}

func isMalformedHTTPResponseError(err error) bool {
	for cur := err; cur != nil; cur = errors.Unwrap(cur) {
		msg := cur.Error()
		if strings.HasPrefix(msg, "malformed HTTP ") ||
			strings.HasPrefix(msg, "malformed MIME header") {
			return true
		}
	}
	return false
}

func safeHTTPProbeErrorText(cause error) string {
	switch {
	case errors.Is(cause, context.Canceled):
		return context.Canceled.Error()
	case errors.Is(cause, context.DeadlineExceeded):
		return context.DeadlineExceeded.Error()
	case errors.Is(cause, io.EOF):
		return io.EOF.Error()
	case errors.Is(cause, io.ErrUnexpectedEOF):
		return io.ErrUnexpectedEOF.Error()
	case errors.Is(cause, http.ErrSchemeMismatch):
		return http.ErrSchemeMismatch.Error()
	}
	var netErr *net.OpError
	if errors.As(cause, &netErr) && netErr != nil {
		return netErr.Error()
	}
	if isMalformedRedirectLocationError(cause) {
		return "refused redirect with invalid Location header"
	}
	if isMalformedHTTPResponseError(cause) {
		return "malformed HTTP response"
	}
	return "request failed"
}

func sanitizeHTTPProbeError(err error) error {
	if err == nil {
		return nil
	}
	op, cause := unwrapURLErrors(err)
	return &sanitizedHTTPProbeError{op: op, cause: cause}
}

func probeHTTPOK(ctx context.Context, httpClient *http.Client, rawURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		_, cause := unwrapURLErrors(err)
		return &sanitizedHTTPProbeError{
			op:       "parse",
			cause:    cause,
			fixedMsg: "invalid probe URL",
		}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return sanitizeHTTPProbeError(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxCollectorDiscardBytes))
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		return fmt.Errorf("refused redirect status %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func normalizeHealthCheckPath(healthPath string) string {
	p := strings.TrimSpace(healthPath)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

func isDefaultHealthCheckPath(pathOnly string) bool {
	switch strings.ToLower(strings.TrimRight(pathOnly, "/")) {
	case "", "/healthz", "/health", "/healthcheck", "/health_check", "/healthy",
		"/readyz", "/livez", "/ready", "/live", "/alive", "/status", "/ping", "/metrics":
		return true
	default:
		return false
	}
}

func isCommonHealthCheckWord(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "false", "null", "none",
		"error", "warn", "info", "debug",
		"check", "otel", "status", "health",
		"ready", "live", "metrics", "ping",
		"verbose", "format", "json", "text", "yaml",
		"collector", "otelcol", "service", "server", "client",
		"internal", "public", "private", "local", "system", "admin",
		"exporter", "receiver", "processor", "extension", "pipeline",
		"telemetry", "traces", "logs", "spans", "batch", "queue",
		"probe", "monitor", "bigquery", "http", "grpc",
		"endpoint", "version", "config":
		return true
	default:
		return false
	}
}

// healthCheckDiagSecrets extracts non-default health-check path and query
// components for plain-literal scrubbing from collector diagnostic logs
// without adding generic defaults or ordinary log words.
func healthCheckDiagSecrets(rawPath string) []string {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return nil
	}
	normalized := normalizeHealthCheckPath(trimmed)
	pathOnly := normalized
	var rawQuery, rawFrag string
	if hashIdx := strings.IndexByte(pathOnly, '#'); hashIdx >= 0 {
		rawFrag = pathOnly[hashIdx+1:]
		pathOnly = pathOnly[:hashIdx]
	}
	if qIdx := strings.IndexByte(pathOnly, '?'); qIdx >= 0 {
		rawQuery = pathOnly[qIdx+1:]
		pathOnly = pathOnly[:qIdx]
	}
	defaultPath := isDefaultHealthCheckPath(pathOnly)
	if defaultPath && rawQuery == "" && rawFrag == "" {
		return nil
	}

	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		if len(s) < 4 {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	addToken := func(s string) {
		if len(s) < 4 || isCommonHealthCheckWord(s) {
			return
		}
		add(s)
	}
	addPathForms := func(p string) {
		if p == "" || isDefaultHealthCheckPath(p) {
			return
		}
		add(p)
		noTrail := strings.TrimRight(p, "/")
		if noTrail != "" && !isDefaultHealthCheckPath(noTrail) {
			add(noTrail)
			addToken(strings.TrimPrefix(noTrail, "/"))
		}
		for seg := range strings.SplitSeq(noTrail, "/") {
			if seg == "" || isDefaultHealthCheckPath("/"+seg) {
				continue
			}
			addToken(seg)
		}
	}

	if strings.ContainsAny(trimmed, "/?#=&") {
		add(trimmed)
	} else {
		addToken(trimmed)
	}
	add(normalized)
	if !defaultPath {
		addPathForms(pathOnly)
		if unescaped, err := url.PathUnescape(pathOnly); err == nil && unescaped != pathOnly {
			addPathForms(unescaped)
		}
		if escaped := (&url.URL{Path: pathOnly}).EscapedPath(); escaped != "" && escaped != pathOnly {
			addPathForms(escaped)
		}
	}
	if rawQuery != "" {
		if strings.ContainsAny(rawQuery, "=&") {
			add(rawQuery)
		} else {
			addToken(rawQuery)
		}
		q, _ := url.ParseQuery(rawQuery)
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			for _, val := range q[k] {
				addToken(val)
			}
		}
		for part := range strings.SplitSeq(rawQuery, "&") {
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				add(part)
				addToken(part[eq+1:])
			} else {
				addToken(part)
				if decPart, err := url.QueryUnescape(part); err == nil {
					addToken(decPart)
				}
			}
		}
	}
	if rawFrag != "" {
		if strings.ContainsAny(rawFrag, "=&") {
			add(rawFrag)
		} else {
			addToken(rawFrag)
		}
		for part := range strings.SplitSeq(rawFrag, "&") {
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				add(part)
				rawVal := part[eq+1:]
				addToken(rawVal)
				if decVal, err := url.PathUnescape(rawVal); err == nil {
					addToken(decVal)
				}
				if decVal, err := url.QueryUnescape(rawVal); err == nil {
					addToken(decVal)
				}
			} else {
				addToken(part)
				if decPart, err := url.PathUnescape(part); err == nil {
					addToken(decPart)
				}
				if decPart, err := url.QueryUnescape(part); err == nil {
					addToken(decPart)
				}
			}
		}
	}
	return out
}

func configureCollectorDiagRedactions(d *diagredact.BoundedDiagBuffer, meta collectorRewriteMeta, allowLive bool) {
	if meta.activeExporterDiagnosticID == diagredact.InterpolatedExporterPlaceholder && meta.activeExporterID != "" {
		d.SetExporterIDRedaction(meta.activeExporterID)
	}
	diagSecrets := slices.Clone(meta.rawCredentialSecrets)
	if allowLive {
		diagSecrets = append(diagSecrets, diagredact.CollectEndpointURLSecrets(meta.effectiveEndpoint)...)
		for _, s := range []string{
			string(meta.effectiveEndpoint.TLS.KeyPem),
			meta.effectiveEndpoint.TLS.KeyFile,
			string(meta.effectiveEndpoint.TLS.TPMConfig.Auth),
			string(meta.effectiveEndpoint.TLS.TPMConfig.OwnerAuth),
		} {
			if s != "" {
				diagSecrets = append(diagSecrets, s)
			}
		}
	}
	plainLiterals := healthCheckDiagSecrets(meta.healthCheckPath)
	d.SetCredentialRedactionsWithFilesAndLiterals(meta.effectiveCredentials, meta.adcCredentialPaths, diagSecrets, plainLiterals)
}

func stopCollectorProcess(p *os.Process) (killed bool) {
	if p == nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return p.Kill() == nil
	}
	err := p.Signal(syscall.SIGTERM)
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
		return false
	}
	return p.Kill() == nil
}

func finalizeCollectorShutdown(
	proc *os.Process,
	doneCh <-chan struct{},
	cmdWaitErr *error,
	ctxErr error,
	diag diagredact.DiagSource,
) (childDone bool, err error) {
	var killedByShutdown bool
	select {
	case <-doneCh:
		childDone = true
	default:
	}
	if !childDone {
		killedByShutdown = stopCollectorProcess(proc)
		shutdownTimer := time.NewTimer(collectorShutdownTimeout)
		defer shutdownTimer.Stop()
		select {
		case <-doneCh:
			childDone = true
		case <-shutdownTimer.C:
			if proc != nil {
				_ = proc.Kill()
			}
			<-doneCh
			return true, fmt.Errorf("collector did not exit within %s after SIGTERM: %s", collectorShutdownTimeout, diagredact.ReadCollectorDiag(diag))
		}
	}

	var waitErr error
	if cmdWaitErr != nil {
		waitErr = *cmdWaitErr
	}
	if waitErr != nil && ctxErr == nil && !killedByShutdown {
		return true, fmt.Errorf("collector exited with error (%w): %s", waitErr, diagredact.ReadCollectorDiag(diag))
	}
	return true, nil
}

func probeCollectorReady(ctx context.Context, httpClient *http.Client, healthAddr, healthPath, metricsAddr, otlpAddr string, hasHealthCheck bool) error {
	probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()

	if hasHealthCheck {
		hcPath := normalizeHealthCheckPath(healthPath)
		if err := probeHTTPOK(probeCtx, httpClient, "http://"+healthAddr+hcPath); err != nil {
			return fmt.Errorf("healthz probe (%s): %w", healthAddr, err)
		}
	}
	if metricsAddr != "" {
		if err := probeHTTPOK(probeCtx, httpClient, "http://"+metricsAddr+"/metrics"); err != nil {
			return fmt.Errorf("metrics probe (%s/metrics): %w", metricsAddr, err)
		}
	}

	dialer := net.Dialer{Timeout: 500 * time.Millisecond}
	conn, err := dialer.DialContext(probeCtx, "tcp", otlpAddr)
	if err != nil {
		return fmt.Errorf("otlp probe (%s): %w", otlpAddr, err)
	}
	_ = conn.Close()
	return nil
}

func waitCollectorReady(ctx context.Context, doneCh <-chan struct{}, waitErr *error, diag diagredact.DiagSource, healthAddr, healthPath, metricsAddr, otlpAddr string, hasHealthCheck bool) error {
	return waitCollectorReadyWithTimeout(
		ctx, doneCh, waitErr, diag,
		healthAddr, healthPath, metricsAddr, otlpAddr, hasHealthCheck,
		collectorStartupTimeout,
	)
}

func waitCollectorReadyWithTimeout(
	ctx context.Context,
	doneCh <-chan struct{},
	waitErr *error,
	diag diagredact.DiagSource,
	healthAddr, healthPath, metricsAddr, otlpAddr string,
	hasHealthCheck bool,
	timeout time.Duration,
) error {
	httpClient := newCollectorHTTPClient(500*time.Millisecond, nil)
	defer httpClient.CloseIdleConnections()

	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	exitErr := func() error {
		var wErr error
		if waitErr != nil {
			wErr = *waitErr
		}
		return formatCollectorExitErr("collector exited before becoming ready", wErr, diag)
	}

	var lastProbeErr error
	for {
		probeErr := probeCollectorReady(ctx, httpClient, healthAddr, healthPath, metricsAddr, otlpAddr, hasHealthCheck)
		if probeErr == nil {
			return nil
		}
		if lastProbeErr == nil || ctx.Err() == nil {
			lastProbeErr = probeErr
		}
		select {
		case <-doneCh:
			return exitErr()
		case <-ctx.Done():
			return fmt.Errorf("waiting for collector readiness on %s (last probe error: %s): %w", otlpAddr, lastProbeErr.Error(), ctx.Err())
		case <-ticker.C:
			if ctx.Err() != nil {
				return fmt.Errorf("waiting for collector readiness on %s (last probe error: %s): %w", otlpAddr, lastProbeErr.Error(), ctx.Err())
			}
			select {
			case <-doneCh:
				return exitErr()
			default:
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out after %s waiting for collector readiness on %s (last probe error: %s): %s", timeout, otlpAddr, lastProbeErr.Error(), diagredact.ReadCollectorDiag(diag))
			}
		}
	}
}

func parsePromLabels(raw string) map[string]string {
	labels := make(map[string]string)
	i := 0
	n := len(raw)
	for i < n {
		for i < n && (raw[i] == ',' || raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		eq := strings.IndexByte(raw[i:], '=')
		if eq < 0 {
			break
		}
		key := strings.TrimSpace(raw[i : i+eq])
		i += eq + 1
		if i >= n || raw[i] != '"' {
			break
		}
		i++
		var val strings.Builder
		for i < n {
			ch := raw[i]
			i++
			if ch == '\\' && i < n {
				esc := raw[i]
				i++
				switch esc {
				case 'n':
					val.WriteByte('\n')
				case 't':
					val.WriteByte('\t')
				default:
					val.WriteByte(esc)
				}
				continue
			}
			if ch == '"' {
				break
			}
			val.WriteByte(ch)
		}
		if key != "" {
			labels[key] = val.String()
		}
	}
	return labels
}

func parsePromExpositionLine(line string) (string, map[string]string, float64, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil, 0, false
	}
	var name string
	var labels map[string]string
	var rest string
	if openIdx := strings.IndexByte(line, '{'); openIdx >= 0 {
		name = strings.TrimSpace(line[:openIdx])
		closeIdx := -1
		inQuotes := false
		for i := openIdx + 1; i < len(line); i++ {
			ch := line[i]
			if ch == '\\' && inQuotes {
				i++
				continue
			}
			if ch == '"' {
				inQuotes = !inQuotes
				continue
			}
			if ch == '}' && !inQuotes {
				closeIdx = i
				break
			}
		}
		if closeIdx < 0 {
			return "", nil, 0, false
		}
		labels = parsePromLabels(line[openIdx+1 : closeIdx])
		rest = strings.TrimSpace(line[closeIdx+1:])
	} else {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return "", nil, 0, false
		}
		name = fields[0]
		rest = fields[1]
	}
	valFields := strings.Fields(rest)
	if len(valFields) == 0 || name == "" {
		return "", nil, 0, false
	}
	val, err := strconv.ParseFloat(valFields[0], 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
		return "", nil, 0, false
	}
	return name, labels, val, true
}

func exporterMetricSignalLabel(signal string) string {
	if signal == "traces" {
		return schema.SignalSpans
	}
	return signal
}

func exporterHelperSignalSuffix(signal string) string {
	switch signal {
	case "traces":
		return "spans"
	case "logs":
		return "log_records"
	case "metrics":
		return "metric_points"
	default:
		return ""
	}
}

func matchesSignalLabel(labels map[string]string, signal string) bool {
	if len(labels) == 0 {
		return true
	}
	sig := labels["signal"]
	return sig == "" || sig == exporterMetricSignalLabel(signal)
}

func matchesExporterLabel(labels map[string]string, activeExporterID string) bool {
	exp := labels["exporter"]
	return exp == "" ||
		(activeExporterID != "" && sameComponentID(exp, activeExporterID)) ||
		(activeExporterID == "" && isBigQueryComponentID(exp))
}

func parseCollectorPrometheusMetrics(body, signal, exporterID string) collectorMetricsSample {
	var s collectorMetricsSample
	helperSuffix := exporterHelperSignalSuffix(signal)
	var sentMetricName, sendFailedMetricName, enqueueFailedMetricName string
	if helperSuffix != "" {
		sentMetricName = "otelcol_exporter_sent_" + helperSuffix
		sendFailedMetricName = "otelcol_exporter_send_failed_" + helperSuffix
		enqueueFailedMetricName = "otelcol_exporter_enqueue_failed_" + helperSuffix
	}
	for line := range strings.SplitSeq(body, "\n") {
		rawName, labels, val, ok := parsePromExpositionLine(line)
		if !ok {
			continue
		}
		name := strings.TrimSuffix(rawName, "_total")
		switch name {
		case "otelcol_exporter_bigquery_acknowledged_rows":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.AcknowledgedRows += int64(math.Round(val))
				s.HasExporterSeries = true
			}
		case "otelcol_exporter_bigquery_rejected_rows":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				n := int64(math.Round(val))
				s.Telemetry.RejectedRows += n
				switch labels["reason"] {
				case "request_permanent":
					s.RejectedRequestPermanent += n
				case "row_error":
					s.RejectedRowError += n
				case "offload_permanent":
					s.RejectedOffloadPermanent += n
				}
			}
		case "otelcol_exporter_bigquery_quarantined_rows":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.QuarantinedRows += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_retries":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.Retries += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_append_bytes":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.AppendBytesTotal += int64(math.Round(val))
				s.HasAppendBytesMetric = true
			}
		case "otelcol_exporter_bigquery_append_result_wait_count":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				if val > 0 {
					s.Telemetry.AppendWaitCount += uint64(math.Round(val))
				}
			}
		case "otelcol_exporter_bigquery_append_result_wait_sum":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.AppendWaitSumSeconds += val
			}
		case "otelcol_exporter_bigquery_redacted_values":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				n := int64(math.Round(val))
				s.Telemetry.RedactedValuesTotal += n
				mt := labels["match_type"]
				if mt != "" {
					if s.Telemetry.RedactedByMatchType == nil {
						s.Telemetry.RedactedByMatchType = make(map[string]int64)
					}
					s.Telemetry.RedactedByMatchType[mt] += n
				}
			}
		case "otelcol_exporter_bigquery_offloaded_payloads":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.OffloadedPayloads += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_offloaded_bytes":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.OffloadedBytes += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_offload_dedup_hits":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.OffloadDedupHits += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_backpressure_level":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				lvl := round2(val)
				if lvl > s.Telemetry.BackpressureLevel {
					s.Telemetry.BackpressureLevel = lvl
				}
			}
		case "otelcol_exporter_bigquery_effective_request_bytes":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				eff := int64(math.Round(val))
				if eff > 0 {
					s.Telemetry.EffectiveRequestBytes = eff
				}
			}
		case "otelcol_exporter_bigquery_backpressure_events":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				trig := labels["trigger"]
				if trig == "" {
					trig = "unknown"
				}
				if s.Telemetry.BackpressureEvents == nil {
					s.Telemetry.BackpressureEvents = make(map[string]int64)
				}
				s.Telemetry.BackpressureEvents[trig] += int64(math.Round(val))
			}
		case "otelcol_exporter_queue_size":
			if matchesExporterLabel(labels, exporterID) {
				s.QueueSize += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_inflight_requests":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.InflightRequests += int64(math.Round(val))
				s.HasExporterSeries = true
			}
		case "otelcol_exporter_bigquery_unresolved_results":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.UnresolvedResults += int64(math.Round(val))
				s.HasExporterSeries = true
			}
		case sentMetricName:
			if sentMetricName != "" && matchesExporterLabel(labels, exporterID) {
				s.Sent += int64(math.Round(val))
				s.HasSentMetric = true
			}
		case sendFailedMetricName:
			if sendFailedMetricName != "" && matchesExporterLabel(labels, exporterID) {
				s.SendFailed += int64(math.Round(val))
			}
		case enqueueFailedMetricName:
			if enqueueFailedMetricName != "" && matchesExporterLabel(labels, exporterID) {
				s.EnqueueFailed += int64(math.Round(val))
			}
		case "otelcol_process_runtime_heap_alloc_bytes":
			if val >= 0 {
				s.HeapAllocBytes = uint64(math.Round(val))
			}
		case "otelcol_process_memory_rss":
			if val > 0 {
				s.MemoryRSSBytes = uint64(math.Round(val))
			}
		case "go_goroutines", "process_runtime_go_goroutines", "otelcol_process_runtime_go_goroutines":
			if val >= 0 {
				s.Goroutines = int(math.Round(val))
				s.HasGoroutines = true
			}
		}
	}
	if s.HasExporterSeries {
		s.Telemetry.UnresolvedResults = int64Ptr(s.UnresolvedResults)
	}
	rawWaitSum := s.Telemetry.AppendWaitSumSeconds
	s.Telemetry.appendWaitSumSecondsRaw = rawWaitSum
	s.Telemetry.hasRawAppendWaitSum = true
	if s.Telemetry.AppendWaitCount > 0 {
		s.Telemetry.AppendWaitMeanMs = round2((rawWaitSum * 1000.0) / float64(s.Telemetry.AppendWaitCount))
	}
	s.Telemetry.AppendWaitSumSeconds = round2(rawWaitSum)
	return s
}

func diffCollectorTelemetry(before, after collectorMetricsSample) (TelemetrySnapshot, int64) {
	var waitCount uint64
	if after.Telemetry.AppendWaitCount > before.Telemetry.AppendWaitCount {
		waitCount = after.Telemetry.AppendWaitCount - before.Telemetry.AppendWaitCount
	}
	waitSumSec := max(0.0, after.Telemetry.rawAppendWaitSumSeconds()-before.Telemetry.rawAppendWaitSumSeconds())
	var waitMeanMs float64
	if waitCount > 0 {
		waitMeanMs = round2((waitSumSec * 1000.0) / float64(waitCount))
	}

	var redactedByType map[string]int64
	for k, v := range after.Telemetry.RedactedByMatchType {
		d := v - before.Telemetry.RedactedByMatchType[k]
		if d > 0 {
			if redactedByType == nil {
				redactedByType = make(map[string]int64)
			}
			redactedByType[k] = d
		}
	}

	var bpEvents map[string]int64
	for k, v := range after.Telemetry.BackpressureEvents {
		d := v - before.Telemetry.BackpressureEvents[k]
		if d > 0 {
			if bpEvents == nil {
				bpEvents = make(map[string]int64)
			}
			bpEvents[k] = d
		}
	}

	var unresolved *int64
	if after.Telemetry.UnresolvedResults != nil {
		unresolved = int64Ptr(*after.Telemetry.UnresolvedResults)
	}

	deltaSendFailed := max(int64(0), after.SendFailed-before.SendFailed)
	return TelemetrySnapshot{
		AcknowledgedRows:        max(int64(0), after.Telemetry.AcknowledgedRows-before.Telemetry.AcknowledgedRows),
		RejectedRows:            max(int64(0), after.Telemetry.RejectedRows-before.Telemetry.RejectedRows),
		QuarantinedRows:         max(int64(0), after.Telemetry.QuarantinedRows-before.Telemetry.QuarantinedRows),
		Retries:                 max(int64(0), after.Telemetry.Retries-before.Telemetry.Retries),
		UnresolvedResults:       unresolved,
		AppendBytesTotal:        max(int64(0), after.Telemetry.AppendBytesTotal-before.Telemetry.AppendBytesTotal),
		AppendWaitCount:         waitCount,
		AppendWaitSumSeconds:    round2(waitSumSec),
		AppendWaitMeanMs:        waitMeanMs,
		RedactedValuesTotal:     max(int64(0), after.Telemetry.RedactedValuesTotal-before.Telemetry.RedactedValuesTotal),
		RedactedByMatchType:     redactedByType,
		OffloadedPayloads:       max(int64(0), after.Telemetry.OffloadedPayloads-before.Telemetry.OffloadedPayloads),
		OffloadedBytes:          max(int64(0), after.Telemetry.OffloadedBytes-before.Telemetry.OffloadedBytes),
		OffloadDedupHits:        max(int64(0), after.Telemetry.OffloadDedupHits-before.Telemetry.OffloadDedupHits),
		BackpressureLevel:       after.Telemetry.BackpressureLevel,
		EffectiveRequestBytes:   after.Telemetry.EffectiveRequestBytes,
		BackpressureEvents:      bpEvents,
		appendWaitSumSecondsRaw: waitSumSec,
		hasRawAppendWaitSum:     true,
	}, deltaSendFailed
}

// nonRetryableScrapeError marks deterministic local collector metrics scrape
// failures (such as a refused 3xx redirect or an oversized response body) that
// will not recover on short-interval retry polling.
type nonRetryableScrapeError struct {
	err error
}

func (e *nonRetryableScrapeError) Error() string {
	return e.err.Error()
}

func (e *nonRetryableScrapeError) Unwrap() error {
	return e.err
}

func isNonRetryableScrapeError(err error) bool {
	var target *nonRetryableScrapeError
	return errors.As(err, &target)
}

func scrapeCollectorMetrics(ctx context.Context, httpClient *http.Client, metricsAddr, signal, exporterID string) (collectorMetricsSample, error) {
	scrapeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(scrapeCtx, http.MethodGet, "http://"+metricsAddr+"/metrics", http.NoBody)
	if err != nil {
		_, cause := unwrapURLErrors(err)
		return collectorMetricsSample{}, fmt.Errorf(
			"building collector metrics request: %w",
			&sanitizedHTTPProbeError{op: "parse", cause: cause, fixedMsg: "invalid metrics URL"},
		)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		sanitized := sanitizeHTTPProbeError(err)
		scrapeErr := fmt.Errorf("scraping collector metrics from %s: %w", metricsAddr, sanitized)
		if isMalformedRedirectLocationError(sanitized) {
			return collectorMetricsSample{}, &nonRetryableScrapeError{err: scrapeErr}
		}
		return collectorMetricsSample{}, scrapeErr
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxCollectorDiscardBytes))
		statusErr := fmt.Errorf("scraping collector metrics from %s: unexpected status %d", metricsAddr, resp.StatusCode)
		if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
			return collectorMetricsSample{}, &nonRetryableScrapeError{err: statusErr}
		}
		return collectorMetricsSample{}, statusErr
	}
	limit := collectorMetricsScrapeLimit
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return collectorMetricsSample{}, fmt.Errorf("reading collector metrics body: %w", err)
	}
	if int64(len(bodyBytes)) > limit {
		return collectorMetricsSample{}, &nonRetryableScrapeError{
			err: fmt.Errorf(
				"reading collector metrics body from %s: response exceeds maximum size of %d bytes",
				metricsAddr,
				limit,
			),
		}
	}
	return parseCollectorPrometheusMetrics(string(bodyBytes), signal, exporterID), nil
}

func drainCollectorPipeline(
	ctx context.Context,
	httpClient *http.Client,
	metricsAddr, signal, exporterID string,
	baseline collectorMetricsSample,
	expectedSubmitted int64,
	timeout time.Duration,
	doneCh <-chan struct{},
	waitErr *error,
	diag diagredact.DiagSource,
) (collectorMetricsSample, error) {
	sample, _, err := drainCollectorPipelineWithUnique(
		ctx, httpClient, metricsAddr, signal, exporterID,
		baseline, expectedSubmitted, timeout, doneCh, waitErr, diag,
		0, nil, 0, 0,
	)
	return sample, err
}

func computeCollectorDrainAccounted(
	baseline, cur collectorMetricsSample,
	deltaTelem TelemetrySnapshot,
	deltaSendFailed int64,
	uniqueAckedBefore int64,
	uniqueAckedFn func() int64,
) int64 {
	deltaReqPerm := max(int64(0), cur.RejectedRequestPermanent-baseline.RejectedRequestPermanent)
	deltaSent := max(int64(0), cur.Sent-baseline.Sent)
	deltaEnqueueFailed := max(int64(0), cur.EnqueueFailed-baseline.EnqueueFailed)

	nonPermRejected := max(int64(0), deltaTelem.RejectedRows-deltaReqPerm)
	exporterAccounted := deltaTelem.AcknowledgedRows + nonPermRejected + deltaSendFailed + deltaEnqueueFailed
	if cur.HasSentMetric {
		helperAccounted := deltaSent + deltaSendFailed + deltaEnqueueFailed
		exporterAccounted = min(exporterAccounted, helperAccounted)
	}
	if uniqueAckedFn != nil {
		rawUnique := uniqueAckedFn()
		if rawUnique == math.MaxInt64 {
			return exporterAccounted
		}
		uniqueAccounted := max(int64(0), rawUnique-uniqueAckedBefore) + nonPermRejected + deltaSendFailed + deltaEnqueueFailed
		return min(exporterAccounted, uniqueAccounted)
	}
	return exporterAccounted
}

func drainCollectorPipelineWithUnique(
	ctx context.Context,
	httpClient *http.Client,
	metricsAddr, signal, exporterID string,
	baseline collectorMetricsSample,
	expectedSubmitted int64,
	timeout time.Duration,
	doneCh <-chan struct{},
	waitErr *error,
	diag diagredact.DiagSource,
	uniqueAckedBefore int64,
	uniqueAckedFn func() int64,
	batchTimeout time.Duration,
	batchSendSize int,
) (collectorMetricsSample, time.Duration, error) {
	return drainCollectorPipelineWithBatchWait(
		ctx, httpClient, metricsAddr, signal, exporterID,
		baseline, expectedSubmitted, timeout, doneCh, waitErr, diag,
		uniqueAckedBefore, uniqueAckedFn,
		collectorBatchWaitConfig{
			batchProcTimeout:  batchTimeout,
			batchProcSendSize: batchSendSize,
		},
	)
}

type collectorDrainOptions struct {
	// minQuiesce enforces a minimum idle-quiesce duration after reaching
	// expectedSubmitted with QueueSize==0 && InflightRequests==0 (used after
	// rolling restarts so post-restart batch-processor buffers always flush).
	minQuiesce time.Duration
	// allowIdleAfterMinAccounted permits drain to complete cleanly when
	// accounted >= minIdleAccounted and the pipeline stays completely idle for
	// idleQuiesce (used in live -reconcile-bq mode after rolling restarts where
	// the terminated Collector may have flushed rows during SIGTERM after its
	// pre-restart metrics scrape).
	allowIdleAfterMinAccounted bool
	minIdleAccounted           int64
	idleQuiesce                time.Duration
}

func drainCollectorPipelineWithBatchWait(
	ctx context.Context,
	httpClient *http.Client,
	metricsAddr, signal, exporterID string,
	baseline collectorMetricsSample,
	expectedSubmitted int64,
	timeout time.Duration,
	doneCh <-chan struct{},
	waitErr *error,
	diag diagredact.DiagSource,
	uniqueAckedBefore int64,
	uniqueAckedFn func() int64,
	waitCfg collectorBatchWaitConfig,
) (collectorMetricsSample, time.Duration, error) {
	return drainCollectorPipelineWithOptions(
		ctx, httpClient, metricsAddr, signal, exporterID,
		baseline, expectedSubmitted, timeout, doneCh, waitErr, diag,
		uniqueAckedBefore, uniqueAckedFn, waitCfg, collectorDrainOptions{},
	)
}

func drainCollectorPipelineWithOptions(
	ctx context.Context,
	httpClient *http.Client,
	metricsAddr, signal, exporterID string,
	baseline collectorMetricsSample,
	expectedSubmitted int64,
	timeout time.Duration,
	doneCh <-chan struct{},
	waitErr *error,
	diag diagredact.DiagSource,
	uniqueAckedBefore int64,
	uniqueAckedFn func() int64,
	waitCfg collectorBatchWaitConfig,
	drainOpts collectorDrainOptions,
) (collectorMetricsSample, time.Duration, error) {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	var (
		lastSample     collectorMetricsSample
		stableTicks    int
		quiesceStart   time.Time
		idleDrainStart time.Time
		lastScrape     error
		hasPrevSample  bool
		prevAccounted  int64
		lastTickTime   = time.Now()
		batchProcWait  time.Duration
		queueBatchWait time.Duration
		idleBatchWait  time.Duration
	)

	computeAccounted := func(cur collectorMetricsSample, deltaTelem TelemetrySnapshot, deltaSendFailed int64) int64 {
		return computeCollectorDrainAccounted(baseline, cur, deltaTelem, deltaSendFailed, uniqueAckedBefore, uniqueAckedFn)
	}

	for {
		cur, scrapeErr := scrapeCollectorMetrics(ctx, httpClient, metricsAddr, signal, exporterID)
		now := time.Now()
		tickDelta := now.Sub(lastTickTime)
		lastTickTime = now
		if scrapeErr == nil {
			lastSample = cur
			lastScrape = nil
			deltaTelem, deltaSendFailed := diffCollectorTelemetry(baseline, cur)
			accounted := computeAccounted(cur, deltaTelem, deltaSendFailed)
			accountedUnchanged := hasPrevSample && accounted == prevAccounted
			if !hasPrevSample {
				hasPrevSample = true
				prevAccounted = accounted
			} else {
				if tickDelta > 0 && cur.InflightRequests <= 0 && accounted == prevAccounted {
					pending := expectedSubmitted - accounted
					if pending > 0 {
						if waitCfg.batchProcTimeout > 0 && cur.QueueSize <= 0 &&
							(waitCfg.batchProcSendSize <= 0 || pending < int64(waitCfg.batchProcSendSize)) &&
							batchProcWait < waitCfg.batchProcTimeout {
							batchProcWait = min(waitCfg.batchProcTimeout, batchProcWait+tickDelta)
						} else if waitCfg.queueBatchFlushTimeout > 0 &&
							(waitCfg.queueBatchMinItems <= 0 || pending < int64(waitCfg.queueBatchMinItems)) &&
							queueBatchWait < waitCfg.queueBatchFlushTimeout {
							queueBatchWait = min(waitCfg.queueBatchFlushTimeout, queueBatchWait+tickDelta)
						}
					}
					idleBatchWait = min(waitCfg.batchProcTimeout+waitCfg.queueBatchFlushTimeout, batchProcWait+queueBatchWait)
				}
				prevAccounted = accounted
			}
			if accounted >= expectedSubmitted && cur.QueueSize <= 0 && cur.InflightRequests <= 0 {
				if quiesceStart.IsZero() || !accountedUnchanged {
					quiesceStart = now
					stableTicks = 1
				} else {
					stableTicks++
				}
				quiesced := drainOpts.minQuiesce <= 0 || now.Sub(quiesceStart) >= drainOpts.minQuiesce
				if quiesced && (stableTicks >= 2 || (expectedSubmitted == 0 && drainOpts.minQuiesce <= 0 && stableTicks >= 1)) {
					return cur, idleBatchWait, nil
				}
			} else {
				stableTicks = 0
				quiesceStart = time.Time{}
			}
			if drainOpts.allowIdleAfterMinAccounted &&
				accounted >= drainOpts.minIdleAccounted &&
				cur.QueueSize <= 0 &&
				cur.InflightRequests <= 0 {
				if idleDrainStart.IsZero() || !accountedUnchanged {
					idleDrainStart = now
				} else if now.Sub(idleDrainStart) >= drainOpts.idleQuiesce {
					return cur, idleBatchWait, nil
				}
			} else {
				idleDrainStart = time.Time{}
			}
		} else {
			if isNonRetryableScrapeError(scrapeErr) {
				deltaTelem, deltaSendFailed := diffCollectorTelemetry(baseline, lastSample)
				accounted := computeAccounted(lastSample, deltaTelem, deltaSendFailed)
				return lastSample, idleBatchWait, fmt.Errorf(
					"collector pipeline drain aborted on non-retryable metrics scrape error (submitted=%d, accounted=%d, acked=%d, rejected=%d, quarantined=%d, send_failed=%d, queue_size=%d, inflight=%d): %w",
					expectedSubmitted, accounted,
					deltaTelem.AcknowledgedRows, deltaTelem.RejectedRows, deltaTelem.QuarantinedRows,
					deltaSendFailed, lastSample.QueueSize, lastSample.InflightRequests, scrapeErr,
				)
			}
			lastScrape = scrapeErr
			stableTicks = 0
			quiesceStart = time.Time{}
			idleDrainStart = time.Time{}
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			return lastSample, idleBatchWait, ctxErr
		}
		if time.Now().After(deadline) {
			deltaTelem, deltaSendFailed := diffCollectorTelemetry(baseline, lastSample)
			accounted := computeAccounted(lastSample, deltaTelem, deltaSendFailed)
			if lastScrape != nil {
				return lastSample, idleBatchWait, fmt.Errorf(
					"timed out after %s waiting for collector pipeline to drain (submitted=%d, accounted=%d, acked=%d, rejected=%d, quarantined=%d, send_failed=%d, queue_size=%d, inflight=%d, last_scrape_err=%s)",
					timeout, expectedSubmitted, accounted,
					deltaTelem.AcknowledgedRows, deltaTelem.RejectedRows, deltaTelem.QuarantinedRows,
					deltaSendFailed, lastSample.QueueSize, lastSample.InflightRequests, lastScrape.Error(),
				)
			}
			return lastSample, idleBatchWait, fmt.Errorf(
				"timed out after %s waiting for collector pipeline to drain (submitted=%d, accounted=%d, acked=%d, rejected=%d, quarantined=%d, send_failed=%d, queue_size=%d, inflight=%d)",
				timeout, expectedSubmitted, accounted,
				deltaTelem.AcknowledgedRows, deltaTelem.RejectedRows, deltaTelem.QuarantinedRows,
				deltaSendFailed, lastSample.QueueSize, lastSample.InflightRequests,
			)
		}

		select {
		case <-ctx.Done():
			return lastSample, idleBatchWait, ctx.Err()
		case <-doneCh:
			var wErr error
			if waitErr != nil {
				wErr = *waitErr
			}
			return lastSample, idleBatchWait, formatCollectorExitErr("collector exited during pipeline drain", wErr, diag)
		case <-ticker.C:
		}
	}
}

func exportCollectorBatch(
	ctx context.Context,
	signal string,
	batch collectorPreparedBatch,
	tracesClient ptraceotlp.GRPCClient,
	logsClient plogotlp.GRPCClient,
	metricsClient pmetricotlp.GRPCClient,
) (rejected int64, err error) {
	switch signal {
	case "traces":
		resp, rpcErr := tracesClient.Export(ctx, batch.tracesReq)
		if rpcErr != nil {
			return 0, rpcErr
		}
		return resp.PartialSuccess().RejectedSpans(), nil
	case "logs":
		resp, rpcErr := logsClient.Export(ctx, batch.logsReq)
		if rpcErr != nil {
			return 0, rpcErr
		}
		return resp.PartialSuccess().RejectedLogRecords(), nil
	case "metrics":
		resp, rpcErr := metricsClient.Export(ctx, batch.metricsReq)
		if rpcErr != nil {
			return 0, rpcErr
		}
		return resp.PartialSuccess().RejectedDataPoints(), nil
	default:
		return 0, fmt.Errorf("unsupported signal %q", signal)
	}
}

type collectorPhaseStats struct {
	batchesAttempted      int64
	batchesSucceeded      int64
	batchesFailed         int64
	recordsAttempted      int64
	recordsSubmitted      int64
	rejectedRecords       int64
	dispatchedSourceBytes int64
	dispatchedOTLPBytes   int64
	dispatchedRecords     int64
	hasPartialReject      bool
	latencyHist           latencyHistogram
	firstErr              error
}

type collectorWorkerBatch struct {
	batch collectorPreparedBatch
}

func buildCollectorWorkerBatchesFromPrebuilt(workers int, prebuilt []collectorPreparedBatch, ownWorkerZero bool) [][]collectorWorkerBatch {
	if workers <= 0 || len(prebuilt) == 0 {
		return nil
	}
	workerBatches := make([][]collectorWorkerBatch, workers)
	// Build higher-indexed worker clones before moving ownership of prebuilt into worker 0
	// so worker 0 avoids a duplicate copy and peaks at `workers` copies total.
	for w := workers - 1; w >= 0; w-- {
		workerBatches[w] = make([]collectorWorkerBatch, len(prebuilt))
		for i := range prebuilt {
			if ownWorkerZero && w == 0 {
				workerBatches[w][i] = collectorWorkerBatch{
					batch: prebuilt[i],
				}
				prebuilt[i] = collectorPreparedBatch{}
			} else {
				workerBatches[w][i] = collectorWorkerBatch{
					batch: cloneCollectorPreparedBatch(prebuilt[i]),
				}
			}
		}
	}
	return workerBatches
}

func runCollectorWorkerPhase(
	ctx context.Context,
	cfg RunnerConfig,
	signal string,
	duration time.Duration,
	maxBatches int,
	prebuilt []collectorPreparedBatch,
	makeBatch func(int) (collectorPreparedBatch, error),
	tracesClient ptraceotlp.GRPCClient,
	logsClient plogotlp.GRPCClient,
	metricsClient pmetricotlp.GRPCClient,
	childDoneCh <-chan struct{},
) collectorPhaseStats {
	return runCollectorWorkerPhaseWithSeq(
		ctx, cfg, signal, duration, maxBatches, prebuilt, makeBatch,
		tracesClient, logsClient, metricsClient, childDoneCh, new(atomic.Uint64),
	)
}

func runCollectorWorkerPhaseWithSeq(
	ctx context.Context,
	cfg RunnerConfig,
	signal string,
	duration time.Duration,
	maxBatches int,
	prebuilt []collectorPreparedBatch,
	makeBatch func(int) (collectorPreparedBatch, error),
	tracesClient ptraceotlp.GRPCClient,
	logsClient plogotlp.GRPCClient,
	metricsClient pmetricotlp.GRPCClient,
	childDoneCh <-chan struct{},
	dispatchSeq *atomic.Uint64,
) collectorPhaseStats {
	seedCount := max(1, len(prebuilt))
	workerBatches := buildCollectorWorkerBatchesFromPrebuilt(cfg.Workers, prebuilt, false)
	treeStride := computePrebuiltTreeStride(seedCount, cfg.BatchSize)
	if signal == "logs" && cfg.WorkloadProfile == WorkloadProfileAccessLogs {
		treeStride = computePrebuiltAccessLogSeqStride(seedCount, cfg.BatchSize)
	}
	return runCollectorWorkerPhasePrepared(
		ctx, cfg, signal, duration, maxBatches,
		workerBatches, treeStride, 0,
		makeBatch, tracesClient, logsClient, metricsClient, childDoneCh, dispatchSeq,
		nil, traceKeyRecordOptions{}, logKeyRecordOptions{synthesizeInsertID: true}, metricKeyRecordOptions{},
	)
}

func addTelemetrySnapshot(a, b TelemetrySnapshot) TelemetrySnapshot {
	out := a
	out.RedactedByMatchType = maps.Clone(a.RedactedByMatchType)
	out.BackpressureEvents = maps.Clone(a.BackpressureEvents)
	// UnresolvedResults is an instantaneous gauge per Collector process.
	// Preserve the worst (maximum) reading across rolling restarts so a
	// pre-restart leak (> 0) is never masked by a clean replacement process or
	// missing scrape. When the latest scrape omits the gauge and no positive
	// pre-restart leak was observed, leave nil so callers distinguish an idle
	// final restart from a broken post-restart scrape.
	out.UnresolvedResults = nil
	out.AcknowledgedRows += b.AcknowledgedRows
	out.RejectedRows += b.RejectedRows
	out.QuarantinedRows += b.QuarantinedRows
	out.Retries += b.Retries
	out.ReplayedRows += b.ReplayedRows
	out.AppendBytesTotal += b.AppendBytesTotal
	out.AppendWaitCount += b.AppendWaitCount
	waitSumSec := a.rawAppendWaitSumSeconds() + b.rawAppendWaitSumSeconds()
	out.appendWaitSumSecondsRaw = waitSumSec
	out.hasRawAppendWaitSum = true
	out.AppendWaitSumSeconds = round2(waitSumSec)
	if out.AppendWaitCount > 0 {
		out.AppendWaitMeanMs = round2((waitSumSec * 1000.0) / float64(out.AppendWaitCount))
	}
	out.RedactedValuesTotal += b.RedactedValuesTotal
	for k, v := range b.RedactedByMatchType {
		if out.RedactedByMatchType == nil {
			out.RedactedByMatchType = make(map[string]int64)
		}
		out.RedactedByMatchType[k] += v
	}
	out.OffloadedPayloads += b.OffloadedPayloads
	out.OffloadedBytes += b.OffloadedBytes
	out.OffloadDedupHits += b.OffloadDedupHits
	if b.BackpressureLevel > out.BackpressureLevel {
		out.BackpressureLevel = b.BackpressureLevel
	}
	if b.EffectiveRequestBytes > 0 {
		out.EffectiveRequestBytes = b.EffectiveRequestBytes
	}
	for k, v := range b.BackpressureEvents {
		if out.BackpressureEvents == nil {
			out.BackpressureEvents = make(map[string]int64)
		}
		out.BackpressureEvents[k] += v
	}
	switch {
	case a.UnresolvedResults != nil && b.UnresolvedResults != nil:
		av, bv := *a.UnresolvedResults, *b.UnresolvedResults
		switch {
		case av > 0 || bv > 0:
			out.UnresolvedResults = int64Ptr(max(av, bv))
		case av < 0 || bv < 0:
			out.UnresolvedResults = int64Ptr(min(av, bv))
		default:
			out.UnresolvedResults = int64Ptr(0)
		}
	case b.UnresolvedResults != nil:
		out.UnresolvedResults = int64Ptr(*b.UnresolvedResults)
	case a.UnresolvedResults != nil && *a.UnresolvedResults != 0:
		out.UnresolvedResults = int64Ptr(*a.UnresolvedResults)
	}
	return out
}

func hasNonZeroInt64Map(m map[string]int64) bool {
	for _, v := range m {
		if v != 0 {
			return true
		}
	}
	return false
}

func hasTelemetryActivity(telem TelemetrySnapshot) bool {
	return telem.AcknowledgedRows != 0 ||
		telem.RejectedRows != 0 ||
		telem.QuarantinedRows != 0 ||
		telem.ReplayedRows != 0 ||
		telem.Retries != 0 ||
		telem.AppendBytesTotal != 0 ||
		telem.AppendWaitCount != 0 ||
		telem.RedactedValuesTotal != 0 ||
		telem.OffloadedPayloads != 0 ||
		telem.OffloadedBytes != 0 ||
		telem.OffloadDedupHits != 0 ||
		telem.BackpressureLevel > 0 ||
		hasNonZeroInt64Map(telem.BackpressureEvents) ||
		hasNonZeroInt64Map(telem.RedactedByMatchType)
}

func hasCollectorExporterActivity(s collectorMetricsSample) bool {
	return hasTelemetryActivity(s.Telemetry) ||
		s.SendFailed > 0 ||
		s.EnqueueFailed > 0 ||
		s.QueueSize > 0 ||
		s.InflightRequests > 0
}

// isCollectorGenerationIdle reports whether a Collector process generation
// had a valid metrics scrape and zero BigQuery exporter or sending-queue
// dispatch activity (acknowledged, rejected, quarantined, or replayed rows,
// retries, append bytes/wait, redaction, payload offload, backpressure,
// send/enqueue failures, or residual queue/inflight items). OTLP batches
// buffered in the Collector's batch processor without dispatching to the
// BigQuery exporter never trigger synchronous exporter instruments; their true
// exporter unresolved_results count is 0 rather than a missing metric.
func isCollectorGenerationIdle(
	scrapeOK bool,
	telem TelemetrySnapshot,
	sendFailed int64,
	enqueueFailed int64,
	sample collectorMetricsSample,
) bool {
	return scrapeOK &&
		!hasTelemetryActivity(telem) &&
		sendFailed == 0 &&
		enqueueFailed == 0 &&
		sample.QueueSize <= 0 &&
		sample.InflightRequests <= 0
}

// mergeRollingRestartTelemetry combines pre-restart carried telemetry with the
// current Collector generation's telemetry while maintaining a sticky
// unresolvedUnavailable latch across arbitrary restart chains:
//   - Non-zero UnresolvedResults anomalies (positive leaks > 0 or negative
//     UpDownCounter underflows < 0) are always preserved via
//     addTelemetrySnapshot (preferring the highest positive leak if any > 0,
//     else the most-negative underflow < 0) and are never masked by a
//     subsequent 0 or nil scrape.
//   - If any non-idle generation omits UnresolvedResults (nil) or fails its
//     final scrape, unresolvedUnavailable latches true so a later clean 0
//     reading cannot overwrite the missing observation; unless a non-zero
//     anomaly was observed on another generation, UnresolvedResults stays nil
//     (fail closed).
//   - When a replacement Collector generation is genuinely idle (currentIdle)
//     and therefore emits no exporter metric series (current.UnresolvedResults
//     == nil) while unresolvedUnavailable is false, a pre-restart 0 reading is
//     carried forward.
func mergeRollingRestartTelemetry(
	carried, current TelemetrySnapshot,
	restarted, currentIdle, unresolvedUnavailable bool,
) (TelemetrySnapshot, bool) {
	out := addTelemetrySnapshot(carried, current)
	nextUnavail := unresolvedUnavailable || (!currentIdle && current.UnresolvedResults == nil)
	if out.UnresolvedResults != nil && *out.UnresolvedResults != 0 {
		return out, nextUnavail
	}
	if nextUnavail {
		out.UnresolvedResults = nil
		return out, true
	}
	if out.UnresolvedResults == nil && restarted && currentIdle && carried.UnresolvedResults != nil {
		out.UnresolvedResults = int64Ptr(*carried.UnresolvedResults)
	}
	return out, false
}

type collectorRuntimeHandle struct {
	mu                         sync.RWMutex
	inflightMu                 sync.Mutex
	inflightCond               *sync.Cond
	inflightRPCs               int
	proc                       *startedCollectorProcess
	conn                       *grpc.ClientConn
	tracesClient               ptraceotlp.GRPCClient
	logsClient                 plogotlp.GRPCClient
	metricsClient              pmetricotlp.GRPCClient
	baseMetrics                collectorMetricsSample
	carriedTelem               TelemetrySnapshot
	unresolvedUnavailable      bool
	carriedSendFailed          int64
	carriedEnqueueFailed       int64
	carriedCPUSeconds          float64
	cpuBeforeSec               float64
	cpuBeforeOK                bool
	cpuUnavailable             bool
	readFDs                    func(pid int) (int, bool)
	carriedFDDelta             int
	fdBefore                   int
	fdBeforeOK                 bool
	fdUnavailable              bool
	carriedGoroutineDelta      int
	goroutinesBefore           int
	goroutinesBeforeOK         bool
	goroutinesUnavailable      bool
	generation                 uint64
	warmRebaselineSettle       time.Duration
	pendingWarmGen             uint64
	warmCancel                 context.CancelFunc
	stopIdleCh                 chan struct{}
	warmWg                     sync.WaitGroup
	trafficCh                  chan struct{}
	finalized                  bool
	restarting                 atomic.Bool
	resumeCh                   chan struct{}
	unexpectedExitCh           chan struct{}
	unexpectedOnce             sync.Once
	swapCh                     chan struct{}
	stopWatchCh                chan struct{}
	stopOnce                   sync.Once
	watchWg                    sync.WaitGroup
	pid                        atomic.Int64
	launchSpec                 collectorLaunchSpec
	procCtx                    context.Context
	metricsHTTP                *http.Client
	signal                     string
	exporterID                 string
	batchWaitCfg               collectorBatchWaitConfig
	fakeSrv                    *bqfake.Server
	targetTableKey             string
	restartsCompleted          int64
	postRestartUniqueBefore    int64
	hasPostRestartSinkBaseline bool
	totalSubmitted             atomic.Int64
	preRestartSubmitted        int64
	carriedUniqueBound         int64
	postRestartBatches         atomic.Int64
	lastRestartErr             error
}

type collectorDrainSnapshot struct {
	proc                       *startedCollectorProcess
	baseMetrics                collectorMetricsSample
	carriedTelem               TelemetrySnapshot
	unresolvedUnavailable      bool
	carriedSendFailed          int64
	carriedEnqueueFailed       int64
	restartsCompleted          int64
	preRestartSubmitted        int64
	carriedUniqueBound         int64
	postRestartBatches         int64
	postRestartUniqueBefore    int64
	hasPostRestartSinkBaseline bool
	lastRestartErr             error
}

func (h *collectorRuntimeHandle) ConfigureDrainContext(waitCfg collectorBatchWaitConfig, fakeSrv *bqfake.Server, targetTableKey string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.batchWaitCfg = waitCfg
	h.fakeSrv = fakeSrv
	h.targetTableKey = targetTableKey
	h.mu.Unlock()
}

func (h *collectorRuntimeHandle) ConfigureWarmRebaselineSettle(settle time.Duration) {
	if h == nil || settle <= 0 {
		return
	}
	h.mu.Lock()
	h.warmRebaselineSettle = settle
	h.mu.Unlock()
}

// abortWarmRebaseline hard-cancels any pending post-restart warm re-baseline
// goroutine and waits for it to exit. Used during shutdown and Close().
func (h *collectorRuntimeHandle) abortWarmRebaseline() {
	if h == nil {
		return
	}
	h.mu.Lock()
	cancel := h.warmCancel
	stopIdle := h.stopIdleCh
	h.warmCancel = nil
	h.stopIdleCh = nil
	h.pendingWarmGen = 0
	h.mu.Unlock()
	if stopIdle != nil {
		close(stopIdle)
	}
	if cancel != nil {
		cancel()
	}
	h.warmWg.Wait()
}

// finishWarmRebaseline gracefully completes any in-flight warm re-baseline for
// an active replacement generation while letting idle replacements exit
// immediately via stopIdleCh. It cancels immediately only when h.procCtx is
// already cancelled, and waits for h.warmWg so no background /metrics scrapes
// overlap subsequent FD or telemetry reads.
func (h *collectorRuntimeHandle) finishWarmRebaseline() {
	if h == nil {
		return
	}
	h.mu.Lock()
	stopIdle := h.stopIdleCh
	h.stopIdleCh = nil
	cancel := h.warmCancel
	procCancelled := h.procCtx != nil && h.procCtx.Err() != nil
	h.mu.Unlock()
	if stopIdle != nil {
		close(stopIdle)
	}
	if procCancelled && cancel != nil {
		cancel()
	}
	h.warmWg.Wait()
	h.mu.Lock()
	if h.warmCancel != nil {
		cancel = h.warmCancel
		h.warmCancel = nil
	}
	h.pendingWarmGen = 0
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (h *collectorRuntimeHandle) markWarmBaselineUnavailable(targetGen uint64, doneCh <-chan struct{}, fdUnavail, goroutinesUnavail bool) {
	h.mu.Lock()
	if h.generation == targetGen && h.pendingWarmGen == targetGen && !h.finalized {
		select {
		case <-doneCh:
		default:
			if fdUnavail {
				h.fdBeforeOK = false
				h.fdUnavailable = true
			}
			if goroutinesUnavail {
				h.goroutinesBeforeOK = false
				h.goroutinesUnavailable = true
			}
		}
		h.pendingWarmGen = 0
	}
	h.mu.Unlock()
}

func (h *collectorRuntimeHandle) runWarmRebaseline(
	warmCtx context.Context,
	warmCancel context.CancelFunc,
	stopIdleCh <-chan struct{},
	targetGen uint64,
	targetPID int,
	metricsAddr string,
	doneCh <-chan struct{},
	settle time.Duration,
	waitCfg collectorBatchWaitConfig,
	readFDs func(pid int) (int, bool),
) {
	defer h.warmWg.Done()
	defer warmCancel()
	defer func() {
		h.mu.Lock()
		if h.generation == targetGen && h.pendingWarmGen == targetGen {
			h.pendingWarmGen = 0
		}
		h.mu.Unlock()
	}()

	// Step 1: Wait until the replacement Collector handles its first export
	// (either a new post-restart OTLP batch via trafficCh/postRestartBatches or
	// a persisted sending_queue.storage replay observed via /metrics). Idle
	// replacements exit immediately when stopIdleCh closes and retain their
	// eager-connected startup baseline; if the idle check's /metrics scrape
	// fails, fail closed on FD/goroutine deltas instead of trusting cold
	// startup baselines.
	if h.postRestartBatches.Load() == 0 {
		pollTicker := time.NewTicker(100 * time.Millisecond)
		defer pollTicker.Stop()
	waitActivity:
		for {
			if h.postRestartBatches.Load() > 0 {
				break waitActivity
			}
			select {
			case <-warmCtx.Done():
				return
			case <-doneCh:
				return
			case <-stopIdleCh:
				if h.postRestartBatches.Load() > 0 {
					break waitActivity
				}
				s, err := scrapeCollectorMetrics(warmCtx, h.metricsHTTP, metricsAddr, h.signal, h.exporterID)
				if err != nil {
					if warmCtx.Err() == nil {
						h.markWarmBaselineUnavailable(targetGen, doneCh, true, true)
					}
					return
				}
				if hasCollectorExporterActivity(s) {
					break waitActivity
				}
				return
			case <-h.trafficCh:
				if h.postRestartBatches.Load() > 0 {
					break waitActivity
				}
			case <-pollTicker.C:
				s, err := scrapeCollectorMetrics(warmCtx, h.metricsHTTP, metricsAddr, h.signal, h.exporterID)
				if err == nil && hasCollectorExporterActivity(s) {
					break waitActivity
				}
				if isNonRetryableScrapeError(err) {
					if warmCtx.Err() == nil {
						h.markWarmBaselineUnavailable(targetGen, doneCh, true, true)
					}
					return
				}
			}
		}
	}

	// Step 2: Allow a bounded settle window for lazy backend connection/stream
	// pools (BigQuery Storage Write managedwriter, GCS offload HTTP keep-alive)
	// to initialize after first traffic.
	if settle > 0 {
		timer := time.NewTimer(settle)
		select {
		case <-warmCtx.Done():
			timer.Stop()
			return
		case <-doneCh:
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	// Step 3: Wait (bounded) for at least one backend export to complete AND
	// for inflight/queue activity to quiesce (InflightRequests <= 0 &&
	// QueueSize <= 0) before sampling FD/goroutine baselines so loaded
	// transients cannot shift replacement baselines upward and mask leaks. If
	// exportWaitBudget expires with clean scrapes that show no quiesced active
	// sample, retain the eager startup baseline; if /metrics scraping itself
	// failed (sErr != nil), fail closed on FD/goroutine deltas.
	exportWaitBudget := min(2*time.Second, max(500*time.Millisecond, waitCfg.batchProcTimeout+waitCfg.queueBatchFlushTimeout+500*time.Millisecond))
	exportDeadline := time.Now().Add(exportWaitBudget)
	var (
		sample         collectorMetricsSample
		sErr           error
		quiescedActive bool
	)
	for {
		if warmCtx.Err() != nil {
			return
		}
		select {
		case <-doneCh:
			return
		default:
		}
		sample, sErr = scrapeCollectorMetricsWithRetry(warmCtx, h.metricsHTTP, metricsAddr, h.signal, h.exporterID, 2)
		if warmCtx.Err() != nil {
			return
		}
		if sErr == nil && hasCollectorExporterActivity(sample) && sample.InflightRequests <= 0 && sample.QueueSize <= 0 {
			quiescedActive = true
			break
		}
		if isNonRetryableScrapeError(sErr) {
			break
		}
		if !time.Now().Before(exportDeadline) {
			break
		}
		waitTimer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-warmCtx.Done():
			waitTimer.Stop()
			return
		case <-doneCh:
			waitTimer.Stop()
			return
		case <-waitTimer.C:
		}
	}
	if warmCtx.Err() != nil {
		return
	}
	if !quiescedActive {
		if sErr != nil {
			h.markWarmBaselineUnavailable(targetGen, doneCh, true, true)
		}
		return
	}
	select {
	case <-doneCh:
		return
	default:
	}
	fdCount, fdOK := readFDs(targetPID)
	if warmCtx.Err() != nil {
		return
	}

	// Step 4: One-shot refresh of ONLY per-PID FD and goroutine baselines
	// (leaving h.baseMetrics at zero so cumulative row accounting is untouched).
	// Do not reject h.restarting.Load() here because Restart() awaits
	// finishWarmRebaseline() before reading oldFDBefore/oldGoroutinesBefore and
	// before advancing h.generation. If a warm probe fails (!fdOK, or
	// go_goroutines vanished after startup exposed it), fail closed instead of
	// leaving the pre-traffic cold baseline active.
	h.mu.Lock()
	if h.generation == targetGen && h.pendingWarmGen == targetGen && !h.finalized {
		select {
		case <-doneCh:
		default:
			if fdOK {
				h.fdBefore = fdCount
				h.fdBeforeOK = true
			} else {
				h.fdBeforeOK = false
				h.fdUnavailable = true
			}
			if sample.HasGoroutines {
				h.goroutinesBefore = sample.Goroutines
				h.goroutinesBeforeOK = true
			} else if h.goroutinesBeforeOK {
				h.goroutinesBeforeOK = false
				h.goroutinesUnavailable = true
			}
		}
		h.pendingWarmGen = 0
	}
	h.mu.Unlock()
}

func (h *collectorRuntimeHandle) RecordAccepted(gen uint64, records int64) {
	if h == nil || records <= 0 {
		return
	}
	h.totalSubmitted.Add(records)
	// Hold h.mu.RLock across the generation check, postRestartBatches update,
	// and non-blocking trafficCh wakeup so an old-generation OTLP RPC that
	// outlives Restart()'s waitInflightRPCs cap cannot race Restart()'s h.mu.Lock
	// generation bump/reset and falsely mark the replacement generation active.
	h.mu.RLock()
	if h.generation == gen {
		h.postRestartBatches.Add(1)
		if h.trafficCh != nil {
			select {
			case h.trafficCh <- struct{}{}:
			default:
			}
		}
	}
	h.mu.RUnlock()
}

func newCollectorRuntimeHandle(
	procCtx context.Context,
	proc *startedCollectorProcess,
	conn *grpc.ClientConn,
	baseMetrics collectorMetricsSample,
	launchSpec collectorLaunchSpec,
	metricsHTTP *http.Client,
	signal, exporterID string,
) *collectorRuntimeHandle {
	return newCollectorRuntimeHandleWithProbes(
		procCtx, proc, conn, baseMetrics, launchSpec, metricsHTTP, signal, exporterID, readPIDOpenFDs,
	)
}

func newCollectorRuntimeHandleWithProbes(
	procCtx context.Context,
	proc *startedCollectorProcess,
	conn *grpc.ClientConn,
	baseMetrics collectorMetricsSample,
	launchSpec collectorLaunchSpec,
	metricsHTTP *http.Client,
	signal, exporterID string,
	readFDs func(pid int) (int, bool),
) *collectorRuntimeHandle {
	launchSpec.beforeStart = nil
	if readFDs == nil {
		readFDs = readPIDOpenFDs
	}
	cpuSec, cpuOK := readPIDCPUSeconds(proc.cmd.Process.Pid)
	fdCount, fdOK := readFDs(proc.cmd.Process.Pid)
	h := &collectorRuntimeHandle{
		procCtx:            procCtx,
		proc:               proc,
		conn:               conn,
		tracesClient:       ptraceotlp.NewGRPCClient(conn),
		logsClient:         plogotlp.NewGRPCClient(conn),
		metricsClient:      pmetricotlp.NewGRPCClient(conn),
		baseMetrics:        baseMetrics,
		cpuBeforeSec:       cpuSec,
		cpuBeforeOK:        cpuOK,
		readFDs:            readFDs,
		fdBefore:           fdCount,
		fdBeforeOK:         fdOK,
		goroutinesBefore:   baseMetrics.Goroutines,
		goroutinesBeforeOK: baseMetrics.HasGoroutines,
		unexpectedExitCh:   make(chan struct{}),
		swapCh:             make(chan struct{}, 1),
		stopWatchCh:        make(chan struct{}),
		trafficCh:          make(chan struct{}, 1),
		launchSpec:         launchSpec,
		metricsHTTP:        metricsHTTP,
		signal:             signal,
		exporterID:         exporterID,
	}
	h.inflightCond = sync.NewCond(&h.inflightMu)
	h.pid.Store(int64(proc.cmd.Process.Pid))
	h.watchWg.Add(1)
	go h.watchChildExits()
	return h
}

func (h *collectorRuntimeHandle) watchChildExits() {
	defer h.watchWg.Done()
	for {
		h.mu.RLock()
		proc := h.proc
		h.mu.RUnlock()
		if proc == nil || proc.doneCh == nil {
			return
		}
		select {
		case <-h.stopWatchCh:
			return
		case <-h.swapCh:
			continue
		case <-proc.doneCh:
			h.mu.RLock()
			curProc := h.proc
			restarting := h.restarting.Load()
			h.mu.RUnlock()
			replaced := curProc != proc
			if proc.expectedExit.Load() || restarting || replaced {
				if replaced && curProc != nil {
					// Drain any pending swap signal for the already-visible replacement
					// and continue watching curProc without closing unexpectedExitCh.
					select {
					case <-h.swapCh:
					default:
					}
					continue
				}
				if !restarting && curProc == nil {
					h.unexpectedOnce.Do(func() { close(h.unexpectedExitCh) })
					return
				}
				select {
				case <-h.stopWatchCh:
					return
				case <-h.swapCh:
					continue
				}
			}
			h.unexpectedOnce.Do(func() { close(h.unexpectedExitCh) })
			return
		}
	}
}

func (h *collectorRuntimeHandle) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.finalized = true
	h.mu.Unlock()
	h.abortWarmRebaseline()
	h.stopOnce.Do(func() {
		close(h.stopWatchCh)
		h.watchWg.Wait()
	})
	h.mu.Lock()
	conn := h.conn
	proc := h.proc
	h.conn = nil
	h.proc = nil
	h.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if proc != nil {
		proc.cleanup()
	}
}

func (h *collectorRuntimeHandle) UnexpectedExitCh() <-chan struct{} {
	return h.unexpectedExitCh
}

func (h *collectorRuntimeHandle) PID() int {
	return int(h.pid.Load())
}

func (h *collectorRuntimeHandle) IsRestarting() bool {
	return h.restarting.Load()
}

func (h *collectorRuntimeHandle) CurrentConn() *grpc.ClientConn {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.conn
}

func (h *collectorRuntimeHandle) Clients() (*grpc.ClientConn, ptraceotlp.GRPCClient, plogotlp.GRPCClient, pmetricotlp.GRPCClient) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.conn, h.tracesClient, h.logsClient, h.metricsClient
}

func (h *collectorRuntimeHandle) WaitReady(ctx context.Context) bool {
	for {
		h.mu.RLock()
		restarting := h.restarting.Load()
		ch := h.resumeCh
		h.mu.RUnlock()
		if !restarting || ch == nil {
			return ctx.Err() == nil
		}
		select {
		case <-ctx.Done():
			return false
		case <-ch:
		}
	}
}

func (h *collectorRuntimeHandle) beginRPC() (uint64, *grpc.ClientConn, ptraceotlp.GRPCClient, plogotlp.GRPCClient, pmetricotlp.GRPCClient) {
	h.inflightMu.Lock()
	if h.restarting.Load() {
		h.inflightMu.Unlock()
		return 0, nil, nil, nil, nil
	}
	h.inflightRPCs++
	h.inflightMu.Unlock()

	h.mu.RLock()
	gen, conn, tCli, lCli, mCli := h.generation, h.conn, h.tracesClient, h.logsClient, h.metricsClient
	h.mu.RUnlock()
	if conn == nil {
		h.endRPC()
		return 0, nil, nil, nil, nil
	}
	return gen, conn, tCli, lCli, mCli
}

func (h *collectorRuntimeHandle) endRPC() {
	h.inflightMu.Lock()
	if h.inflightRPCs > 0 {
		h.inflightRPCs--
	}
	if h.inflightRPCs == 0 && h.inflightCond != nil {
		h.inflightCond.Broadcast()
	}
	h.inflightMu.Unlock()
}

func (h *collectorRuntimeHandle) waitInflightRPCs(ctx context.Context, timeout time.Duration) {
	if h.inflightCond == nil || timeout <= 0 {
		return
	}
	var timedOut bool
	timer := time.AfterFunc(timeout, func() {
		h.inflightMu.Lock()
		timedOut = true
		h.inflightCond.Broadcast()
		h.inflightMu.Unlock()
	})
	defer timer.Stop()
	stopCtx := context.AfterFunc(ctx, func() {
		h.inflightMu.Lock()
		h.inflightCond.Broadcast()
		h.inflightMu.Unlock()
	})
	defer stopCtx()

	h.inflightMu.Lock()
	for h.inflightRPCs > 0 && !timedOut && ctx.Err() == nil {
		h.inflightCond.Wait()
	}
	h.inflightMu.Unlock()
}

func (h *collectorRuntimeHandle) Restart(ctx context.Context) (restartErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.procCtx.Err(); err != nil {
		return err
	}
	h.mu.Lock()
	if h.restarting.Load() {
		h.mu.Unlock()
		return nil
	}
	if h.proc == nil {
		h.mu.Unlock()
		return errors.New("collector process is not running")
	}
	resume := make(chan struct{})
	h.resumeCh = resume
	h.inflightMu.Lock()
	h.restarting.Store(true)
	h.inflightMu.Unlock()
	oldProc := h.proc
	oldConn := h.conn
	oldBase := h.baseMetrics
	oldPID := int(h.pid.Load())
	readFDs := h.readFDs
	if readFDs == nil {
		readFDs = readPIDOpenFDs
	}
	h.mu.Unlock()

	oldTerminated := false
	restarted := false
	defer func() {
		h.mu.Lock()
		if oldTerminated && !restarted {
			h.proc = nil
			h.conn = nil
			h.tracesClient = nil
			h.logsClient = nil
			h.metricsClient = nil
			if restartErr != nil {
				h.lastRestartErr = restartErr
			}
		}
		h.inflightMu.Lock()
		h.restarting.Store(false)
		h.inflightMu.Unlock()
		h.resumeCh = nil
		h.mu.Unlock()
		if oldTerminated && !restarted {
			h.unexpectedOnce.Do(func() { close(h.unexpectedExitCh) })
			select {
			case h.swapCh <- struct{}{}:
			default:
			}
		}
		close(resume)
	}()

	// Quiesce in-flight OTLP worker RPCs before closing oldConn so batches
	// already handed to the old Collector complete cleanly without ambiguous
	// mid-RPC disconnects.
	h.waitInflightRPCs(h.procCtx, 500*time.Millisecond)
	if err := h.procCtx.Err(); err != nil {
		h.abortWarmRebaseline()
		return err
	}

	// Complete any in-flight warm re-baseline for an active outgoing generation
	// (idle generations exit immediately) before reading its FD/goroutine
	// baselines or scraping preSample / fdNow.
	h.finishWarmRebaseline()
	if err := h.procCtx.Err(); err != nil {
		return err
	}

	// Wait briefly for in-flight BigQuery appends, queue items, and pending
	// batch-processor buffers on the old Collector to settle before scraping its
	// final metrics snapshot. Bounded so fault-held queues still restart and
	// replay via file_storage.
	h.mu.RLock()
	oldCPUBefore := h.cpuBeforeSec
	oldCPUBeforeOK := h.cpuBeforeOK
	oldFDBefore := h.fdBefore
	oldFDBeforeOK := h.fdBeforeOK
	oldGoroutinesBefore := h.goroutinesBefore
	oldGoroutinesBeforeOK := h.goroutinesBeforeOK
	waitCfg := h.batchWaitCfg
	fakeSrv := h.fakeSrv
	targetTableKey := h.targetTableKey
	h.mu.RUnlock()
	quiesceBudget := min(2*time.Second, max(250*time.Millisecond, waitCfg.batchProcTimeout+waitCfg.queueBatchFlushTimeout+250*time.Millisecond))
	var (
		preSample    collectorMetricsSample
		scrapeErr    error
		prevAcked    int64
		hasPrevAcked bool
		idleTicks    int
	)
	scrapeDeadline := time.Now().Add(quiesceBudget)
	var pollTimer *time.Timer
	defer func() {
		if pollTimer != nil {
			pollTimer.Stop()
		}
	}()
	for {
		scrapeCtx, cancelScrape := context.WithTimeout(context.Background(), 2*time.Second)
		preSample, scrapeErr = scrapeCollectorMetrics(scrapeCtx, h.metricsHTTP, oldProc.metricsAddr, h.signal, h.exporterID)
		cancelScrape()
		if scrapeErr != nil {
			break
		}
		if preSample.InflightRequests <= 0 && preSample.QueueSize <= 0 {
			if hasPrevAcked && preSample.Telemetry.AcknowledgedRows == prevAcked {
				idleTicks++
			} else {
				idleTicks = 1
			}
			if idleTicks >= 2 {
				break
			}
		} else {
			idleTicks = 0
		}
		hasPrevAcked = true
		prevAcked = preSample.Telemetry.AcknowledgedRows
		if !time.Now().Before(scrapeDeadline) {
			break
		}
		if pollTimer == nil {
			pollTimer = time.NewTimer(25 * time.Millisecond)
		} else {
			pollTimer.Reset(25 * time.Millisecond)
		}
		select {
		case <-h.procCtx.Done():
			return h.procCtx.Err()
		case <-pollTimer.C:
		}
	}
	if scrapeErr != nil {
		return fmt.Errorf("scraping collector metrics before rolling restart: %w", scrapeErr)
	}

	cpuNow, cpuOK := readPIDCPUSeconds(oldPID)
	fdNow, fdOK := readFDs(oldPID)

	// Once the old process is being replaced, bind the replacement lifetime to
	// h.procCtx (not the fault-phase context) so the restarted collector survives
	// into pipeline drain.
	if oldConn != nil {
		_ = oldConn.Close()
	}
	oldProc.expectedExit.Store(true)
	oldTerminated = true
	oldProc.terminate()
	if oldProc.tempCfg != "" {
		_ = os.Remove(oldProc.tempCfg)
		oldProc.tempCfg = ""
	}
	submittedAtBoundary := h.totalSubmitted.Load()
	var (
		uniqueAtBoundary int64
		hasSinkBoundary  bool
	)
	if fakeSrv != nil && targetTableKey != "" {
		uniqueAtBoundary = fakeSrv.TableStatsSnapshotForTable(targetTableKey).UniqueAckedRows
		hasSinkBoundary = true
	}
	if err := h.procCtx.Err(); err != nil {
		return err
	}

	newProc, err := startCollectorWithLoopbackRetry(h.procCtx, h.launchSpec)
	if err != nil {
		return fmt.Errorf("restarting collector process: %w", err)
	}
	newConn, err := dialCollectorOTLPClient(newProc.otlpAddr)
	if err != nil {
		newProc.cleanup()
		return fmt.Errorf("dialing restarted collector OTLP gRPC %s: %w", newProc.otlpAddr, err)
	}
	// Establish the OTLP HTTP/2 connection and warm the persistent /metrics
	// HTTP/1.1 keep-alive connection, then pause briefly so server-side HTTP/2
	// transport goroutines settle BEFORE recording newGoroutinesBefore and
	// newFDBefore.
	connectCollectorOTLPClient(h.procCtx, newConn, 2*time.Second)
	_, _ = scrapeCollectorMetricsWithRetry(h.procCtx, h.metricsHTTP, newProc.metricsAddr, h.signal, h.exporterID, 3)
	settleTimer := time.NewTimer(25 * time.Millisecond)
	select {
	case <-h.procCtx.Done():
		settleTimer.Stop()
		_ = newConn.Close()
		newProc.cleanup()
		return h.procCtx.Err()
	case <-settleTimer.C:
	}
	var (
		newGoroutinesBefore   int
		newGoroutinesBeforeOK bool
	)
	if initSample, initErr := scrapeCollectorMetricsWithRetry(h.procCtx, h.metricsHTTP, newProc.metricsAddr, h.signal, h.exporterID, 3); initErr == nil && initSample.HasGoroutines {
		newGoroutinesBefore = initSample.Goroutines
		newGoroutinesBeforeOK = true
	}
	newFDBefore, newFDBeforeOK := readFDs(newProc.cmd.Process.Pid)

	h.mu.Lock()
	deltaTelem, deltaSF := diffCollectorTelemetry(oldBase, preSample)
	deltaEF := max(int64(0), preSample.EnqueueFailed-oldBase.EnqueueFailed)
	prevIdle := isCollectorGenerationIdle(true, deltaTelem, deltaSF, deltaEF, preSample)
	h.carriedTelem, h.unresolvedUnavailable = mergeRollingRestartTelemetry(
		h.carriedTelem, deltaTelem, h.restartsCompleted > 0, prevIdle, h.unresolvedUnavailable,
	)
	h.carriedSendFailed += deltaSF
	h.carriedEnqueueFailed += deltaEF
	h.restartsCompleted++
	h.generation++
	newGen := h.generation
	h.preRestartSubmitted = submittedAtBoundary
	h.carriedUniqueBound = min(h.carriedUniqueBound+deltaTelem.AcknowledgedRows, submittedAtBoundary)
	h.postRestartBatches.Store(0)
	if hasSinkBoundary {
		h.postRestartUniqueBefore = uniqueAtBoundary
		h.hasPostRestartSinkBaseline = true
	}
	if oldCPUBeforeOK && cpuOK {
		h.carriedCPUSeconds += max(0.0, cpuNow-oldCPUBefore)
	} else {
		h.cpuUnavailable = true
	}
	if oldFDBeforeOK && fdOK {
		if d := fdNow - oldFDBefore; d > 0 {
			h.carriedFDDelta += d
		}
	} else {
		h.fdUnavailable = true
	}
	if oldGoroutinesBeforeOK && preSample.HasGoroutines {
		if d := preSample.Goroutines - oldGoroutinesBefore; d > 0 {
			h.carriedGoroutineDelta += d
		}
	} else {
		h.goroutinesUnavailable = true
	}
	h.proc = newProc
	h.conn = newConn
	h.tracesClient = ptraceotlp.NewGRPCClient(newConn)
	h.logsClient = plogotlp.NewGRPCClient(newConn)
	h.metricsClient = pmetricotlp.NewGRPCClient(newConn)
	// Cumulative counters on a freshly started collector begin at 0, so keeping
	// an empty baseline ensures rows replayed from sending_queue.storage on
	// startup are counted in steady-state totals.
	h.baseMetrics = collectorMetricsSample{}
	h.pid.Store(int64(newProc.cmd.Process.Pid))
	h.cpuBeforeSec, h.cpuBeforeOK = readPIDCPUSeconds(newProc.cmd.Process.Pid)
	h.fdBefore, h.fdBeforeOK = newFDBefore, newFDBeforeOK
	h.goroutinesBefore, h.goroutinesBeforeOK = newGoroutinesBefore, newGoroutinesBeforeOK
	var (
		startWarm   bool
		warmCtx     context.Context
		newWarmCanc context.CancelFunc
		stopIdle    chan struct{}
		warmSettle  time.Duration
		warmWaitCfg collectorBatchWaitConfig
	)
	if h.warmRebaselineSettle > 0 && !h.finalized {
		if h.trafficCh != nil {
			select {
			case <-h.trafficCh:
			default:
			}
		}
		warmCtx, newWarmCanc = context.WithCancel(h.procCtx)
		stopIdle = make(chan struct{})
		h.warmCancel = newWarmCanc
		h.stopIdleCh = stopIdle
		h.pendingWarmGen = newGen
		warmSettle = h.warmRebaselineSettle
		warmWaitCfg = h.batchWaitCfg
		h.warmWg.Add(1)
		startWarm = true
	}
	h.lastRestartErr = nil
	restarted = true
	h.mu.Unlock()

	if startWarm {
		go h.runWarmRebaseline(warmCtx, newWarmCanc, stopIdle, newGen, newProc.cmd.Process.Pid, newProc.metricsAddr, newProc.doneCh, warmSettle, warmWaitCfg, readFDs)
	}

	select {
	case h.swapCh <- struct{}{}:
	default:
	}
	return nil
}

func (h *collectorRuntimeHandle) SnapshotForDrain() collectorDrainSnapshot {
	h.finishWarmRebaseline()
	h.mu.RLock()
	defer h.mu.RUnlock()
	return collectorDrainSnapshot{
		proc:                       h.proc,
		baseMetrics:                h.baseMetrics,
		carriedTelem:               h.carriedTelem,
		unresolvedUnavailable:      h.unresolvedUnavailable,
		carriedSendFailed:          h.carriedSendFailed,
		carriedEnqueueFailed:       h.carriedEnqueueFailed,
		restartsCompleted:          h.restartsCompleted,
		preRestartSubmitted:        h.preRestartSubmitted,
		carriedUniqueBound:         h.carriedUniqueBound,
		postRestartBatches:         h.postRestartBatches.Load(),
		postRestartUniqueBefore:    h.postRestartUniqueBefore,
		hasPostRestartSinkBaseline: h.hasPostRestartSinkBaseline,
		lastRestartErr:             h.lastRestartErr,
	}
}

func collectorUnavailableDrainError(lastRestartErr error) error {
	if lastRestartErr != nil {
		return fmt.Errorf("collector process unavailable after failed rolling restart: %w", lastRestartErr)
	}
	return errors.New("collector process unavailable after failed rolling restart")
}

func buildCollectorDrainPlan(
	drainSnap collectorDrainSnapshot,
	hasFakeSink bool,
	steadySubmitted int64,
	sinkAckedBefore int64,
	batchWaitCfg collectorBatchWaitConfig,
	reconcileBQ bool,
) (drainExpectedSubmitted, drainSinkAckedBefore int64, drainOpts collectorDrainOptions) {
	drainExpectedSubmitted = steadySubmitted
	drainSinkAckedBefore = sinkAckedBefore
	if drainSnap.restartsCompleted <= 0 {
		return drainExpectedSubmitted, drainSinkAckedBefore, drainOpts
	}
	if hasFakeSink && drainSnap.hasPostRestartSinkBaseline {
		preRestartUnique := max(int64(0), drainSnap.postRestartUniqueBefore-sinkAckedBefore)
		drainExpectedSubmitted = max(int64(0), steadySubmitted-preRestartUnique)
		drainSinkAckedBefore = drainSnap.postRestartUniqueBefore
	} else {
		// Cap pre-restart acknowledged credit by the per-restart clamped
		// carriedUniqueBound (never exceeding preRestartSubmitted) so duplicate
		// replays on an old Collector never subtract from rows submitted after
		// a rolling restart.
		carriedUniqueBound := drainSnap.carriedUniqueBound
		if carriedUniqueBound == 0 && drainSnap.carriedTelem.AcknowledgedRows > 0 {
			carriedUniqueBound = min(drainSnap.carriedTelem.AcknowledgedRows, drainSnap.preRestartSubmitted)
		} else {
			carriedUniqueBound = min(carriedUniqueBound, drainSnap.preRestartSubmitted)
		}
		postRestartSubmitted := max(int64(0), steadySubmitted-drainSnap.preRestartSubmitted)
		drainExpectedSubmitted = max(postRestartSubmitted, steadySubmitted-carriedUniqueBound)
		if reconcileBQ {
			drainOpts.allowIdleAfterMinAccounted = true
			drainOpts.minIdleAccounted = postRestartSubmitted
			drainOpts.idleQuiesce = max(2*time.Second, 2*(batchWaitCfg.batchProcTimeout+batchWaitCfg.queueBatchFlushTimeout))
		}
	}
	if drainSnap.postRestartBatches > 0 || drainExpectedSubmitted == 0 {
		drainOpts.minQuiesce = max(100*time.Millisecond, batchWaitCfg.batchProcTimeout+batchWaitCfg.queueBatchFlushTimeout)
	}
	return drainExpectedSubmitted, drainSinkAckedBefore, drainOpts
}

func applyCollectorLiveReconcileRUA(
	restartsCompleted int64,
	submitted int64,
	ackedRows int64,
	bqRec *BQReconciliationSummary,
	deliveredRows int64,
	elapsedSec float64,
	cpuCoresUsed float64,
	cpuUnavailable bool,
) (restartUnobservedAcks, newDeliveredRows int64, rowsPerSec, cpuCoresPer10k float64) {
	newDeliveredRows = deliveredRows
	if elapsedSec > 0 {
		rowsPerSec = float64(deliveredRows) / elapsedSec
		if !cpuUnavailable && rowsPerSec > 0 {
			cpuCoresPer10k = cpuCoresUsed / (rowsPerSec / 10000.0)
		}
	}
	if restartsCompleted > 0 && bqRec != nil && bqRec.Passed && ackedRows < submitted {
		restartUnobservedAcks = submitted - ackedRows
		newDeliveredRows = submitted
		if elapsedSec > 0 {
			rowsPerSec = float64(newDeliveredRows) / elapsedSec
			if !cpuUnavailable && rowsPerSec > 0 {
				cpuCoresPer10k = cpuCoresUsed / (rowsPerSec / 10000.0)
			}
		}
	}
	return restartUnobservedAcks, newDeliveredRows, rowsPerSec, cpuCoresPer10k
}

func (h *collectorRuntimeHandle) ComputeCPUDelta() (float64, bool) {
	h.mu.RLock()
	carried := h.carriedCPUSeconds
	unavail := h.cpuUnavailable
	beforeSec := h.cpuBeforeSec
	beforeOK := h.cpuBeforeOK
	pid := int(h.pid.Load())
	h.mu.RUnlock()
	afterSec, afterOK := readPIDCPUSeconds(pid)
	if unavail || !beforeOK || !afterOK {
		return 0, true
	}
	return carried + max(0.0, afterSec-beforeSec), false
}

func (h *collectorRuntimeHandle) ComputeFDDelta(after int, afterOK bool) (int, bool) {
	h.mu.RLock()
	carried := h.carriedFDDelta
	unavail := h.fdUnavailable
	before := h.fdBefore
	beforeOK := h.fdBeforeOK
	h.mu.RUnlock()
	if unavail || !beforeOK || !afterOK {
		return 0, false
	}
	curDelta := after - before
	if carried > 0 {
		return carried + max(0, curDelta), true
	}
	return curDelta, true
}

func (h *collectorRuntimeHandle) ComputeGoroutineDelta(after int, afterOK bool) (int, bool) {
	h.mu.RLock()
	carried := h.carriedGoroutineDelta
	unavail := h.goroutinesUnavailable
	before := h.goroutinesBefore
	beforeOK := h.goroutinesBeforeOK
	h.mu.RUnlock()
	if unavail || !beforeOK || !afterOK {
		return 0, false
	}
	curDelta := after - before
	if carried > 0 {
		return carried + max(0, curDelta), true
	}
	return curDelta, true
}

func (h *collectorRuntimeHandle) FinalizeActiveShutdown(ctxErr error) error {
	h.mu.Lock()
	h.finalized = true
	h.mu.Unlock()
	h.abortWarmRebaseline()
	h.stopOnce.Do(func() {
		close(h.stopWatchCh)
		h.watchWg.Wait()
	})
	h.mu.Lock()
	conn := h.conn
	proc := h.proc
	h.conn = nil
	h.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if proc == nil {
		return nil
	}
	return proc.finalizeShutdown(ctxErr)
}

func runCollectorWorkerPhasePrepared(
	ctx context.Context,
	cfg RunnerConfig,
	signal string,
	duration time.Duration,
	maxBatches int,
	workerBatches [][]collectorWorkerBatch,
	treeStride uint64,
	epochOffset uint64,
	makeBatch func(int) (collectorPreparedBatch, error),
	tracesClient ptraceotlp.GRPCClient,
	logsClient plogotlp.GRPCClient,
	metricsClient pmetricotlp.GRPCClient,
	childDoneCh <-chan struct{},
	dispatchSeq *atomic.Uint64,
	phaseSubmitted *bqfake.SubmittedKeySet,
	traceKeyOpts traceKeyRecordOptions,
	logKeyOpts logKeyRecordOptions,
	metricKeyOpts metricKeyRecordOptions,
) collectorPhaseStats {
	return runCollectorWorkerPhasePreparedWithOptions(
		ctx, cfg, signal, duration, maxBatches, workerBatches, treeStride, epochOffset,
		makeBatch, tracesClient, logsClient, metricsClient, childDoneCh, dispatchSeq,
		phaseSubmitted, traceKeyOpts, logKeyOpts, metricKeyOpts, nil, nil, nil, "",
	)
}

func runCollectorWorkerPhasePreparedWithOptions(
	ctx context.Context,
	cfg RunnerConfig,
	signal string,
	duration time.Duration,
	maxBatches int,
	workerBatches [][]collectorWorkerBatch,
	treeStride uint64,
	epochOffset uint64,
	makeBatch func(int) (collectorPreparedBatch, error),
	tracesClient ptraceotlp.GRPCClient,
	logsClient plogotlp.GRPCClient,
	metricsClient pmetricotlp.GRPCClient,
	childDoneCh <-chan struct{},
	dispatchSeq *atomic.Uint64,
	phaseSubmitted *bqfake.SubmittedKeySet,
	traceKeyOpts traceKeyRecordOptions,
	logKeyOpts logKeyRecordOptions,
	metricKeyOpts metricKeyRecordOptions,
	runtimeHandle *collectorRuntimeHandle,
	phaseSamples *reconcileSampleTracker,
	fakeSrv *bqfake.Server,
	targetTableKey string,
) collectorPhaseStats {
	if dispatchSeq == nil {
		dispatchSeq = new(atomic.Uint64)
	}
	if treeStride == 0 {
		if signal == "logs" && cfg.WorkloadProfile == WorkloadProfileAccessLogs {
			treeStride = computePrebuiltAccessLogSeqStride(1, cfg.BatchSize)
		} else {
			treeStride = computePrebuiltTreeStride(1, cfg.BatchSize)
		}
	}
	var (
		batchesAttempted      atomic.Int64
		batchesSucceeded      atomic.Int64
		batchesFailed         atomic.Int64
		recordsAttempted      atomic.Int64
		recordsSubmitted      atomic.Int64
		rejectedRecords       atomic.Int64
		dispatchedSourceBytes atomic.Int64
		dispatchedOTLPBytes   atomic.Int64
		dispatchedRecords     atomic.Int64
		hasPartialReject      atomic.Bool
		globalSeq             atomic.Int64
		prebuiltDispatchSeq   atomic.Uint64
		errOnce               sync.Once
		firstErr              error
	)

	callTimeout := cfg.CallTimeout
	if callTimeout <= 0 {
		callTimeout = 30 * time.Second
	}

	startPhase := time.Now()
	deadline := startPhase.Add(duration)
	phaseCtx, phaseCancel := context.WithDeadline(ctx, deadline)
	defer phaseCancel()

	var (
		pacerMu         sync.Mutex
		nextScheduled   = startPhase
		remainingBudget int64
		pacedBatchCap   = cfg.BatchSize
	)
	budgetLimited := cfg.TargetRate > 0 && maxBatches == 0
	if budgetLimited {
		totalBudget := max(int64(1), int64(math.Round(float64(cfg.TargetRate)*duration.Seconds())))
		remainingBudget = totalBudget
		pacedBatchCap = min(cfg.BatchSize, max(1, cfg.TargetRate/max(4, cfg.Workers)))
	}

	rpcParentCtx, rpcParentCancel := context.WithCancel(ctx)
	defer rpcParentCancel()

	if childDoneCh != nil {
		go func() {
			select {
			case <-childDoneCh:
				phaseCancel()
				rpcParentCancel()
			case <-phaseCtx.Done():
			}
		}()
	}

	baseTime := benchmarkGeneratorBaseTime(cfg)
	perWorkerLatencies := make([]latencyHistogram, cfg.Workers)

	var wg sync.WaitGroup
	for workerID := range cfg.Workers {
		wg.Add(1)
		go func(wID int) {
			defer wg.Done()
			var workerSubmitted *bqfake.SubmittedKeySet
			if phaseSubmitted != nil {
				workerSubmitted = bqfake.NewSubmittedKeySet()
				defer func() {
					phaseSubmitted.Merge(workerSubmitted)
				}()
			}
			var (
				hasWorkerPrebuilt bool
				myBatches         []collectorWorkerBatch
			)
			if wID < len(workerBatches) && len(workerBatches[wID]) > 0 {
				hasWorkerPrebuilt = true
				myBatches = workerBatches[wID]
			}
			localSeq := 0
			for phaseCtx.Err() == nil && time.Now().Before(deadline) {
				gSeq := int(globalSeq.Add(1))
				if maxBatches > 0 && gSeq > maxBatches {
					return
				}

				var (
					batchRows       int64
					prebuiltOrdinal uint64
				)
				if cfg.TargetRate > 0 {
					pacerMu.Lock()
					if !nextScheduled.Before(deadline) || (budgetLimited && remainingBudget <= 0) {
						pacerMu.Unlock()
						if maxBatches == 0 {
							<-phaseCtx.Done()
						}
						return
					}
					if budgetLimited {
						batchRows = min(remainingBudget, int64(pacedBatchCap))
						remainingBudget -= batchRows
					} else {
						batchRows = int64(cfg.BatchSize)
					}
					if hasWorkerPrebuilt {
						prebuiltOrdinal = prebuiltDispatchSeq.Add(1) - 1
					}
					scheduledAt := nextScheduled
					nextScheduled = nextScheduled.Add(time.Duration(float64(time.Second) * float64(batchRows) / float64(cfg.TargetRate)))
					pacerMu.Unlock()

					if waitDur := time.Until(scheduledAt); waitDur > 0 {
						timer := time.NewTimer(waitDur)
						select {
						case <-phaseCtx.Done():
							timer.Stop()
							return
						case <-timer.C:
						}
					}
					if phaseCtx.Err() != nil {
						return
					}
				} else {
					batchRows = int64(cfg.BatchSize)
					if hasWorkerPrebuilt {
						prebuiltOrdinal = prebuiltDispatchSeq.Add(1) - 1
					}
				}

				if cfg.workerHook != nil {
					cfg.workerHook(wID, localSeq)
				}

				var (
					batch collectorPreparedBatch
					err   error
				)
				if hasWorkerPrebuilt {
					d := prebuiltOrdinal
					slotIdx := int(d % uint64(len(myBatches)))
					epoch := d / uint64(len(myBatches))
					batch = myBatches[slotIdx].batch
					if int(batchRows) < cfg.BatchSize {
						batch, err = sliceCollectorPreparedBatch(batch, signal, int(batchRows))
						if err != nil {
							batchesAttempted.Add(1)
							batchesFailed.Add(1)
							errOnce.Do(func() { firstErr = err })
							localSeq++
							continue
						}
					}
					if batch.recordCount > 0 {
						treeDelta := (epochOffset + epoch) * treeStride
						stampCollectorPreparedBatchTreeEpoch(signal, batch, baseTime, treeStride, treeDelta, dispatchSeq, cfg.UpstreamInsertID)
					}
				} else {
					batch, err = makeBatch(int(batchRows))
					if err != nil {
						batchesAttempted.Add(1)
						batchesFailed.Add(1)
						errOnce.Do(func() { firstErr = err })
						localSeq++
						continue
					}
				}
				localSeq++

				if runtimeHandle != nil && !runtimeHandle.WaitReady(phaseCtx) {
					return
				}
				batchesAttempted.Add(1)
				recordsAttempted.Add(batch.recordCount)
				dispatchedSourceBytes.Add(batch.sourceBytes)
				dispatchedOTLPBytes.Add(batch.otlpBytes)
				dispatchedRecords.Add(batch.recordCount)

				var pendingSamples []pendingSampleSlot
				if phaseSamples != nil {
					switch signal {
					case "traces":
						pendingSamples = prepareReconcileTraceSamples(phaseSamples, batch.tracesReq.Traces(), traceKeyOpts)
					case "logs":
						pendingSamples = prepareReconcileLogSamples(phaseSamples, batch.logsReq.Logs(), logKeyOpts)
					case "metrics":
						pendingSamples = prepareReconcileMetricSamples(phaseSamples, batch.metricsReq.Metrics(), metricKeyOpts)
					}
				}

				var (
					rejected int64
					rpcErr   error
					rpcMs    float64
					exported bool
				)
				const maxRestartRetries = 8
				for attempt := range maxRestartRetries {
					if attempt > 0 && runtimeHandle != nil && !runtimeHandle.WaitReady(rpcParentCtx) {
						rpcErr = rpcParentCtx.Err()
						if rpcErr == nil {
							rpcErr = errors.New("collector OTLP client unavailable after restart")
						}
						break
					}
					var (
						rpcGen   uint64
						usedConn *grpc.ClientConn
					)
					tCli, lCli, mCli := tracesClient, logsClient, metricsClient
					if runtimeHandle != nil {
						rpcGen, usedConn, tCli, lCli, mCli = runtimeHandle.beginRPC()
						if usedConn == nil {
							if !runtimeHandle.WaitReady(rpcParentCtx) {
								rpcErr = rpcParentCtx.Err()
								if rpcErr == nil {
									rpcErr = errors.New("collector OTLP client unavailable after restart")
								}
								break
							}
							if runtimeHandle.CurrentConn() == nil {
								rpcErr = errors.New("collector OTLP client unavailable after restart")
								break
							}
							continue
						}
					}
					rpcCtx, cancel := context.WithTimeout(rpcParentCtx, callTimeout)
					rpcStart := time.Now()
					rejected, rpcErr = exportCollectorBatch(rpcCtx, signal, batch, tCli, lCli, mCli)
					rpcMs = float64(time.Since(rpcStart).Microseconds()) / 1000.0
					cancel()
					if rpcErr == nil {
						exported = true
						if runtimeHandle != nil {
							if acc := max(int64(0), batch.recordCount-rejected); acc > 0 {
								runtimeHandle.RecordAccepted(rpcGen, acc)
							}
							runtimeHandle.endRPC()
						}
						break
					}
					if runtimeHandle != nil {
						runtimeHandle.endRPC()
					}
					if runtimeHandle == nil || ctx.Err() != nil {
						break
					}
					// Retry the same batch transparently when an OTLP RPC fails across
					// a scheduled rolling restart boundary.
					if (runtimeHandle.IsRestarting() || runtimeHandle.CurrentConn() != usedConn) && attempt < maxRestartRetries-1 {
						// Credit exact batch identities as uncertain commits in case the
						// old Collector committed them to bqfake before the OTLP reply
						// reached the client.
						if fakeSrv != nil && targetTableKey != "" {
							retryKeys := bqfake.NewSubmittedKeySet()
							switch signal {
							case "traces":
								recordDispatchedTracesKeys(retryKeys, batch.tracesReq.Traces(), traceKeyOpts)
							case "logs":
								recordDispatchedLogsKeys(retryKeys, batch.logsReq.Logs(), logKeyOpts)
							case "metrics":
								recordDispatchedMetricsKeys(retryKeys, batch.metricsReq.Metrics(), metricKeyOpts)
							}
							fakeSrv.CreditUncertainSubmittedKeys(targetTableKey, retryKeys)
						}
						if !runtimeHandle.WaitReady(rpcParentCtx) {
							break
						}
						continue
					}
					break
				}

				if !exported || rpcErr != nil {
					phaseSamples.DiscardPending(pendingSamples)
					if ctx.Err() != nil {
						return
					}
					if rpcErr == nil {
						rpcErr = errors.New("collector OTLP batch not exported before restart retry limit")
					}
					batchesFailed.Add(1)
					errOnce.Do(func() { firstErr = rpcErr })
					if childDoneCh != nil {
						select {
						case <-childDoneCh:
							return
						default:
						}
					}
					continue
				}

				perWorkerLatencies[wID].Record(rpcMs)
				if rejected > 0 {
					rejectedRecords.Add(rejected)
				}
				accepted := max(int64(0), batch.recordCount-rejected)
				if accepted == 0 && batch.recordCount > 0 {
					phaseSamples.DiscardPending(pendingSamples)
					batchesFailed.Add(1)
					errOnce.Do(func() {
						firstErr = fmt.Errorf("collector rejected all %d records in batch", batch.recordCount)
					})
					continue
				}
				if rejected > 0 && accepted > 0 {
					hasPartialReject.Store(true)
				}
				if workerSubmitted != nil && rejected == 0 && accepted > 0 {
					switch signal {
					case "traces":
						recordDispatchedTracesKeys(workerSubmitted, batch.tracesReq.Traces(), traceKeyOpts)
					case "logs":
						recordDispatchedLogsKeys(workerSubmitted, batch.logsReq.Logs(), logKeyOpts)
					case "metrics":
						recordDispatchedMetricsKeys(workerSubmitted, batch.metricsReq.Metrics(), metricKeyOpts)
					}
				}
				if phaseSamples != nil {
					if rejected == 0 && accepted > 0 {
						phaseSamples.CommitPending(pendingSamples)
						switch signal {
						case "traces":
							recordTracesEventBounds(phaseSamples, batch.tracesReq.Traces())
						case "logs":
							recordLogsEventBounds(phaseSamples, batch.logsReq.Logs())
						case "metrics":
							recordMetricsEventBounds(phaseSamples, batch.metricsReq.Metrics())
						}
					} else {
						phaseSamples.DiscardPending(pendingSamples)
					}
				}
				batchesSucceeded.Add(1)
				recordsSubmitted.Add(accepted)
			}
		}(workerID)
	}
	wg.Wait()

	var mergedLatencies latencyHistogram
	for i := range perWorkerLatencies {
		mergedLatencies.Merge(&perWorkerLatencies[i])
	}

	return collectorPhaseStats{
		batchesAttempted:      batchesAttempted.Load(),
		batchesSucceeded:      batchesSucceeded.Load(),
		batchesFailed:         batchesFailed.Load(),
		recordsAttempted:      recordsAttempted.Load(),
		recordsSubmitted:      recordsSubmitted.Load(),
		rejectedRecords:       rejectedRecords.Load(),
		dispatchedSourceBytes: dispatchedSourceBytes.Load(),
		dispatchedOTLPBytes:   dispatchedOTLPBytes.Load(),
		dispatchedRecords:     dispatchedRecords.Load(),
		hasPartialReject:      hasPartialReject.Load(),
		latencyHist:           mergedLatencies,
		firstErr:              firstErr,
	}
}

func collectorTargetTable(signal string) string {
	switch signal {
	case "traces":
		return "otel_spans"
	case "logs":
		return "otel_logs"
	case "metrics":
		return "otel_metrics"
	default:
		return "otel_logs"
	}
}

func runCollectorSingleSignal(ctx context.Context, cfg RunnerConfig, signal string) (SignalResult, error, error) {
	return runCollectorSingleSignalWithFake(ctx, cfg, signal, nil)
}

func runCollectorSingleSignalWithFake(ctx context.Context, cfg RunnerConfig, signal string, injectedFake *bqfake.Server) (SignalResult, error, error) {
	return runCollectorSingleSignalWithProbes(ctx, cfg, signal, injectedFake, collectorProcessSampler{})
}

func runCollectorSingleSignalWithProbes(ctx context.Context, cfg RunnerConfig, signal string, injectedFake *bqfake.Server, probes collectorProcessSampler) (SignalResult, error, error) {
	hasCustomProbes := probes.now != nil || probes.readMemMB != nil || probes.readFDs != nil
	if probes.now == nil {
		probes.now = time.Now
	}
	if probes.readMemMB == nil {
		probes.readMemMB = readPIDMemoryMB
	}
	if probes.readFDs == nil {
		probes.readFDs = readPIDOpenFDs
	}
	if isLiveSinkConfig(cfg) && cfg.liveRunBaseTime.IsZero() {
		cfg.liveRunBaseTime = time.Now().UTC().Truncate(time.Second)
	}
	resolvedBin, err := resolveCollectorBinaryPath(cfg.CollectorBin)
	if err != nil {
		return SignalResult{}, nil, err
	}

	resolvedCfgPath := resolveCollectorConfigPath(cfg.CollectorConfig)
	rawYAML, err := readCollectorConfigFile(resolvedCfgPath)
	if err != nil {
		return SignalResult{}, nil, fmt.Errorf("reading collector config %q: %w", cfg.CollectorConfig, err)
	}

	useBQFake := !cfg.CollectorAllowLive
	var fakeSrv *bqfake.Server
	if useBQFake {
		if injectedFake != nil {
			fakeSrv = injectedFake
		} else {
			fakeSrv, err = bqfake.New()
			if err != nil {
				return SignalResult{}, nil, fmt.Errorf("starting bqfake for collector mode: %w", err)
			}
			defer func() { _ = fakeSrv.Close() }()
			fakeSrv.SetDiscardRows(true)
		}
		seedLoc := strings.TrimSpace(cfg.Location)
		if seedLoc == "" {
			seedLoc = "US"
		}
		fakeSrv.SeedDataset(cfg.ProjectID, cfg.DatasetID, seedLoc)
	}

	var faultSched *FaultSchedule
	if strings.TrimSpace(cfg.FaultSchedule) != "" {
		faultSched, err = ParseFaultSchedule(cfg.FaultSchedule)
		if err != nil {
			return SignalResult{}, nil, fmt.Errorf("parsing fault_schedule: %w", err)
		}
	}

	var sharedStorageDir string
	if faultSched != nil && faultSched.HasKind(FaultKindCollectorRestart) {
		sharedStorageDir, err = os.MkdirTemp("", "bq-otel-collector-storage-*")
		if err != nil {
			return SignalResult{}, nil, fmt.Errorf("creating shared collector storage directory: %w", err)
		}
		defer func() { _ = os.RemoveAll(sharedStorageDir) }()
	}

	var (
		usesNullIDTracker       bool
		usesTaggedTracker       bool
		faultSimEnabled         = fakeSrv != nil && (cfg.SimulateThrottleEvery > 0 || cfg.SimulateAckDelay > 0 || faultSched != nil)
		effectiveUniquePayloads = cfg.UniquePayloads
		batchCfg                = cfg
		workerBatches           [][]collectorWorkerBatch
		treeStride              uint64 = 7
		makeBatch               func(int) (collectorPreparedBatch, error)
		warmupPartialMakeBatch  func(int) (collectorPreparedBatch, error)
		steadyPartialMakeBatch  func(int) (collectorPreparedBatch, error)
		warmupEpochOffset       uint64
	)
	batchCfg.UniquePayloads = effectiveUniquePayloads

	launchSpec := collectorLaunchSpec{
		collectorBin:    resolvedBin,
		collectorBinArg: cfg.CollectorBin,
		rawYAML:         rawYAML,
		cfg:             cfg,
		signal:          signal,
		useBQFake:       useBQFake,
		fakeSrv:         fakeSrv,
		extraOTLPCount:  max(0, countActiveSignalOTLPReceivers(rawYAML, signal)-1),
		maxProcs:        cfg.MaxProcs,
		reuseStorageDir: sharedStorageDir,
		beforeStart: func(meta collectorRewriteMeta) error {
			if faultSched != nil && faultSched.HasKind(FaultKindCollectorRestart) && !meta.hasPersistentSendingQueueStorage {
				return fmt.Errorf(
					"fault_schedule includes collector_restart, which requires persistent sending_queue.storage (file_storage*) enabled on collector exporter %q and in service.extensions",
					meta.exporterDiagnosticID(),
				)
			}
			if fakeSrv != nil && meta.effectiveLocation != "" {
				fakeSrv.SeedDataset(cfg.ProjectID, cfg.DatasetID, meta.effectiveLocation)
			}
			if seedErr := seedCollectorBQFakeTable(fakeSrv, cfg.ProjectID, cfg.DatasetID, signal, meta); seedErr != nil {
				return seedErr
			}

			usesNullIDTracker = signal == "logs" && !meta.effectiveLogsSynthesizeInsertID && !cfg.UpstreamInsertID
			usesTaggedTracker = signal == "metrics" || (signal == "logs" && meta.effectiveLogsSynthesizeInsertID && !cfg.UpstreamInsertID)
			if faultSimEnabled && cfg.TargetRate > 0 {
				var limit int64
				if usesNullIDTracker {
					limit = int64(fakeSrv.MaxTrackedNullIDLogRows())
				} else {
					limit = int64(fakeSrv.MaxTrackedGeneratedRowsForSignal(signal, usesTaggedTracker))
				}
				estimatedRows := max(int64(1), int64(math.Round(float64(cfg.TargetRate)*cfg.Duration.Seconds())))
				if estimatedRows > limit {
					return fmt.Errorf(
						"estimated steady-state volume (%d rows at rate=%d for duration=%s) exceeds bqfake unique-acked row tracking limit (%d) on destination table %q; lower -rate or -duration so fault-simulated runs stay within %d unique rows, or omit -simulate-throttle-every / -simulate-ack-delay",
						estimatedRows, cfg.TargetRate, cfg.Duration, limit, meta.effectiveTable, limit,
					)
				}
			}

			usePrebuilt := !effectiveUniquePayloads && !collectorUsesDynamicPacing(cfg)
			if usePrebuilt {
				if bErr := validatePrebuiltBatchBudget(cfg); bErr != nil {
					return bErr
				}
			}
			if usePrebuilt && cfg.Workers > 0 {
				geom := computeWorkerSlotGeometry(cfg, signal)
				if geom.seedBatchCount > 0 {
					seedMakeBatch, sErr := newCollectorBatchBuilder(batchCfg, signal)
					if sErr != nil {
						return sErr
					}
					seedBatches := make([]collectorPreparedBatch, geom.seedBatchCount)
					for i := range geom.seedBatchCount {
						sb, bErr := seedMakeBatch(cfg.BatchSize)
						if bErr != nil {
							return bErr
						}
						seedBatches[i] = sb
					}
					workerBatches = buildCollectorWorkerBatchesFromPrebuilt(cfg.Workers, seedBatches, true)
					seedBatches = nil
					if signal == "logs" && cfg.WorkloadProfile == WorkloadProfileAccessLogs {
						treeStride = computePrebuiltAccessLogSeqStride(geom.seedBatchCount, cfg.BatchSize)
					} else {
						treeStride = computePrebuiltTreeStride(geom.seedBatchCount, cfg.BatchSize)
					}
				}
			}
			if len(workerBatches) == 0 {
				var makeBatchSeed uint64
				if cfg.WarmupDuration > 0 && !usePrebuilt {
					makeBatchSeed = uint64(warmupTreeBaseOffset)
				}
				var mErr error
				makeBatch, mErr = newCollectorBatchBuilderWithSeed(batchCfg, signal, makeBatchSeed)
				if mErr != nil {
					return mErr
				}
				warmupPartialMakeBatch = makeBatch
				steadyPartialMakeBatch = makeBatch
				if signal == "logs" && cfg.WorkloadProfile == WorkloadProfileAccessLogs {
					treeStride = computePrebuiltAccessLogSeqStride(1, cfg.BatchSize)
				} else {
					treeStride = computePrebuiltTreeStride(1, cfg.BatchSize)
				}
			}
			if signal == "logs" && cfg.WorkloadProfile == WorkloadProfileAccessLogs {
				warmupEpochOffset = max(uint64(1), (uint64(warmupAccessLogSeqOffset)+treeStride-1)/treeStride)
			} else {
				warmupEpochOffset = max(uint64(1), (uint64(warmupTreeBaseOffset)+treeStride-1)/treeStride)
			}
			return nil
		},
	}
	started, err := startCollectorWithLoopbackRetry(ctx, launchSpec)
	if err != nil {
		return SignalResult{}, nil, err
	}
	var runtimeHandle *collectorRuntimeHandle
	defer func() {
		if runtimeHandle != nil {
			runtimeHandle.Close()
		} else {
			started.cleanup()
		}
	}()

	cmd := started.cmd
	doneCh := started.doneCh
	cmdWaitErr := started.cmdWaitErr
	diag := started.diag
	meta := started.meta
	otlpAddr := started.otlpAddr
	metricsAddr := started.metricsAddr
	terminateCollector := started.terminate

	metricsClientHTTP, metricsTransport := newCollectorMetricsHTTPClient()
	defer metricsTransport.CloseIdleConnections()

	conn, err := dialCollectorOTLPClient(otlpAddr)
	if err != nil {
		return SignalResult{}, nil, fmt.Errorf("dialing collector OTLP gRPC %s: %w", otlpAddr, err)
	}
	defer func() {
		if runtimeHandle == nil {
			_ = conn.Close()
		}
	}()
	if cfg.WarmupDuration <= 0 {
		connectCollectorOTLPClient(ctx, conn, 2*time.Second)
	}

	tracesClient := ptraceotlp.NewGRPCClient(conn)
	logsClient := plogotlp.NewGRPCClient(conn)
	metricsClient := pmetricotlp.NewGRPCClient(conn)

	drainTimeout := max(collectorMinDrainTimeout, cfg.CallTimeout)
	totalBatchTimeout := meta.batchProcessorTimeout + meta.queueBatchFlushTimeout
	if totalBatchTimeout > 0 {
		drainTimeout = max(drainTimeout, 2*totalBatchTimeout+5*time.Second)
	}
	batchWaitCfg := collectorBatchWaitConfig{
		batchProcTimeout:       meta.batchProcessorTimeout,
		batchProcSendSize:      meta.batchProcessorSendSize,
		queueBatchFlushTimeout: meta.queueBatchFlushTimeout,
		queueBatchMinItems:     meta.queueBatchMinItems,
	}
	baseMetrics, err := scrapeCollectorMetrics(ctx, metricsClientHTTP, metricsAddr, signal, meta.activeExporterID)
	if err != nil {
		return SignalResult{}, nil, err
	}

	var dispatchSeq atomic.Uint64
	targetTableKey := bqfake.CanonicalTableKey(cfg.ProjectID, cfg.DatasetID, meta.effectiveTable)
	activeTrackingLimit := func(snap bqfake.TableStatsSnapshot, rec bqfake.ReconciliationResult) (int, string) {
		if usesNullIDTracker && !snap.UniqueSaturated && !rec.Saturated {
			if _, tier2Hashes := fakeSrv.UniqueAckedTierCountsForTable(targetTableKey); tier2Hashes == 0 {
				return fakeSrv.MaxTrackedNullIDLogRows(), bqfake.SaturationUnitRows
			}
		}
		return effectiveUniqueSaturatedLimit(fakeSrv, targetTableKey, signal, usesTaggedTracker, snap, rec)
	}
	formatWarmupUniqueAckedSaturatedErr := func(snap bqfake.TableStatsSnapshot, rec bqfake.ReconciliationResult) error {
		limit, unit := activeTrackingLimit(snap, rec)
		return fmt.Errorf(
			"bqfake warmup unique-acked row tracking saturated at %d %s on destination table %q; warmup distinct-row delivery cannot be verified (lower -rate, shorten warmup_duration, or omit -soak so warmup stays within %d %s)",
			limit, unit, meta.effectiveTable, limit, unit,
		)
	}
	formatUniqueAckedSaturatedErr := func(snap bqfake.TableStatsSnapshot, rec bqfake.ReconciliationResult) error {
		limit, unit := activeTrackingLimit(snap, rec)
		if faultSimEnabled {
			return fmt.Errorf(
				"bqfake unique-acked row tracking saturated at %d %s on destination table %q; unique_delivery_verified cannot be asserted (lower -rate or -duration so fault-simulated runs stay within %d %s, or disable -simulate-throttle-every / -simulate-ack-delay)",
				limit, unit, meta.effectiveTable, limit, unit,
			)
		}
		return fmt.Errorf(
			"bqfake unique-acked row tracking saturated at %d %s on destination table %q; unique_delivery_verified cannot be asserted (lower -rate or -duration so runs stay within %d %s)",
			limit, unit, meta.effectiveTable, limit, unit,
		)
	}

	pid := cmd.Process.Pid
	var keyRedactor *redact.Redactor
	redactorOK := true
	if meta.effectiveRedaction {
		if !meta.effectiveRedactionConfig.Enabled {
			redactorOK = false
		} else {
			keyRedactor, redactorOK = buildBenchRedactor(meta.effectiveRedactionConfig, meta.effectiveLimits.MaxNestingDepth)
		}
	}
	needsDerivedTag := (signal == "logs" && meta.effectiveLogsSynthesizeInsertID && !cfg.UpstreamInsertID) || signal == "metrics"
	canPredictDerivedTag := redactorOK && (!meta.pipelineModifiesNonIdentityAttrs || meta.canSimulateNonIdentityAttrs)
	canReconcile := !meta.pipelineAltersIdentityKeys && redactorOK && (!needsDerivedTag || canPredictDerivedTag)
	if cfg.ReconcileBQ && !canReconcile {
		return SignalResult{}, nil, fmt.Errorf(
			"-reconcile-bq requires deterministic row-key and payload-checksum prediction for signal %q, which is unavailable with the current Collector processor/redaction pipeline",
			signal,
		)
	}
	var attrOps []collectorAttrOp
	if canReconcile {
		attrOps = meta.nonIdentityAttrOps
	}
	effectiveLimits := transformLimitsFromExporterConfig(meta.effectiveLimits)
	digestOffloader := newDigestOnlyPayloadOffloader(meta.effectiveOffloadConfig)
	traceKeyOpts := traceKeyRecordOptions{
		redactor:         keyRedactor,
		attrOps:          attrOps,
		limits:           effectiveLimits,
		payloadOffloader: digestOffloader,
	}
	logKeyOpts := logKeyRecordOptions{
		logNameAttr:        meta.effectiveLogsLogNameAttr,
		insertIDAttr:       meta.effectiveLogsInsertIDAttr,
		synthesizeInsertID: meta.effectiveLogsSynthesizeInsertID,
		predictDerivedTag:  canPredictDerivedTag,
		redactor:           keyRedactor,
		attrOps:            attrOps,
		limits:             effectiveLimits,
		payloadOffloader:   digestOffloader,
	}
	metricKeyOpts := metricKeyRecordOptions{
		predictDerivedTag: canPredictDerivedTag,
		redactor:          keyRedactor,
		attrOps:           attrOps,
		limits:            effectiveLimits,
	}
	// Enable unique tracking once per signal before any warmup phase so steady-state
	// replays of warmup rows remain recognized and counted against delta tracking.
	if fakeSrv != nil {
		fakeSrv.SetTrackUniqueAcked(true)
	}
	if cfg.WarmupDuration > 0 {
		warmupRunCtx := ctx
		var (
			cancelWarmupRun       context.CancelFunc
			warmupBeforeSnap      bqfake.TableStatsSnapshot
			warmupSubmitted       *bqfake.SubmittedKeySet
			warmupSinkAckedBefore int64
			warmupSinkAckedFn     func() int64
			warmupFaultSimEnabled bool
		)
		if fakeSrv != nil {
			// Periodic faults are only activated after warmup, so only relax warmup
			// replay/commit checks when retry/delay faults were already queued for warmup.
			warmupFaultSimEnabled = faultSimEnabled && fakeSrv.PendingFaultsForTable(targetTableKey) > 0
			warmupRunCtx, cancelWarmupRun = context.WithCancel(ctx)
			fakeSrv.SetOnUniqueAckedSaturated(func(tbl string) {
				if tbl == "" || tbl == targetTableKey {
					cancelWarmupRun()
				}
			})
			fakeSrv.BeginUniqueAckedPhase(targetTableKey)
			warmupBeforeSnap = fakeSrv.TableStatsSnapshotForTable(targetTableKey)
			if canReconcile {
				warmupSubmitted = bqfake.NewSubmittedKeySet()
			}
			warmupSinkAckedBefore = warmupBeforeSnap.UniqueAckedRows
			warmupSinkAckedFn = func() int64 {
				snap := fakeSrv.TableStatsSnapshotForTable(targetTableKey)
				if snap.UniqueSaturated {
					return math.MaxInt64
				}
				return snap.UniqueAckedRows
			}
		}
		dispatchSeq.Store(warmupAccessLogSeqOffset)
		warmupStats := runCollectorWorkerPhasePrepared(
			warmupRunCtx, cfg, signal, cfg.WarmupDuration, cfg.warmupMaxBatches,
			workerBatches, treeStride, warmupEpochOffset,
			warmupPartialMakeBatch, tracesClient, logsClient, metricsClient, doneCh, &dispatchSeq,
			warmupSubmitted, traceKeyOpts, logKeyOpts, metricKeyOpts,
		)
		if cancelWarmupRun != nil {
			cancelWarmupRun()
		}
		if fakeSrv != nil {
			fakeSrv.SetOnUniqueAckedSaturated(nil)
		}
		if fakeSrv != nil {
			if snap := fakeSrv.TableStatsSnapshotForTable(targetTableKey); snap.UniqueSaturated {
				_ = conn.Close()
				terminateCollector()
				satErr := formatWarmupUniqueAckedSaturatedErr(snap, bqfake.ReconciliationResult{})
				return SignalResult{}, errors.Join(warmupStats.firstErr, satErr), satErr
			}
		}
		if ctx.Err() != nil {
			return SignalResult{}, warmupStats.firstErr, ctx.Err()
		}
		if warmupStats.firstErr != nil && !cfg.AllowPartialFailures {
			return SignalResult{}, warmupStats.firstErr, warmupStats.firstErr
		}
		warmupAfter, _, drainErr := drainCollectorPipelineWithBatchWait(
			ctx, metricsClientHTTP, metricsAddr, signal, meta.activeExporterID,
			baseMetrics, warmupStats.recordsSubmitted, drainTimeout, doneCh, cmdWaitErr, diag,
			warmupSinkAckedBefore, warmupSinkAckedFn, batchWaitCfg,
		)
		if drainErr != nil {
			if fakeSrv != nil {
				if snap := fakeSrv.TableStatsSnapshotForTable(targetTableKey); snap.UniqueSaturated {
					_ = conn.Close()
					terminateCollector()
					satErr := formatWarmupUniqueAckedSaturatedErr(snap, bqfake.ReconciliationResult{})
					return SignalResult{}, errors.Join(warmupStats.firstErr, satErr), satErr
				}
			}
			return SignalResult{}, warmupStats.firstErr, drainErr
		}
		var (
			warmupCommitted       int64
			warmupUnique          int64
			warmupReplayed        int64
			warmupUnexpected      int64
			warmupUncertainFaults int64
			warmupUncertainRows   int64
			warmupDelayedAcks     int64
			warmupReplayAllowed   bool
			warmupAfterSnap       bqfake.TableStatsSnapshot
			warmupRec             bqfake.ReconciliationResult
			warmupHasRec          bool
		)
		warmupTelem, warmupSendFailed := diffCollectorTelemetry(baseMetrics, warmupAfter)
		warmupEnqueueFailed := max(int64(0), warmupAfter.EnqueueFailed-baseMetrics.EnqueueFailed)
		if fakeSrv != nil {
			if warmupSubmitted != nil && !warmupStats.hasPartialReject {
				warmupAfterSnap, warmupRec = fakeSrv.ReconcileAndSnapshotForTable(targetTableKey, warmupSubmitted)
				warmupHasRec = true
			} else {
				warmupAfterSnap = fakeSrv.TableStatsSnapshotForTable(targetTableKey)
			}
			if warmupAfterSnap.UniqueSaturated || warmupRec.Saturated {
				_ = conn.Close()
				terminateCollector()
				satErr := formatWarmupUniqueAckedSaturatedErr(warmupAfterSnap, warmupRec)
				return SignalResult{}, errors.Join(warmupStats.firstErr, satErr), satErr
			}
			warmupUncertainFaults = max(int64(0), warmupAfterSnap.TriggeredUncertainCommitFaults-warmupBeforeSnap.TriggeredUncertainCommitFaults)
			warmupUncertainRows = max(int64(0), warmupAfterSnap.TriggeredUncertainCommitRows-warmupBeforeSnap.TriggeredUncertainCommitRows)
			warmupDelayedAcks = max(int64(0), warmupAfterSnap.TriggeredDelayedAckFaults-warmupBeforeSnap.TriggeredDelayedAckFaults)
			warmupReplayAllowed = warmupFaultSimEnabled && (warmupTelem.Retries > 0 || warmupUncertainFaults > 0)
			warmupCommitted = max(int64(0), warmupAfterSnap.AckedRows-warmupBeforeSnap.AckedRows)
			warmupRawUnique := max(int64(0), warmupAfterSnap.UniqueAckedRows-warmupBeforeSnap.UniqueAckedRows)
			warmupRawBytes := max(int64(0), warmupAfterSnap.UniqueAckedBytes-warmupBeforeSnap.UniqueAckedBytes)
			warmupNullRepeatRows := max(int64(0), warmupAfterSnap.NullIDRepeatRows-warmupBeforeSnap.NullIDRepeatRows)
			warmupNullRepeatBytes := max(int64(0), warmupAfterSnap.NullIDRepeatBytes-warmupBeforeSnap.NullIDRepeatBytes)
			warmupUnique, _, warmupReplayed, warmupUnexpected = computeFakePhaseDeliveryStats(
				warmupCommitted, warmupRawUnique, warmupRawBytes,
				warmupNullRepeatRows, warmupNullRepeatBytes,
				warmupRec, warmupHasRec, warmupReplayAllowed,
			)
		}
		warmupAckBad := warmupTelem.AcknowledgedRows != warmupStats.recordsSubmitted
		if warmupReplayAllowed && fakeSrv != nil {
			warmupAckBad = warmupTelem.AcknowledgedRows < warmupStats.recordsSubmitted || warmupTelem.AcknowledgedRows > warmupCommitted
		}
		maxWarmupReplays := warmupUncertainRows
		if warmupDelayedAcks > 0 && warmupTelem.Retries > 0 && cfg.BatchSize > 0 {
			maxWarmupReplays += warmupTelem.Retries * int64(cfg.BatchSize)
		}
		warmupReplayExceedsObserved := warmupRec.UnexplainedReplayRows > 0 || warmupReplayed > maxWarmupReplays
		warmupFakeBad := fakeSrv != nil && (warmupUnique != warmupStats.recordsSubmitted ||
			(warmupHasRec && (warmupRec.MissingRows > 0 || warmupUnexpected > 0)) ||
			(!warmupReplayAllowed && (warmupCommitted != warmupStats.recordsSubmitted || warmupReplayed != 0 || warmupRec.UnexplainedReplayRows > 0)) ||
			(warmupReplayAllowed && warmupReplayExceedsObserved))
		if !cfg.AllowPartialFailures && (warmupStats.batchesFailed > 0 || warmupStats.rejectedRecords > 0 || warmupSendFailed > 0 || warmupEnqueueFailed > 0 || warmupTelem.RejectedRows > 0 || warmupTelem.QuarantinedRows > 0 || warmupAckBad || warmupFakeBad) {
			sendErr := fmt.Errorf(
				"collector warmup failed gate for %s (submitted=%d, otlp_rejected=%d, acked=%d, committed=%d, unique_committed=%d, replayed=%d, unexplained_replays=%d, retries=%d, uncertain_faults=%d, missing=%d, unexpected=%d, rejected=%d, quarantined=%d, send_failed=%d, enqueue_failed=%d)",
				signal, warmupStats.recordsSubmitted, warmupStats.rejectedRecords, warmupTelem.AcknowledgedRows, warmupCommitted, warmupUnique, warmupReplayed,
				warmupRec.UnexplainedReplayRows, warmupTelem.Retries, warmupUncertainFaults,
				warmupRec.MissingRows, warmupUnexpected,
				warmupTelem.RejectedRows, warmupTelem.QuarantinedRows, warmupSendFailed, warmupEnqueueFailed,
			)
			return SignalResult{}, errors.Join(warmupStats.firstErr, sendErr), sendErr
		}
		dispatchSeq.Store(0)
		if len(workerBatches) == 0 {
			makeBatch, err = newCollectorBatchBuilder(batchCfg, signal)
			if err != nil {
				return SignalResult{}, nil, err
			}
			steadyPartialMakeBatch = makeBatch
		}
		baseMetrics = warmupAfter
	}

	var (
		steadyBeforeSnap     bqfake.TableStatsSnapshot
		quarantineBeforeSnap bqfake.TableStatsSnapshot
		steadySubmitted      *bqfake.SubmittedKeySet
		sampleTracker        *reconcileSampleTracker
		sinkAckedBefore      int64
		sinkAckedFn          func() int64
		quarantineTable      = strings.TrimSpace(meta.effectiveQuarantineTable)
		quarantineTableKey   string
	)
	if quarantineTable == "" {
		quarantineTable = "otel_quarantine"
	}
	quarantineTableKey = bqfake.CanonicalTableKey(cfg.ProjectID, cfg.DatasetID, quarantineTable)
	if fakeSrv != nil {
		fakeSrv.BeginUniqueAckedPhase(targetTableKey)
		steadyBeforeSnap = fakeSrv.TableStatsSnapshotForTable(targetTableKey)
		quarantineBeforeSnap = fakeSrv.TableStatsSnapshotForTable(quarantineTableKey)
		if canReconcile {
			steadySubmitted = bqfake.NewSubmittedKeySet()
		}
		sinkAckedBefore = steadyBeforeSnap.UniqueAckedRows
		sinkAckedFn = func() int64 {
			snap := fakeSrv.TableStatsSnapshotForTable(targetTableKey)
			if snap.UniqueSaturated {
				return math.MaxInt64
			}
			return snap.UniqueAckedRows
		}
	}
	if cfg.ReconcileBQ {
		sampleTracker = newReconcileSampleTrackerForSignal(signal, targetTableKey, defaultReconcileMaxSamples)
		if fakeSrv != nil {
			fakeSrv.SetOnRowCommitted(sampleTracker.ObserveCommittedRow)
			defer fakeSrv.SetOnRowCommitted(nil)
		}
	}
	if faultSched != nil && faultSched.HasKind(FaultKindCollectorRestart) {
		runtimeHandle = newCollectorRuntimeHandleWithProbes(ctx, started, conn, baseMetrics, launchSpec, metricsClientHTTP, signal, meta.activeExporterID, probes.readFDs)
		runtimeHandle.ConfigureDrainContext(batchWaitCfg, fakeSrv, targetTableKey)
		var warmSettle time.Duration
		if probes.postRestartWarmSettle > 0 {
			warmSettle = probes.postRestartWarmSettle
		} else if cfg.WarmupDuration > 0 {
			warmSettle = min(cfg.WarmupDuration, 2*time.Second)
			for _, rule := range faultSched.Rules {
				if rule.Kind == FaultKindCollectorRestart && rule.Interval > 0 {
					warmSettle = min(warmSettle, max(50*time.Millisecond, rule.Interval/4))
				}
			}
		}
		if warmSettle > 0 {
			runtimeHandle.ConfigureWarmRebaselineSettle(warmSettle)
		}
	}
	activePID := func() int {
		if runtimeHandle != nil {
			return runtimeHandle.PID()
		}
		return pid
	}
	cpuBeforeSec, cpuBeforeOK := readPIDCPUSeconds(activePID())
	var (
		fdBefore   int
		fdBeforeOK bool
	)
	if runtimeHandle == nil {
		fdBefore, fdBeforeOK = probes.readFDs(activePID())
	}

	var (
		memMu        sync.Mutex
		lastRSSMB    float64
		peakRSSMB    float64
		memSampledOK bool
		rssSeries    rssTracker
		stopMemCh    = make(chan struct{})
		memDoneWg    sync.WaitGroup
	)
	sampleMem := func() {
		rss, hwm, ok := probes.readMemMB(activePID())
		sampleAt := probes.now()
		memMu.Lock()
		if ok {
			memSampledOK = true
		}
		if rss > 0 {
			lastRSSMB = rss
			rssSeries.Add(sampleAt, rss)
		}
		if hwm > peakRSSMB {
			peakRSSMB = hwm
		}
		if rss > peakRSSMB {
			peakRSSMB = rss
		}
		memMu.Unlock()
	}
	sampleMem()
	memDoneWg.Add(1)
	go func() {
		defer memDoneWg.Done()
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopMemCh:
				return
			case <-ticker.C:
				sampleMem()
			}
		}
	}()
	stopMemSampler := sync.OnceFunc(func() {
		close(stopMemCh)
		memDoneWg.Wait()
	})
	defer stopMemSampler()

	phaseRunCtx := ctx
	if fakeSrv != nil {
		var cancelPhaseRun context.CancelFunc
		phaseRunCtx, cancelPhaseRun = context.WithCancel(ctx)
		defer cancelPhaseRun()
		fakeSrv.SetOnUniqueAckedSaturated(func(tbl string) {
			if tbl == "" || tbl == targetTableKey {
				cancelPhaseRun()
			}
		})
		defer fakeSrv.SetOnUniqueAckedSaturated(nil)
		if faultSimEnabled {
			fakeSrv.SetPeriodicFaults(ctx, targetTableKey, cfg.SimulateThrottleEvery, cfg.SimulateAckDelay)
		}
	}

	var (
		faultRunner      *faultScheduleRunner
		stopFaults       = func() {}
		faultPhaseCtx    context.Context
		cancelFaultPhase context.CancelFunc
	)
	if faultSched != nil {
		if cfg.Duration > 0 {
			faultPhaseCtx, cancelFaultPhase = context.WithTimeout(phaseRunCtx, cfg.Duration)
		} else {
			faultPhaseCtx, cancelFaultPhase = context.WithCancel(phaseRunCtx)
		}
		defer cancelFaultPhase()
		cb := faultScheduleCallbacks{}
		if fakeSrv != nil {
			cb.onWrite429 = func(context.Context) (bool, error) {
				if fakeSrv.PendingFaultsForTable(targetTableKey) != 0 {
					return false, nil
				}
				fakeSrv.EnqueueFault(bqfake.Fault{
					Mode:  bqfake.FaultResourceExhausted,
					Table: targetTableKey,
					Ctx:   faultPhaseCtx,
				})
				return true, nil
			}
			cb.onWrite503 = func(context.Context) (bool, error) {
				if fakeSrv.PendingFaultsForTable(targetTableKey) != 0 {
					return false, nil
				}
				fakeSrv.EnqueueFault(bqfake.Fault{
					Mode:  bqfake.FaultUnavailable,
					Table: targetTableKey,
					Ctx:   faultPhaseCtx,
				})
				return true, nil
			}
			cb.onStreamDrop = func(context.Context) (bool, error) {
				if fakeSrv.PendingFaultsForTable(targetTableKey) != 0 {
					return false, nil
				}
				fakeSrv.EnqueueFault(bqfake.Fault{
					Mode:  bqfake.FaultStreamClosed,
					Table: targetTableKey,
					Ctx:   faultPhaseCtx,
				})
				return true, nil
			}
		}
		if runtimeHandle != nil {
			cb.onCollectorRestart = func(rCtx context.Context) (bool, error) {
				if err := runtimeHandle.Restart(rCtx); err != nil {
					return false, err
				}
				return true, nil
			}
		}
		faultRunner = newFaultScheduleRunner(faultSched, cb)
	}

	phaseDoneCh := doneCh
	if runtimeHandle != nil {
		phaseDoneCh = runtimeHandle.UnexpectedExitCh()
	}

	startWall := time.Now()
	probeStartWall := probes.now()
	if faultRunner != nil {
		stopFaults = faultRunner.Start(faultPhaseCtx)
		defer stopFaults()
	}
	steadyStats := runCollectorWorkerPhasePreparedWithOptions(
		phaseRunCtx, cfg, signal, cfg.Duration, cfg.maxBatches,
		workerBatches, treeStride, 0,
		steadyPartialMakeBatch, tracesClient, logsClient, metricsClient, phaseDoneCh, &dispatchSeq,
		steadySubmitted, traceKeyOpts, logKeyOpts, metricKeyOpts, runtimeHandle, sampleTracker, fakeSrv, targetTableKey,
	)
	stopFaults()
	if cancelFaultPhase != nil {
		cancelFaultPhase()
	}
	phaseEnd := time.Now()
	preSaturated := fakeSrv != nil && fakeSrv.TableStatsSnapshotForTable(targetTableKey).UniqueSaturated

	activeProc := started
	activeBaseMetrics := baseMetrics
	var (
		carriedTelem         TelemetrySnapshot
		carriedSendFailed    int64
		carriedEnqueueFailed int64
		drainSnap            collectorDrainSnapshot
	)
	if runtimeHandle != nil {
		drainSnap = runtimeHandle.SnapshotForDrain()
		activeProc = drainSnap.proc
		activeBaseMetrics = drainSnap.baseMetrics
		carriedTelem = drainSnap.carriedTelem
		carriedSendFailed = drainSnap.carriedSendFailed
		carriedEnqueueFailed = drainSnap.carriedEnqueueFailed
	}
	drainExpectedSubmitted, drainSinkAckedBefore, drainOpts := buildCollectorDrainPlan(
		drainSnap,
		fakeSrv != nil,
		steadyStats.recordsSubmitted,
		sinkAckedBefore,
		batchWaitCfg,
		cfg.ReconcileBQ,
	)

	var (
		afterMetrics  collectorMetricsSample
		idleBatchWait time.Duration
		drainErr      error
		finalScrapeOK = true
	)
	switch {
	case activeProc == nil:
		afterMetrics = activeBaseMetrics
		drainErr = collectorUnavailableDrainError(drainSnap.lastRestartErr)
		finalScrapeOK = false
	case preSaturated:
		mCtx, mCancel := context.WithTimeout(ctx, 2*time.Second)
		if mSample, mErr := scrapeCollectorMetrics(mCtx, metricsClientHTTP, activeProc.metricsAddr, signal, meta.activeExporterID); mErr == nil {
			afterMetrics = mSample
		} else {
			afterMetrics = activeBaseMetrics
			finalScrapeOK = false
		}
		mCancel()
	default:
		afterMetrics, idleBatchWait, drainErr = drainCollectorPipelineWithOptions(
			ctx, metricsClientHTTP, activeProc.metricsAddr, signal, meta.activeExporterID,
			activeBaseMetrics, drainExpectedSubmitted, drainTimeout, activeProc.doneCh, activeProc.cmdWaitErr, activeProc.diag,
			drainSinkAckedBefore, sinkAckedFn, batchWaitCfg, drainOpts,
		)
		if drainErr != nil {
			finalScrapeOK = false
		}
	}
	phaseElapsed := phaseEnd.Sub(startWall)
	totalElapsed := time.Since(startWall)
	elapsed := max(phaseElapsed, totalElapsed-idleBatchWait)
	if elapsed <= 0 {
		elapsed = time.Microsecond
	}

	var (
		cutoffSnap               bqfake.TableStatsSnapshot
		reconcileRes             bqfake.ReconciliationResult
		fakeUniqueAckedSaturated bool
	)
	if fakeSrv != nil {
		if steadySubmitted != nil && !steadyStats.hasPartialReject {
			cutoffSnap, reconcileRes = fakeSrv.ReconcileAndSnapshotForTable(targetTableKey, steadySubmitted)
		} else {
			cutoffSnap = fakeSrv.TableStatsSnapshotForTable(targetTableKey)
		}
		fakeUniqueAckedSaturated = cutoffSnap.UniqueSaturated || reconcileRes.Saturated
	}
	var (
		cpuDeltaSec    float64
		cpuUnavailable bool
	)
	if runtimeHandle != nil {
		cpuDeltaSec, cpuUnavailable = runtimeHandle.ComputeCPUDelta()
	} else {
		cpuAfterDrainSec, cpuAfterOK := readPIDCPUSeconds(pid)
		cpuUnavailable = !cpuBeforeOK || !cpuAfterOK
		if !cpuUnavailable {
			cpuDeltaSec = max(0.0, cpuAfterDrainSec-cpuBeforeSec)
		}
	}
	fdAfter, fdAfterOK := probes.readFDs(activePID())
	drainWall := probes.now()

	stopMemSampler()
	sampleMem()

	var satErr error
	if fakeUniqueAckedSaturated {
		satErr = formatUniqueAckedSaturatedErr(cutoffSnap, reconcileRes)
	}

	var throttleErr error
	if faultSimEnabled && cfg.SimulateThrottleEvery > 0 && steadyStats.recordsSubmitted > 0 {
		if (cutoffSnap.ThrottlesInjected - steadyBeforeSnap.ThrottlesInjected) == 0 {
			throttleErr = fmt.Errorf(
				"-simulate-throttle-every=%d never fired on destination table %q",
				cfg.SimulateThrottleEvery, meta.effectiveTable,
			)
		}
	}

	preDrainFirstErr := steadyStats.firstErr
	var (
		incompleteDrain bool
		drainWarning    string
	)
	if drainErr != nil {
		incompleteDrain = true
		drainWarning = drainErr.Error()
		steadyStats.batchesFailed = max(int64(1), steadyStats.batchesFailed)
		if steadyStats.firstErr == nil {
			steadyStats.firstErr = drainErr
		}
	}

	var shutdownErr error
	if runtimeHandle != nil {
		shutdownErr = runtimeHandle.FinalizeActiveShutdown(ctx.Err())
	} else {
		_ = conn.Close()
		shutdownErr = started.finalizeShutdown(ctx.Err())
	}

	curTelem, curSendFailed := diffCollectorTelemetry(activeBaseMetrics, afterMetrics)
	curEnqueueFailed := max(int64(0), afterMetrics.EnqueueFailed-activeBaseMetrics.EnqueueFailed)
	if !finalScrapeOK && (curTelem.UnresolvedResults == nil || *curTelem.UnresolvedResults == 0) {
		curTelem.UnresolvedResults = nil
	}
	curIdle := isCollectorGenerationIdle(finalScrapeOK, curTelem, curSendFailed, curEnqueueFailed, afterMetrics)
	telem, _ := mergeRollingRestartTelemetry(
		carriedTelem, curTelem, drainSnap.restartsCompleted > 0, curIdle, drainSnap.unresolvedUnavailable,
	)
	deltaSendFailed := carriedSendFailed + curSendFailed
	deltaEnqueueFailed := carriedEnqueueFailed + curEnqueueFailed
	if steadyStats.rejectedRecords > telem.RejectedRows {
		telem.RejectedRows = steadyStats.rejectedRecords
	}
	if deltaSendFailed > 0 || deltaEnqueueFailed > 0 {
		if steadyStats.batchesFailed == 0 {
			steadyStats.batchesFailed = 1
		}
		if steadyStats.firstErr == nil {
			if deltaEnqueueFailed == 0 {
				steadyStats.firstErr = fmt.Errorf("collector exporter failed to send %d %s records", deltaSendFailed, signal)
			} else {
				steadyStats.firstErr = fmt.Errorf("collector exporter failed to send or enqueue %s records (send_failed=%d, enqueue_failed=%d)", signal, deltaSendFailed, deltaEnqueueFailed)
			}
		}
	}

	ackedRows := telem.AcknowledgedRows
	attemptedProtoBytes := telem.AppendBytesTotal
	var committedRows int64
	if fakeSrv != nil {
		committedRows = max(int64(0), cutoffSnap.AckedRows-steadyBeforeSnap.AckedRows)
		fakeAckedBytes := max(int64(0), cutoffSnap.AckedBytes-steadyBeforeSnap.AckedBytes)
		if attemptedProtoBytes == 0 {
			attemptedProtoBytes = fakeAckedBytes
			telem.AppendBytesTotal = fakeAckedBytes
		}
	}

	var (
		deliveredRows                 int64
		matchedRows                   int64
		replayedRows                  int64
		missingRows                   int64
		unexpectedRows                int64
		reconciled                    bool
		uniqueDeliveryVerified        bool
		observedUncertainCommitFaults int64
		observedUncertainCommitRows   int64
		observedDelayedAckFaults      int64
		unexplainedReplayRows         int64
		bytesPerRowUnavailable        bool
		bytesPerRow                   float64
		attemptedBytesPerAckedRow     float64
	)
	if ackedRows > 0 {
		attemptedBytesPerAckedRow = float64(attemptedProtoBytes) / float64(ackedRows)
	}

	var faultSummary *FaultScheduleSummary
	if faultRunner != nil {
		faultSummary = faultRunner.Summary()
	}
	if fakeSrv != nil {
		reconciled = steadySubmitted != nil && !steadyStats.hasPartialReject
		observedUncertainCommitFaults = max(int64(0), cutoffSnap.TriggeredUncertainCommitFaults-steadyBeforeSnap.TriggeredUncertainCommitFaults)
		observedUncertainCommitRows = max(int64(0), cutoffSnap.TriggeredUncertainCommitRows-steadyBeforeSnap.TriggeredUncertainCommitRows)
		observedDelayedAckFaults = max(int64(0), cutoffSnap.TriggeredDelayedAckFaults-steadyBeforeSnap.TriggeredDelayedAckFaults)
		replayTolerance := faultSimEnabled && (telem.Retries > 0 || observedUncertainCommitFaults > 0 || (faultSummary != nil && faultSummary.TotalInjected > 0))
		rawUniqueRows := max(int64(0), cutoffSnap.UniqueAckedRows-steadyBeforeSnap.UniqueAckedRows)
		rawUniqueBytes := max(int64(0), cutoffSnap.UniqueAckedBytes-steadyBeforeSnap.UniqueAckedBytes)
		nullIDRepeatRows := max(int64(0), cutoffSnap.NullIDRepeatRows-steadyBeforeSnap.NullIDRepeatRows)
		nullIDRepeatBytes := max(int64(0), cutoffSnap.NullIDRepeatBytes-steadyBeforeSnap.NullIDRepeatBytes)
		var deliveredBytes int64
		deliveredRows, deliveredBytes, replayedRows, unexpectedRows = computeFakePhaseDeliveryStats(
			committedRows, rawUniqueRows, rawUniqueBytes,
			nullIDRepeatRows, nullIDRepeatBytes,
			reconcileRes, reconciled, replayTolerance,
		)
		if reconciled {
			matchedRows = reconcileRes.MatchedRows
		}
		missingRows = reconcileRes.MissingRows
		unexplainedReplayRows = reconcileRes.UnexplainedReplayRows
		uniqueDeliveryVerified = !fakeUniqueAckedSaturated && reconciled
		if deliveredRows > 0 {
			bytesPerRow = float64(deliveredBytes) / float64(deliveredRows)
		}
	} else {
		deliveredRows = min(ackedRows, steadyStats.recordsSubmitted)
		replayedRows = max(int64(0), ackedRows-steadyStats.recordsSubmitted)
		if telem.Retries > 0 || deltaSendFailed > 0 || deltaEnqueueFailed > 0 || telem.RejectedRows > 0 || telem.QuarantinedRows > 0 ||
			incompleteDrain || replayedRows > 0 || (steadyStats.recordsSubmitted > 0 && ackedRows < steadyStats.recordsSubmitted) ||
			(ackedRows > 0 && (!afterMetrics.HasAppendBytesMetric || attemptedProtoBytes <= 0)) {
			bytesPerRowUnavailable = true
		} else if ackedRows > 0 {
			bytesPerRow = float64(attemptedProtoBytes) / float64(ackedRows)
		}
		if ackedRows > 0 && (!afterMetrics.HasAppendBytesMetric || attemptedProtoBytes <= 0) {
			attemptedBytesPerAckedRow = 0
		}
	}
	telem.ReplayedRows = replayedRows

	elapsedSec := elapsed.Seconds()
	rowsPerSec := float64(deliveredRows) / elapsedSec
	var wireMBPerSec float64
	if !bytesPerRowUnavailable {
		wireMBPerSec = (bytesPerRow * float64(deliveredRows)) / (1024.0 * 1024.0) / elapsedSec
	}

	var byteLayers *ByteLayersSummary
	if steadyStats.dispatchedRecords > 0 && bytesPerRow > 0 {
		dispatched := dispatchedByteTotals{
			sourceBytes: steadyStats.dispatchedSourceBytes,
			otlpBytes:   steadyStats.dispatchedOTLPBytes,
			records:     steadyStats.dispatchedRecords,
		}
		byteLayers = buildByteLayersSummaryFromMeasured(dispatched, bytesPerRow)
		if !useBQFake && byteLayers != nil {
			if hasUnroutedCustomCollectorEndpoint(meta.effectiveEndpoint) {
				byteLayers.BQStorageQueryNote = "INFORMATION_SCHEMA.TABLE_STORAGE lookup skipped: collector exporter uses custom endpoint.url, without_authentication, or relaxed endpoint.tls without endpoint.admin_url"
			} else {
				storageCfg := cfg
				if strings.TrimSpace(storageCfg.collectorLocation) == "" {
					storageCfg.collectorLocation = meta.effectiveLocation
				}
				populateLiveTableStorageWithCollectorOptions(ctx, storageCfg, meta.effectiveTable, &meta.effectiveEndpoint, &meta.effectiveCredentials, byteLayers)
			}
		}
	}

	var cpuCoresUsed, cpuCoresPer10k float64
	if !cpuUnavailable {
		cpuCoresUsed = cpuDeltaSec / elapsedSec
		if rowsPerSec > 0 {
			cpuCoresPer10k = cpuCoresUsed / (rowsPerSec / 10000.0)
		}
	}

	// Emit extended post-warmup RSS trend and FD/goroutine delta metrics only
	// when a warmup phase ran (suppressing cold-start allocation/socket noise on
	// short non-soak runs) or when synthetic probes are explicitly injected.
	emitExtendedMemMetrics := cfg.WarmupDuration > 0 || hasCustomProbes
	var (
		rssStartMB      *float64
		rssEndMB        *float64
		rssSlopeMBPerHr *float64
		rssDriftPct     *float64
		goroutineDelta  *int
		fdDelta         *int
	)
	if emitExtendedMemMetrics {
		memMu.Lock()
		rssStartMB, rssEndMB, rssSlopeMBPerHr, rssDriftPct = rssSeries.Summary()
		memMu.Unlock()
		if finalScrapeOK && rssStartMB == nil && baseMetrics.MemoryRSSBytes > 0 && afterMetrics.MemoryRSSBytes > 0 {
			var fallbackRSS rssTracker
			fallbackRSS.Add(probeStartWall, float64(baseMetrics.MemoryRSSBytes)/(1024.0*1024.0))
			fallbackRSS.Add(drainWall, float64(afterMetrics.MemoryRSSBytes)/(1024.0*1024.0))
			rssStartMB, rssEndMB, rssSlopeMBPerHr, rssDriftPct = fallbackRSS.Summary()
		}
	}
	if finalScrapeOK && !memSampledOK && baseMetrics.MemoryRSSBytes > 0 && afterMetrics.MemoryRSSBytes > 0 {
		afterRSSMB := float64(afterMetrics.MemoryRSSBytes) / (1024.0 * 1024.0)
		beforeRSSMB := float64(baseMetrics.MemoryRSSBytes) / (1024.0 * 1024.0)
		lastRSSMB = afterRSSMB
		peakRSSMB = max(peakRSSMB, max(beforeRSSMB, afterRSSMB))
		memSampledOK = peakRSSMB > 0
	}

	var collectorGoroutines int
	afterGoroutinesOK := finalScrapeOK && afterMetrics.HasGoroutines
	if afterGoroutinesOK {
		collectorGoroutines = afterMetrics.Goroutines
		if emitExtendedMemMetrics {
			if runtimeHandle != nil {
				if d, ok := runtimeHandle.ComputeGoroutineDelta(afterMetrics.Goroutines, afterGoroutinesOK); ok {
					goroutineDelta = intPtr(d)
				}
			} else if baseMetrics.HasGoroutines {
				goroutineDelta = intPtr(afterMetrics.Goroutines - baseMetrics.Goroutines)
			}
		}
	}
	if emitExtendedMemMetrics {
		if runtimeHandle != nil {
			if d, ok := runtimeHandle.ComputeFDDelta(fdAfter, fdAfterOK); ok {
				fdDelta = intPtr(d)
			}
		} else if fdBeforeOK && fdAfterOK {
			fdDelta = intPtr(fdAfter - fdBefore)
		}
	}

	var (
		bqRec                 *BQReconciliationSummary
		restartUnobservedAcks int64
	)
	hasWarmupCollision := sampleTracker != nil && sampleTracker.HasWarmupCollision()
	if drainSnap.restartsCompleted > 0 && fakeSrv != nil && uniqueDeliveryVerified &&
		(!cfg.ReconcileBQ || !hasWarmupCollision) &&
		deliveredRows == steadyStats.recordsSubmitted && missingRows == 0 && unexpectedRows == 0 &&
		ackedRows < steadyStats.recordsSubmitted {
		restartUnobservedAcks = steadyStats.recordsSubmitted - ackedRows
	}
	if cfg.ReconcileBQ {
		if fakeSrv != nil {
			quarantineAfterSnap := fakeSrv.TableStatsSnapshotForTable(quarantineTableKey)
			observedQuarantined := max(int64(0), quarantineAfterSnap.AckedRows-quarantineBeforeSnap.AckedRows)
			samples, matchedSamples := sampleTracker.VerifyObservedChecksums()
			bqRec = buildBQFakeReconciliationSummary(
				cfg, signal, meta.effectiveTable, quarantineTable,
				steadyStats.recordsSubmitted, deliveredRows, missingRows, unexpectedRows,
				telem.QuarantinedRows, observedQuarantined,
				samples, matchedSamples,
				rssDriftPct, emitExtendedMemMetrics,
				telem.UnresolvedResults,
			)
			if bqRec != nil && hasWarmupCollision {
				bqRec.Passed = false
				bqRec.Failures = append(bqRec.Failures, fmt.Sprintf("%s steady-state event timestamps collided with warmup substep boundary (seq >= %d)", signal, warmupSeqOffset))
			}
		} else {
			epCopy := meta.effectiveEndpoint
			credsCopy := meta.effectiveCredentials
			winStart := startWall.UTC()
			winEnd := time.Now().UTC().Add(5 * time.Minute)
			if minTS, maxTS, ok := sampleTracker.EventTimeBounds(); ok {
				winStart = minTS.Add(-time.Second)
				winEnd = maxTS.Add(time.Second)
			}
			recSum, recErr := reconcileBigQueryREST(ctx, cfg, []bqReconcileSignalInput{
				{
					Signal:                  signal,
					Table:                   meta.effectiveTable,
					QuarantineTable:         quarantineTable,
					QuarantineEnabled:       meta.effectiveQuarantineEnabled,
					ExpectedAdmittedRows:    steadyStats.recordsSubmitted,
					ExpectedQuarantinedRows: telem.QuarantinedRows,
					Samples:                 sampleTracker.Samples(),
					WindowStart:             winStart,
					WindowEnd:               winEnd,
					RSSDriftPct:             rssDriftPct,
					RequireRSSDrift:         emitExtendedMemMetrics,
					UnresolvedResults:       telem.UnresolvedResults,
					CollectorEndpoint:       &epCopy,
					CollectorCredentials:    &credsCopy,
					CollectorLocation:       meta.effectiveLocation,
				},
			}, startWall.UTC(), time.Now().UTC().Add(5*time.Minute))
			if recErr != nil {
				bqRec = &BQReconciliationSummary{
					Enabled:   true,
					Passed:    false,
					Source:    "bigquery",
					ProjectID: cfg.ProjectID,
					DatasetID: cfg.DatasetID,
					Failures:  []string{ensureSanitizedAdminError(recErr, "BigQuery reconciliation query failed").Error()},
				}
			} else {
				bqRec = recSum
			}
			if bqRec != nil && hasWarmupCollision {
				bqRec.Passed = false
				bqRec.Failures = append(bqRec.Failures, fmt.Sprintf("%s steady-state event timestamps collided with warmup substep boundary (seq >= %d)", signal, warmupSeqOffset))
			}
			var nextRowsPerSec, nextCPUPer10k float64
			restartUnobservedAcks, deliveredRows, nextRowsPerSec, nextCPUPer10k = applyCollectorLiveReconcileRUA(
				drainSnap.restartsCompleted,
				steadyStats.recordsSubmitted,
				ackedRows,
				bqRec,
				deliveredRows,
				elapsedSec,
				cpuCoresUsed,
				cpuUnavailable,
			)
			if restartUnobservedAcks > 0 {
				rowsPerSec = nextRowsPerSec
				if !cpuUnavailable && rowsPerSec > 0 {
					cpuCoresPer10k = nextCPUPer10k
				}
			}
		}
	}

	res := SignalResult{
		Signal:                        signal,
		Mode:                          cfg.Mode,
		WorkloadProfile:               cfg.WorkloadProfile,
		StreamPoolSize:                meta.effectiveStreamPoolSize,
		ConnectionPoolSize:            meta.effectiveConnectionPoolSize,
		Workers:                       cfg.Workers,
		BatchSize:                     cfg.BatchSize,
		PayloadBytes:                  cfg.PayloadBytes,
		Redaction:                     meta.effectiveRedaction,
		Backpressure:                  meta.effectiveBackpressure,
		ElapsedSeconds:                round2(elapsedSec),
		BatchesAttempted:              steadyStats.batchesAttempted,
		BatchesSucceeded:              steadyStats.batchesSucceeded,
		BatchesFailed:                 steadyStats.batchesFailed,
		RecordsAttempted:              steadyStats.recordsAttempted,
		RecordsSubmitted:              steadyStats.recordsSubmitted,
		DeliveredRows:                 deliveredRows,
		MatchedRows:                   matchedRows,
		MissingRows:                   missingRows,
		UnexpectedRows:                unexpectedRows,
		Reconciled:                    reconciled,
		UniqueDeliveryVerified:        uniqueDeliveryVerified,
		ObservedUncertainCommitFaults: observedUncertainCommitFaults,
		ObservedUncertainCommitRows:   observedUncertainCommitRows,
		ObservedDelayedAckFaults:      observedDelayedAckFaults,
		UnexplainedReplayRows:         unexplainedReplayRows,
		RestartUnobservedAcks:         restartUnobservedAcks,
		AchievedRowsPerSec:            round2(rowsPerSec),
		WireMBPerSec:                  round2(wireMBPerSec),
		BytesPerRow:                   round2(bytesPerRow),
		BytesPerRowUnavailable:        bytesPerRowUnavailable,
		AttemptedBytesPerAckedRow:     round2(attemptedBytesPerAckedRow),
		IncompleteDrain:               incompleteDrain,
		DrainWarning:                  drainWarning,
		Latency:                       steadyStats.latencyHist.Summary(),
		Memory: MemorySummary{
			HeapAllocBytes:      afterMetrics.HeapAllocBytes,
			HeapAllocMB:         round2(float64(afterMetrics.HeapAllocBytes) / (1024.0 * 1024.0)),
			SysMB:               round2(lastRSSMB),
			PeakRSSMB:           round2(peakRSSMB),
			PeakRSSUnavailable:  !memSampledOK,
			RSSStartMB:          rssStartMB,
			RSSEndMB:            rssEndMB,
			RSSSlopeMBPerHr:     rssSlopeMBPerHr,
			RSSDriftPct:         rssDriftPct,
			Goroutines:          collectorGoroutines,
			GoroutineDelta:      goroutineDelta,
			FDDelta:             fdDelta,
			CPUUnavailable:      cpuUnavailable,
			CPUSeconds:          round2(cpuDeltaSec),
			CPUCoresUsed:        round2(cpuCoresUsed),
			CPUCoresPer10kRowsS: round2(cpuCoresPer10k),
		},
		Telemetry:            telem,
		ByteLayers:           byteLayers,
		FaultScheduleSummary: faultSummary,
		BQReconciliation:     bqRec,
	}
	var cutoffHardErrs []error
	if faultRunner != nil && faultRunner.FirstError() != nil && !cfg.AllowPartialFailures {
		cutoffHardErrs = append(cutoffHardErrs, faultRunner.FirstError())
	}
	if satErr != nil {
		cutoffHardErrs = append(cutoffHardErrs, satErr)
	}
	if drainErr != nil && !cfg.AllowPartialFailures {
		cutoffHardErrs = append(cutoffHardErrs, drainErr)
	}
	if throttleErr != nil {
		cutoffHardErrs = append(cutoffHardErrs, throttleErr)
	}
	if shutdownErr != nil {
		cutoffHardErrs = append(cutoffHardErrs, shutdownErr)
	}
	if len(cutoffHardErrs) > 0 {
		hardErr := errors.Join(cutoffHardErrs...)
		return res, errors.Join(preDrainFirstErr, hardErr), hardErr
	}
	return res, steadyStats.firstErr, nil
}
