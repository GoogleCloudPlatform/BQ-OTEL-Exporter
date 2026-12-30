// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/pmetric/pmetricotlp"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/grpc"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

func unixNonExecutableBinarySkipReason(goos string) string {
	if goos == "windows" {
		return "skipping Unix non-executable mode bit check on windows: Windows does not enforce POSIX executable permission bits"
	}
	return ""
}

func unixSocketBinarySkipReason(goos string) string {
	if goos == "windows" {
		return "skipping Unix domain socket non-regular binary check on windows: Windows lacks POSIX socket mode bits tested by Unix preflight"
	}
	return ""
}

func TestUnixCollectorBinaryCheckSkipReasons(t *testing.T) {
	if got := unixNonExecutableBinarySkipReason("windows"); !strings.Contains(got, "windows") || !strings.Contains(got, "executable") {
		t.Fatalf("unixNonExecutableBinarySkipReason(windows) = %q, want non-empty platform skip reason", got)
	}
	if got := unixSocketBinarySkipReason("windows"); !strings.Contains(got, "windows") || !strings.Contains(got, "socket") {
		t.Fatalf("unixSocketBinarySkipReason(windows) = %q, want non-empty platform skip reason", got)
	}
	for _, goos := range []string{"linux", "darwin", "freebsd"} {
		if got := unixNonExecutableBinarySkipReason(goos); got != "" {
			t.Errorf("unixNonExecutableBinarySkipReason(%q) = %q, want empty", goos, got)
		}
		if got := unixSocketBinarySkipReason(goos); got != "" {
			t.Errorf("unixSocketBinarySkipReason(%q) = %q, want empty", goos, got)
		}
	}
}

func TestResolveCollectorBinaryPath(t *testing.T) {
	pathDir := t.TempDir()
	cwdDir := t.TempDir()
	t.Chdir(cwdDir)
	t.Setenv("PATH", pathDir)

	assertSameFile := func(got, want string) os.FileInfo {
		t.Helper()
		fiGot, gErr := os.Stat(got)
		if gErr != nil {
			t.Fatalf("os.Stat(%q): %v", got, gErr)
		}
		fiWant, wErr := os.Stat(want)
		if wErr != nil {
			t.Fatalf("os.Stat(%q): %v", want, wErr)
		}
		if !os.SameFile(fiGot, fiWant) {
			t.Fatalf("path %q does not refer to the same file as %q", got, want)
		}
		return fiGot
	}

	binName := "otelcol-testbin"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}

	cwdBin := filepath.Join(cwdDir, binName)
	if wErr := os.WriteFile(cwdBin, []byte("fake-cwd-bin"), 0o700); wErr != nil {
		t.Fatalf("write cwdBin: %v", wErr)
	}
	cwdInfo, err := os.Stat(cwdBin)
	if err != nil {
		t.Fatalf("os.Stat(cwdBin): %v", err)
	}

	// (a) Bare binName present ONLY in cwdDir (not in PATH) must fail closed.
	if got, rErr := resolveCollectorBinaryPath(binName); rErr == nil {
		t.Fatalf("resolveCollectorBinaryPath(%q) in cwd only succeeded with %q, want error", binName, got)
	}

	// (b) Bare binName present in BOTH cwdDir and pathDir must resolve to pathDir, never cwdDir.
	pathBin := filepath.Join(pathDir, binName)
	if wErr := os.WriteFile(pathBin, []byte("fake-path-bin"), 0o700); wErr != nil {
		t.Fatalf("write pathBin: %v", wErr)
	}
	if runtime.GOOS == "windows" {
		if _, hasNoDefault := os.LookupEnv("NoDefaultCurrentDirectoryInExePath"); !hasNoDefault {
			gotDot, dotErr := resolveCollectorBinaryPath(binName)
			if !errors.Is(dotErr, exec.ErrDot) {
				t.Fatalf("resolveCollectorBinaryPath(%q) without NoDefaultCurrentDirectoryInExePath = (%q, %v), want exec.ErrDot", binName, gotDot, dotErr)
			}
		}
		t.Setenv("NoDefaultCurrentDirectoryInExePath", "1")
	}
	gotPathBin, err := resolveCollectorBinaryPath(binName)
	if err != nil {
		t.Fatalf("resolveCollectorBinaryPath(%q) in PATH error: %v", binName, err)
	}
	gotInfo := assertSameFile(gotPathBin, pathBin)
	if os.SameFile(gotInfo, cwdInfo) {
		t.Fatalf("resolveCollectorBinaryPath(%q) = %q resolved to cwdBin %q", binName, gotPathBin, cwdBin)
	}

	// (c) Explicit relative "./<binName>" (or ".\<binName>") resolves to cwdDir.
	relDotBin := "." + string(filepath.Separator) + binName
	gotDotBin, err := resolveCollectorBinaryPath(relDotBin)
	if err != nil {
		t.Fatalf("resolveCollectorBinaryPath(%q) error: %v", relDotBin, err)
	}
	assertSameFile(gotDotBin, cwdBin)

	// (d) Directory path must return a directory error.
	dirCandidate := t.TempDir()
	if got, dirErr := resolveCollectorBinaryPath(dirCandidate); dirErr == nil || !strings.Contains(dirErr.Error(), "is a directory") {
		t.Fatalf("resolveCollectorBinaryPath(dir) = (%q, %v), want 'is a directory' error", got, dirErr)
	}

	// (e) Non-executable file must fail closed on Unix before starting any run or admin call.
	t.Run("non_executable_file_rejected", func(t *testing.T) {
		if reason := unixNonExecutableBinarySkipReason(runtime.GOOS); reason != "" {
			t.Skip(reason)
		}
		nonExecBin := filepath.Join(t.TempDir(), "non-exec-otelcol")
		if wErr := os.WriteFile(nonExecBin, []byte("not executable"), 0o600); wErr != nil {
			t.Fatalf("write nonExecBin: %v", wErr)
		}
		if got, execErr := resolveCollectorBinaryPath(nonExecBin); execErr == nil || !strings.Contains(execErr.Error(), "not executable") {
			t.Fatalf("resolveCollectorBinaryPath(0o600) = (%q, %v), want 'not executable' error", got, execErr)
		}
	})

	// (f) Non-regular file (Unix socket) must fail closed even with 0755 mode bits.
	t.Run("unix_socket_non_regular_file_rejected", func(t *testing.T) {
		if reason := unixSocketBinarySkipReason(runtime.GOOS); reason != "" {
			t.Skip(reason)
		}
		sockDir, mkErr := os.MkdirTemp("", "bqcol-")
		if mkErr != nil {
			t.Fatalf("MkdirTemp: %v", mkErr)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sockBin := filepath.Join(sockDir, "s")
		sockLis, sockErr := net.Listen("unix", sockBin)
		if sockErr != nil {
			t.Fatalf("net.Listen(unix, %s): %v", sockBin, sockErr)
		}
		defer func() { _ = sockLis.Close() }()
		if chErr := os.Chmod(sockBin, 0o755); chErr != nil {
			t.Fatalf("Chmod(%s): %v", sockBin, chErr)
		}
		if got, regErr := resolveCollectorBinaryPath(sockBin); regErr == nil || !strings.Contains(regErr.Error(), "not a regular file") {
			t.Fatalf("resolveCollectorBinaryPath(socket) = (%q, %v), want 'not a regular file' error", got, regErr)
		}
	})
}

func TestCollectorUniqueAckedSaturationFailsClosed(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "collector-unique-sat.yaml")
	const rawYAML = `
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
    project: orig
    dataset: orig_ds
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()
	fakeSrv.SetDiscardRows(true)
	fakeSrv.SetMaxUniqueAckedRows(2)

	bin := configureCollectorHelperEnv(t, "default")
	cfg := RunnerConfig{
		Mode:             ModeCollector,
		CollectorBin:     bin,
		CollectorConfig:  cfgPath,
		Signals:          []string{"logs"},
		Workers:          1,
		BatchSize:        2,
		maxBatches:       2,
		SimulateAckDelay: time.Millisecond,
		Duration:         500 * time.Millisecond,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr == nil || !strings.Contains(hardErr.Error(), "saturated") || !strings.Contains(hardErr.Error(), "unique_delivery_verified") {
		t.Fatalf("runCollectorSingleSignalWithFake(MaxUniqueAckedRows=2) hardErr = %v, want error containing 'saturated' and 'unique_delivery_verified'", hardErr)
	}
}

func TestCollectorIntegrationRowErrorRetryOffDrainsBufferedBatch(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	cfgYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 400ms
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    location: US
    logs:
      table: otel_logs
    retry_on_failure:
      enabled: false
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	cfgPath := filepath.Join(t.TempDir(), "collector-row-error-retry-off.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	fakeSrv.EnqueueFault(bqfake.Fault{
		Mode:  bqfake.FaultRowErrors,
		Table: "otel_logs",
		RowErrors: []*storagepb.RowError{
			{Index: 0, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad0"},
			{Index: 1, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad1"},
		},
	})
	fakeSrv.EnqueueFault(bqfake.Fault{
		Mode:  bqfake.FaultNone,
		Table: "otel_logs",
	})

	cfg := RunnerConfig{
		Mode:                 ModeCollector,
		CollectorBin:         collectorBin,
		CollectorConfig:      cfgPath,
		Signals:              []string{"logs"},
		Workers:              1,
		BatchSize:            2,
		maxBatches:           3,
		Duration:             5 * time.Second,
		WarmupDuration:       0,
		StreamPoolSize:       1,
		ConnectionPoolSize:   1,
		MaxInflightRequests:  8,
		MaxRequestBytes:      8 * 1024 * 1024,
		AllowPartialFailures: true,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake unexpected hardErr: %v", hardErr)
	}
	if res.IncompleteDrain {
		t.Fatalf("expected IncompleteDrain=false, got true (warning=%q)", res.DrainWarning)
	}
	if res.DeliveredRows != 2 {
		t.Fatalf("DeliveredRows = %d, want 2", res.DeliveredRows)
	}
	if res.Telemetry.AcknowledgedRows != 2 {
		t.Fatalf("Telemetry.AcknowledgedRows = %d, want 2", res.Telemetry.AcknowledgedRows)
	}
	if res.Telemetry.RejectedRows != 2 {
		t.Fatalf("Telemetry.RejectedRows = %d, want 2", res.Telemetry.RejectedRows)
	}
	if got := fakeSrv.AckedRowsForTable("otel_logs"); got != 2 {
		t.Fatalf("fakeSrv.AckedRowsForTable(otel_logs) = %d, want 2", got)
	}
}

func TestCollectorLosslessRequiresDestinationCommitInFakeMode(t *testing.T) {
	origMinDrain := collectorMinDrainTimeout
	collectorMinDrainTimeout = 200 * time.Millisecond
	t.Cleanup(func() {
		collectorMinDrainTimeout = origMinDrain
	})

	cfgPath := filepath.Join(t.TempDir(), "collector-ack-no-commit.yaml")
	rawYAML := `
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
    project: orig-proj
    dataset: orig_ds
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "ack_without_commit")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// (a) AllowPartialFailures=false: drain times out against bqfake (0 committed rows), so both
	// runCollectorSingleSignalWithFake and Run fail closed.
	fakeSrvStrict, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New: %v", err)
	}
	defer func() { _ = fakeSrvStrict.Close() }()

	cfgStrict := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: false,
		CollectorBin:       bin,
		CollectorConfig:    cfgPath,
		Signals:            []string{"logs"},
		Workers:            1,
		BatchSize:          4,
		maxBatches:         1,
		Duration:           150 * time.Millisecond,
		WarmupDuration:     0,
	}
	if err := cfgStrict.Normalize(); err != nil {
		t.Fatalf("cfgStrict.Normalize: %v", err)
	}
	if _, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfgStrict, "logs", fakeSrvStrict); hardErr == nil || !strings.Contains(hardErr.Error(), "timed out") {
		t.Fatalf("runCollectorSingleSignalWithFake(AllowPartialFailures=false) hardErr = %v, want drain timeout", hardErr)
	}
	if got := fakeSrvStrict.AckedRowsForTable("otel_logs"); got != 0 {
		t.Fatalf("fakeSrvStrict.AckedRowsForTable(otel_logs) = %d, want 0", got)
	}
	if _, runErr := Run(ctx, cfgStrict); runErr == nil {
		t.Fatal("Run(AllowPartialFailures=false, ack_without_commit) succeeded, want error")
	}

	// (b) AllowPartialFailures=true: runCollectorSingleSignalWithFake returns DeliveredRows=0 and
	// IncompleteDrain=true, and checkSignalResultLossless fails closed regardless of AllowPartialFailures.
	fakeSrvPartial, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New: %v", err)
	}
	defer func() { _ = fakeSrvPartial.Close() }()

	cfgPartial := cfgStrict
	cfgPartial.AllowPartialFailures = true
	resPartial, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfgPartial, "logs", fakeSrvPartial)
	if hardErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake(AllowPartialFailures=true) unexpected hardErr: %v", hardErr)
	}
	if got := fakeSrvPartial.AckedRowsForTable("otel_logs"); got != 0 {
		t.Fatalf("fakeSrvPartial.AckedRowsForTable(otel_logs) = %d, want 0", got)
	}
	if resPartial.DeliveredRows != 0 {
		t.Fatalf("resPartial.DeliveredRows = %d, want 0", resPartial.DeliveredRows)
	}
	if !resPartial.IncompleteDrain {
		t.Fatal("expected resPartial.IncompleteDrain = true")
	}
	if lossErr := checkSignalResultLossless(cfgPartial, "logs", resPartial, softErr); lossErr == nil {
		t.Fatal("checkSignalResultLossless(AllowPartialFailures=true, DeliveredRows=0) succeeded, want error")
	}
	if lossErr := checkSignalResultLossless(cfgStrict, "logs", resPartial, softErr); lossErr == nil {
		t.Fatal("checkSignalResultLossless(AllowPartialFailures=false, DeliveredRows=0) succeeded, want error")
	}

	// (c) Synthetic ModeCollector shortfall: DeliveredRows=2 < RecordsSubmitted=4 fails closed even when
	// Telemetry.AcknowledgedRows=4 and UniqueDeliveryVerified=false.
	synthRes := SignalResult{
		Signal:                 "logs",
		Mode:                   ModeCollector,
		BatchesAttempted:       1,
		BatchesSucceeded:       1,
		RecordsSubmitted:       4,
		DeliveredRows:          2,
		UniqueDeliveryVerified: false,
		Latency:                LatencySummary{Samples: 1},
		Telemetry:              TelemetrySnapshot{AcknowledgedRows: 4},
	}
	if lossErr := checkSignalResultLossless(cfgStrict, "logs", synthRes, nil); lossErr == nil || !strings.Contains(lossErr.Error(), "failed lossless delivery check") {
		t.Fatalf("checkSignalResultLossless(DeliveredRows=2 < Submitted=4) = %v, want lossless delivery error", lossErr)
	}
}

func TestCollectorRejectsUndefinedPipelineExporter(t *testing.T) {
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		healthAddr:  "127.0.0.1:13139",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:50052",
	}

	typoYAML := `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery/access:
    redaction:
      enabled: true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/acess]
`
	typoPath := filepath.Join(t.TempDir(), "typo-exporter.yaml")
	if err := os.WriteFile(typoPath, []byte(typoYAML), 0o600); err != nil {
		t.Fatalf("write typo YAML: %v", err)
	}
	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: typoPath,
		Signals:         []string{"logs"},
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(typoYAML), cfg, "logs", ep)
	if rwErr == nil || !strings.Contains(rwErr.Error(), `"logs"`) || !strings.Contains(rwErr.Error(), `"bigquery/acess"`) || !strings.Contains(rwErr.Error(), "bigquery/access") {
		t.Fatalf("rewriteCollectorLoopbackConfig(typo) err = %v, want error naming pipeline \"logs\", missing \"bigquery/acess\", and defined \"bigquery/access\"", rwErr)
	}
	pfErr := validateCollectorPreflightConfig(cfg, "logs")
	if pfErr == nil || !strings.Contains(pfErr.Error(), `"logs"`) || !strings.Contains(pfErr.Error(), `"bigquery/acess"`) || !strings.Contains(pfErr.Error(), "bigquery/access") {
		t.Fatalf("validateCollectorPreflightConfig(typo) err = %v, want error naming pipeline \"logs\", missing \"bigquery/acess\", and defined \"bigquery/access\"", pfErr)
	}

	missingSectionYAML := `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/acess]
`
	missingPath := filepath.Join(t.TempDir(), "missing-exporters.yaml")
	if err := os.WriteFile(missingPath, []byte(missingSectionYAML), 0o600); err != nil {
		t.Fatalf("write missing-exporters YAML: %v", err)
	}
	cfgMissing := cfg
	cfgMissing.CollectorConfig = missingPath

	_, _, rwMissingErr := rewriteCollectorLoopbackConfig([]byte(missingSectionYAML), cfgMissing, "logs", ep)
	if rwMissingErr == nil || !strings.Contains(rwMissingErr.Error(), `"logs"`) || !strings.Contains(rwMissingErr.Error(), `"bigquery/acess"`) {
		t.Fatalf("rewriteCollectorLoopbackConfig(missing exporters) err = %v, want error naming \"logs\" and \"bigquery/acess\"", rwMissingErr)
	}
	pfMissingErr := validateCollectorPreflightConfig(cfgMissing, "logs")
	if pfMissingErr == nil || !strings.Contains(pfMissingErr.Error(), `"logs"`) || !strings.Contains(pfMissingErr.Error(), `"bigquery/acess"`) {
		t.Fatalf("validateCollectorPreflightConfig(missing exporters) err = %v, want error naming \"logs\" and \"bigquery/acess\"", pfMissingErr)
	}
}

func TestCollectorLiveEndpointPreservationAndValidation(t *testing.T) {
	t.Setenv("TEST_LIVE_WRITE_ENDPOINT", "bigquery-write-psc.example.com:443")
	t.Setenv("TEST_LIVE_ADMIN_ENDPOINT", "https://bigquery-psc.example.com/bigquery/v2/")

	validLiveYAML := `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    endpoint:
      url: "${env:TEST_LIVE_WRITE_ENDPOINT}"
      admin_url: "${env:TEST_LIVE_ADMIN_ENDPOINT}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	cfgPath := filepath.Join(t.TempDir(), "live-psc.yaml")
	if err := os.WriteFile(cfgPath, []byte(validLiveYAML), 0o600); err != nil {
		t.Fatalf("write live-psc.yaml: %v", err)
	}
	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		CollectorBin:       os.Args[0],
		CollectorConfig:    cfgPath,
		ProjectID:          "live-proj",
		DatasetID:          "live_ds",
		Location:           "US",
		Signals:            []string{"logs"},
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		healthAddr:  "127.0.0.1:13139",
		storageRoot: t.TempDir(),
		useBQFake:   false,
	}
	rewritten, meta, err := rewriteCollectorLoopbackConfig([]byte(validLiveYAML), cfg, "logs", ep)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig(useBQFake=false): %v", err)
	}
	if meta.effectiveEndpoint.URL != "bigquery-write-psc.example.com:443" {
		t.Fatalf("meta.effectiveEndpoint.URL = %q, want %q", meta.effectiveEndpoint.URL, "bigquery-write-psc.example.com:443")
	}
	if meta.effectiveEndpoint.AdminURL != "https://bigquery-psc.example.com/bigquery/v2/" {
		t.Fatalf("meta.effectiveEndpoint.AdminURL = %q, want %q", meta.effectiveEndpoint.AdminURL, "https://bigquery-psc.example.com/bigquery/v2/")
	}
	var parsed map[string]any
	if uErr := yaml.Unmarshal(rewritten, &parsed); uErr != nil {
		t.Fatalf("yaml.Unmarshal(rewritten): %v", uErr)
	}
	exps, _ := parsed["exporters"].(map[string]any)
	bqMap, _ := exps["bigquery"].(map[string]any)
	epMap, _ := bqMap["endpoint"].(map[string]any)
	if epMap["url"] == nil || epMap["admin_url"] == nil {
		t.Fatalf("expected endpoint.url and endpoint.admin_url preserved when useBQFake=false, got %v", epMap)
	}

	if pfErr := validateCollectorPreflightConfig(cfg, "logs"); pfErr != nil {
		t.Fatalf("validateCollectorPreflightConfig(valid PSC HTTPS) unexpected error: %v", pfErr)
	}

	// Non-loopback HTTP admin_url must fail preflight up front.
	httpAdminYAML := `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    endpoint:
      url: bigquery-write-psc.example.com:443
      admin_url: http://bigquery-psc.example.com
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	httpAdminPath := filepath.Join(t.TempDir(), "live-http-admin.yaml")
	if wErr := os.WriteFile(httpAdminPath, []byte(httpAdminYAML), 0o600); wErr != nil {
		t.Fatalf("write live-http-admin.yaml: %v", wErr)
	}
	cfgHTTPAdmin := cfg
	cfgHTTPAdmin.CollectorConfig = httpAdminPath
	if pfErr := validateCollectorPreflightConfig(cfgHTTPAdmin, "logs"); pfErr == nil {
		t.Fatal("validateCollectorPreflightConfig(non-loopback http:// admin_url) succeeded, want error")
	}

	// Non-loopback insecure: true must fail preflight up front.
	insecureYAML := `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    endpoint:
      url: bigquery-write-psc.example.com:443
      insecure: true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	insecurePath := filepath.Join(t.TempDir(), "live-insecure.yaml")
	if wErr := os.WriteFile(insecurePath, []byte(insecureYAML), 0o600); wErr != nil {
		t.Fatalf("write live-insecure.yaml: %v", wErr)
	}
	cfgInsecure := cfg
	cfgInsecure.CollectorConfig = insecurePath
	if pfErr := validateCollectorPreflightConfig(cfgInsecure, "logs"); pfErr == nil {
		t.Fatal("validateCollectorPreflightConfig(non-loopback insecure=true) succeeded, want error")
	}
}

func TestCollectorUpstreamInsertIDGeneratesFreshEventIdentities(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "collector-upstream-insert-id.yaml")
	rawYAML := `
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
    project: orig-proj
    dataset: orig_ds
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	bin := configureCollectorHelperEnv(t, "default")
	cfg := RunnerConfig{
		Mode:             ModeCollector,
		CollectorBin:     bin,
		CollectorConfig:  cfgPath,
		WorkloadProfile:  WorkloadProfileAccessLogs,
		UpstreamInsertID: true,
		Signals:          []string{"logs"},
		Workers:          2,
		BatchSize:        2,
		maxBatches:       8,
		Duration:         5 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake hardErr=%v softErr=%v", hardErr, softErr)
	}
	if res.Telemetry.ReplayedRows != 0 {
		t.Fatalf("Telemetry.ReplayedRows = %d, want 0", res.Telemetry.ReplayedRows)
	}
	if got := fakeSrv.AckedRowsForTable("otel_logs"); got != 16 {
		t.Fatalf("fakeSrv.AckedRowsForTable(otel_logs) = %d, want 16", got)
	}

	rows := fakeSrv.Rows("otel_logs")
	if len(rows) != 16 {
		t.Fatalf("len(fakeSrv.Rows(otel_logs)) = %d, want 16", len(rows))
	}
	seenInsertIDs := make(map[string]struct{}, 16)
	seenTuples := make(map[string]struct{}, 16)
	for i, r := range rows {
		insertID, _ := r["insert_id"].(string)
		if !strings.HasPrefix(insertID, "edge-") {
			t.Fatalf("row[%d] insert_id = %q, want upstream 'edge-...' identity", i, insertID)
		}
		seenInsertIDs[insertID] = struct{}{}
		tuple := fmt.Sprintf("%v|%v|%s", r["log_name"], r["timestamp"], insertID)
		seenTuples[tuple] = struct{}{}
	}
	if len(seenInsertIDs) != 16 {
		t.Fatalf("distinct insert_id count = %d, want 16", len(seenInsertIDs))
	}
	if len(seenTuples) != 16 {
		t.Fatalf("distinct (log_name, timestamp, insert_id) tuple count = %d, want 16", len(seenTuples))
	}
}

func TestCollectorEnvResolutionUsesEffectiveChildGOMAXPROCS(t *testing.T) {
	t.Setenv("GOMAXPROCS", "1")

	rawYAML := `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    location: US
    write:
      stream_pool_size: "${env:GOMAXPROCS}"
      connection_pool_size: "${env:GOMAXPROCS}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	cfgPath := filepath.Join(t.TempDir(), "collector-gomaxprocs.yaml")
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		healthAddr:  "127.0.0.1:13139",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:50052",
	}

	cfg2 := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		MaxProcs:        2,
	}
	if err := cfg2.Normalize(); err != nil {
		t.Fatalf("cfg2.Normalize: %v", err)
	}
	_, meta2, err := rewriteCollectorLoopbackConfig([]byte(rawYAML), cfg2, "logs", ep)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig(MaxProcs=2): %v", err)
	}
	if meta2.effectiveStreamPoolSize != 2 || meta2.effectiveConnectionPoolSize != 2 {
		t.Fatalf("effective pool sizes = (%d, %d), want (2, 2)", meta2.effectiveStreamPoolSize, meta2.effectiveConnectionPoolSize)
	}
	if pfErr := validateCollectorPreflightConfig(cfg2, "logs"); pfErr != nil {
		t.Fatalf("validateCollectorPreflightConfig(MaxProcs=2) unexpected error: %v", pfErr)
	}

	cfg17 := cfg2
	cfg17.MaxProcs = 17
	if pfErr := validateCollectorPreflightConfig(cfg17, "logs"); pfErr == nil || !strings.Contains(pfErr.Error(), "effective write.stream_pool_size must be between 1 and 16") || strings.Contains(pfErr.Error(), "17") {
		t.Fatalf("validateCollectorPreflightConfig(MaxProcs=17) err = %v, want redacted stream_pool_size limit error without resolved 17", pfErr)
	}
}

func TestCollectorUniqueAckedPreflightAndEarlyAbort(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "collector-unique-cap.yaml")
	rawYAML := `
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
    project: orig-proj
    dataset: orig_ds
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Run("PreflightRejectsBeforeStartingCollector", func(t *testing.T) {
		// Use exit_immediately_code3 so any child spawn produces "child exited non-zero"
		// rather than preflight rejection.
		failOnStartBin := configureCollectorHelperEnv(t, "exit_immediately_code3")

		t.Run("ThreeMillionGeneratedRowsPassPreflight", func(t *testing.T) {
			fakeSrv, err := bqfake.New()
			if err != nil {
				t.Fatalf("bqfake.New: %v", err)
			}
			defer func() { _ = fakeSrv.Close() }()

			cfg := RunnerConfig{
				Mode:                  ModeCollector,
				CollectorBin:          failOnStartBin,
				CollectorConfig:       cfgPath,
				Signals:               []string{"logs"},
				TargetRate:            100000,
				Duration:              30 * time.Second,
				SimulateThrottleEvery: 1,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			if hardErr == nil || !strings.Contains(hardErr.Error(), "child exited non-zero") {
				t.Fatalf("expected 3M generated run to pass preflight and reach child process start ('child exited non-zero'), got %v", hardErr)
			}
		})

		t.Run("AboveBitmapLimitRejectsBeforeStartingCollector", func(t *testing.T) {
			multiSignalYAML := `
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
    project: orig-proj
    dataset: orig_ds
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
    metrics:
      receivers: [otlp]
      exporters: [bigquery]
`
			multiCfgPath := filepath.Join(t.TempDir(), "collector-unique-cap-multi.yaml")
			if err := os.WriteFile(multiCfgPath, []byte(multiSignalYAML), 0o600); err != nil {
				t.Fatalf("write multi config: %v", err)
			}
			for _, tc := range []struct {
				name             string
				signal           string
				upstreamInsertID bool
				duration         time.Duration
			}{
				{
					name:             "UntaggedEdgeInsertIDLogs70MExceeds67M",
					signal:           "logs",
					upstreamInsertID: true,
					duration:         70 * time.Second,
				},
				{
					name:             "TaggedSynthesizedLogs8MExceeds6MByteBudget",
					signal:           "logs",
					upstreamInsertID: false,
					duration:         8 * time.Second,
				},
				{
					name:             "TaggedMetrics4MExceeds3MByteBudget",
					signal:           "metrics",
					upstreamInsertID: false,
					duration:         4 * time.Second,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					fakeSrv, err := bqfake.New()
					if err != nil {
						t.Fatalf("bqfake.New: %v", err)
					}
					defer func() { _ = fakeSrv.Close() }()

					cfg := RunnerConfig{
						Mode:                  ModeCollector,
						CollectorBin:          failOnStartBin,
						CollectorConfig:       multiCfgPath,
						Signals:               []string{tc.signal},
						UpstreamInsertID:      tc.upstreamInsertID,
						TargetRate:            1000000,
						Duration:              tc.duration,
						SimulateThrottleEvery: 1,
					}
					if err := cfg.Normalize(); err != nil {
						t.Fatalf("Normalize: %v", err)
					}

					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()

					_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, tc.signal, fakeSrv)
					if hardErr == nil {
						t.Fatal("expected preflight rejection when TargetRate*Duration exceeds tracking limit")
					}
					msg := hardErr.Error()
					usesTagged := tc.signal == "metrics" || (tc.signal == "logs" && !tc.upstreamInsertID)
					wantLimit := fmt.Sprintf("%d", fakeSrv.MaxTrackedGeneratedRowsForSignal(tc.signal, usesTagged))
					for _, wantSub := range []string{wantLimit, "-rate", "-duration", "-simulate-throttle-every", "-simulate-ack-delay"} {
						if !strings.Contains(msg, wantSub) {
							t.Fatalf("preflight error %q missing %q", msg, wantSub)
						}
					}
					if strings.Contains(msg, "child exited non-zero") {
						t.Fatalf("expected rejection before spawning collector, got %q", msg)
					}
				})
			}

			t.Run("NullIDLogs3MExceeds2MCapRejectsBeforeStartingCollector", func(t *testing.T) {
				nullCfgPath := filepath.Join(t.TempDir(), "collector-null-id-cap.yaml")
				nullYAML := `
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
    project: orig-proj
    dataset: orig_ds
    location: US
    logs:
      synthesize_insert_id: false
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
				if err := os.WriteFile(nullCfgPath, []byte(nullYAML), 0o600); err != nil {
					t.Fatalf("write null-id config: %v", err)
				}
				fakeSrv, err := bqfake.New()
				if err != nil {
					t.Fatalf("bqfake.New: %v", err)
				}
				defer func() { _ = fakeSrv.Close() }()

				cfgOver := RunnerConfig{
					Mode:                  ModeCollector,
					CollectorBin:          failOnStartBin,
					CollectorConfig:       nullCfgPath,
					Signals:               []string{"logs"},
					UpstreamInsertID:      false,
					TargetRate:            1000000,
					Duration:              3 * time.Second,
					SimulateThrottleEvery: 1,
				}
				if err := cfgOver.Normalize(); err != nil {
					t.Fatalf("Normalize(over): %v", err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfgOver, "logs", fakeSrv)
				if hardErr == nil {
					t.Fatal("expected preflight rejection for 3M NULL-ID logs > 2M cap")
				}
				wantNullCap := fmt.Sprintf("%d", fakeSrv.MaxTrackedNullIDLogRows())
				if !strings.Contains(hardErr.Error(), wantNullCap) || strings.Contains(hardErr.Error(), "child exited non-zero") {
					t.Fatalf("preflight error = %q, want NULL-ID cap %s before spawning collector", hardErr.Error(), wantNullCap)
				}

				cfgAtCap := cfgOver
				cfgAtCap.Duration = 2 * time.Second
				if err := cfgAtCap.Normalize(); err != nil {
					t.Fatalf("Normalize(atCap): %v", err)
				}
				_, _, atCapErr := runCollectorSingleSignalWithFake(ctx, cfgAtCap, "logs", fakeSrv)
				if atCapErr == nil || !strings.Contains(atCapErr.Error(), "child exited non-zero") {
					t.Fatalf("expected 2M NULL-ID logs run to pass preflight and reach child process start, got %v", atCapErr)
				}
			})
		})

		t.Run("CustomMaxUniqueAckedRowsCapRejectsBeforeStartingCollector", func(t *testing.T) {
			fakeSrv, err := bqfake.New()
			if err != nil {
				t.Fatalf("bqfake.New: %v", err)
			}
			defer func() { _ = fakeSrv.Close() }()
			fakeSrv.SetMaxUniqueAckedRows(100)

			cfg := RunnerConfig{
				Mode:                  ModeCollector,
				CollectorBin:          failOnStartBin,
				CollectorConfig:       cfgPath,
				Signals:               []string{"logs"},
				TargetRate:            100,
				Duration:              3 * time.Second,
				SimulateThrottleEvery: 1,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			if hardErr == nil {
				t.Fatal("expected preflight rejection when TargetRate*Duration exceeds custom MaxUniqueAckedRows=100")
			}
			msg := hardErr.Error()
			if !strings.Contains(msg, "100") {
				t.Fatalf("preflight error %q missing custom cap 100", msg)
			}
			if strings.Contains(msg, "child exited non-zero") {
				t.Fatalf("expected rejection before spawning collector, got %q", msg)
			}
		})
	})

	t.Run("EarlySaturationAbortCancelsPhasePromptly", func(t *testing.T) {
		bin := configureCollectorHelperEnv(t, "default")
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()
		fakeSrv.SetDiscardRows(true)
		fakeSrv.SetMaxUniqueAckedRows(4)

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     bin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			Workers:          1,
			BatchSize:        2,
			maxBatches:       0,
			TargetRate:       0,
			Duration:         10 * time.Second,
			WarmupDuration:   0,
			SimulateAckDelay: time.Millisecond,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		start := time.Now()
		res, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		elapsed := time.Since(start)
		if hardErr == nil {
			t.Fatal("expected saturation hardErr, got nil")
		}
		if res.Signal != "logs" || res.RecordsAttempted <= 0 || res.RecordsSubmitted <= 0 || res.UniqueDeliveryVerified {
			t.Fatalf("expected populated cutoff SignalResult with UniqueDeliveryVerified=false on saturation, got %+v", res)
		}
		if !strings.Contains(hardErr.Error(), "saturated") || !strings.Contains(hardErr.Error(), "-rate") {
			t.Fatalf("hardErr = %v, want 'saturated' and '-rate' remedy", hardErr)
		}
		if elapsed >= 4*time.Second {
			t.Fatalf("early saturation abort took %s, want < 4s (duration was 10s)", elapsed)
		}
	})
}

func TestCollectorSendingQueueBatchParsingAndDrainWait(t *testing.T) {
	t.Setenv("TEST_SQ_FLUSH_TIMEOUT", "450ms")

	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		healthAddr:  "127.0.0.1:13139",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:50052",
	}

	makeYAML := func(sqBlock string) []byte {
		return []byte(fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    location: US
%s
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, sqBlock))
	}

	baseCfg := RunnerConfig{
		Mode:         ModeCollector,
		CollectorBin: os.Args[0],
		Signals:      []string{"logs"},
	}

	tests := []struct {
		name      string
		sqBlock   string
		wantFlush time.Duration
		wantItems int
	}{
		{
			name: "items_default_active",
			sqBlock: `    sending_queue:
      batch:
        flush_timeout: 500ms
        min_size: 4`,
			wantFlush: 500 * time.Millisecond,
			wantItems: 4,
		},
		{
			name: "min_size_zero_inactive",
			sqBlock: `    sending_queue:
      batch:
        flush_timeout: 500ms
        min_size: 0`,
			wantFlush: 0,
			wantItems: 0,
		},
		{
			name: "queue_disabled",
			sqBlock: `    sending_queue:
      enabled: false
      batch:
        flush_timeout: 500ms
        min_size: 4`,
			wantFlush: 0,
			wantItems: 0,
		},
		{
			name: "batch_disabled",
			sqBlock: `    sending_queue:
      batch:
        enabled: false
        flush_timeout: 500ms
        min_size: 4`,
			wantFlush: 0,
			wantItems: 0,
		},
		{
			name: "inherits_parent_bytes_sizer",
			sqBlock: `    sending_queue:
      sizer: bytes
      batch:
        flush_timeout: 350ms
        min_size: 4096`,
			wantFlush: 350 * time.Millisecond,
			wantItems: 0,
		},
		{
			name: "env_resolved_flush_timeout",
			sqBlock: `    sending_queue:
      batch:
        flush_timeout: "${env:TEST_SQ_FLUSH_TIMEOUT}"
        min_size: 4`,
			wantFlush: 450 * time.Millisecond,
			wantItems: 4,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := makeYAML(tc.sqBlock)
			p := filepath.Join(t.TempDir(), "sq.yaml")
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg := baseCfg
			cfg.CollectorConfig = p
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			_, meta, err := rewriteCollectorLoopbackConfig(raw, cfg, "logs", ep)
			if err != nil {
				t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
			}
			if meta.queueBatchFlushTimeout != tc.wantFlush {
				t.Fatalf("queueBatchFlushTimeout = %s, want %s", meta.queueBatchFlushTimeout, tc.wantFlush)
			}
			if meta.queueBatchMinItems != tc.wantItems {
				t.Fatalf("queueBatchMinItems = %d, want %d", meta.queueBatchMinItems, tc.wantItems)
			}
		})
	}

	// Verify derived drainTimeout incorporates queueBatchFlushTimeout in runCollectorSingleSignalWithFake:
	// with collectorMinDrainTimeout=80ms and delayed_commit_200ms, min_size=4 + flush_timeout=500ms extends
	// drainTimeout (2*500ms + 5s = 6s > 200ms) so drain succeeds cleanly.
	t.Run("DerivedDrainTimeoutIncorporatesQueueBatchFlushTimeout", func(t *testing.T) {
		origMinDrain := collectorMinDrainTimeout
		collectorMinDrainTimeout = 80 * time.Millisecond
		t.Cleanup(func() {
			collectorMinDrainTimeout = origMinDrain
		})

		raw := makeYAML(`    sending_queue:
      batch:
        flush_timeout: 500ms
        min_size: 4`)
		p := filepath.Join(t.TempDir(), "sq-drain-timeout.yaml")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()

		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    configureCollectorHelperEnv(t, "delayed_commit_200ms"),
			CollectorConfig: p,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       2,
			maxBatches:      1,
			Duration:        100 * time.Millisecond,
			WarmupDuration:  0,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		res, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake(flush_timeout=500ms) hardErr = %v, want nil", hardErr)
		}
		if res.DeliveredRows != 2 {
			t.Fatalf("DeliveredRows = %d, want 2", res.DeliveredRows)
		}
	})

	// Verify drainCollectorPipelineWithBatchWait accumulates idleBatchWait while QueueSize > 0 and
	// InflightRequests == 0, capping idleBatchWait at queueBatchFlushTimeout.
	t.Run("DrainWaitAccumulatesAndCapsQueueBatchFlushTimeout", func(t *testing.T) {
		const holdingMetrics = `# TYPE otelcol_exporter_bigquery_acknowledged_rows counter
otelcol_exporter_bigquery_acknowledged_rows{exporter="bigquery",signal="logs"} 4
otelcol_exporter_sent_log_records{exporter="bigquery"} 4
otelcol_exporter_queue_size{exporter="bigquery"} 2
otelcol_exporter_bigquery_inflight_requests{exporter="bigquery",signal="logs"} 0
`
		const flushedMetrics = `# TYPE otelcol_exporter_bigquery_acknowledged_rows counter
otelcol_exporter_bigquery_acknowledged_rows{exporter="bigquery",signal="logs"} 6
otelcol_exporter_sent_log_records{exporter="bigquery"} 6
otelcol_exporter_queue_size{exporter="bigquery"} 0
otelcol_exporter_bigquery_inflight_requests{exporter="bigquery",signal="logs"} 0
`
		const (
			flushCap = 200 * time.Millisecond
			minHold  = flushCap
		)
		var (
			mu              sync.Mutex
			secondHoldingAt time.Time
			lastHoldingAt   time.Time
			scrapes         int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/metrics" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			// drainCollectorPipelineWithOptions skips accumulation on scrape #1
			// and on the scrape where accounted advances. Keep holding until the
			// span between scrape #2 (happens-after the client records its
			// scrape #1 clock) and the previous completed holding scrape reaches
			// minHold, so timer jitter on a later scrape cannot end the hold early.
			mu.Lock()
			now := time.Now()
			scrapes++
			stillHolding := secondHoldingAt.IsZero() || lastHoldingAt.Sub(secondHoldingAt) < minHold
			if stillHolding {
				if scrapes == 2 {
					secondHoldingAt = now
				}
				lastHoldingAt = now
			}
			mu.Unlock()
			if stillHolding {
				_, _ = w.Write([]byte(holdingMetrics))
				return
			}
			_, _ = w.Write([]byte(flushedMetrics))
		}))
		defer srv.Close()

		doneCh := make(chan struct{})
		var waitErr error
		diag := new(diagredact.BoundedDiagBuffer)
		sample, idleBatchWait, drainErr := drainCollectorPipelineWithBatchWait(
			context.Background(),
			srv.Client(),
			srv.Listener.Addr().String(),
			"logs",
			"bigquery",
			collectorMetricsSample{},
			6,
			3*time.Second,
			doneCh,
			&waitErr,
			diag,
			0,
			nil,
			collectorBatchWaitConfig{
				queueBatchFlushTimeout: flushCap,
				queueBatchMinItems:     4,
			},
		)
		if drainErr != nil {
			t.Fatalf("drainCollectorPipelineWithBatchWait unexpected error: %v", drainErr)
		}
		if sample.Telemetry.AcknowledgedRows != 6 {
			t.Fatalf("AcknowledgedRows = %d, want 6", sample.Telemetry.AcknowledgedRows)
		}
		if idleBatchWait <= 0 {
			t.Fatalf("idleBatchWait = %s, want > 0", idleBatchWait)
		}
		if idleBatchWait > flushCap {
			t.Fatalf("idleBatchWait = %s, want capped at <= %s", idleBatchWait, flushCap)
		}
		if idleBatchWait != flushCap {
			t.Fatalf(
				"idleBatchWait = %s, want exact cap %s after >=%s idle hold",
				idleBatchWait, flushCap, minHold,
			)
		}
	})
}

func TestCollectorIntegrationDefaultWorkloadProducesDistinctDedupKeys(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)
	cfgPath := resolveCollectorConfigPath(filepath.Join("example", "otel-collector-high-volume-logs.yaml"))

	t.Setenv("BQ_PROJECT", "orig-proj")
	t.Setenv("BQ_DATASET", "orig_ds")
	t.Setenv("BQ_LOCATION", "US")

	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()
	fakeSrv.SetDiscardRows(false)

	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    collectorBin,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		Workers:         2,
		BatchSize:       1,
		maxBatches:      12,
		Duration:        5 * time.Second,
		WarmupDuration:  0,
	}
	if normErr := cfg.Normalize(); normErr != nil {
		t.Fatalf("Normalize: %v", normErr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake hardErr=%v softErr=%v", hardErr, softErr)
	}
	if res.RecordsSubmitted != 12 {
		t.Fatalf("RecordsSubmitted = %d, want 12", res.RecordsSubmitted)
	}
	if res.DeliveredRows != 12 {
		t.Fatalf("DeliveredRows = %d, want 12", res.DeliveredRows)
	}
	if res.Telemetry.ReplayedRows != 0 {
		t.Fatalf("Telemetry.ReplayedRows = %d, want 0", res.Telemetry.ReplayedRows)
	}
	if gotAcked := fakeSrv.AckedRowsForTable("otel_logs"); gotAcked != 12 {
		t.Fatalf("AckedRowsForTable(otel_logs) = %d, want 12", gotAcked)
	}

	rows := fakeSrv.Rows("otel_logs")
	if len(rows) != 12 {
		t.Fatalf("len(rows) = %d, want 12", len(rows))
	}
	seenInsertIDs := make(map[string]struct{}, 12)
	seenUnixNano := make(map[any]struct{}, 12)
	seenTuples := make(map[string]struct{}, 12)
	for i, r := range rows {
		insertID, _ := r["insert_id"].(string)
		if insertID == "" {
			t.Fatalf("row[%d] insert_id is empty: %#v", i, r["insert_id"])
		}
		unixNano := r["time_unix_nano"]
		if unixNano == nil {
			t.Fatalf("row[%d] time_unix_nano is nil", i)
		}
		seenInsertIDs[insertID] = struct{}{}
		seenUnixNano[unixNano] = struct{}{}
		seenTuples[fmt.Sprintf("%v|%v|%s", r["log_name"], r["timestamp"], insertID)] = struct{}{}
	}
	if len(seenInsertIDs) != 12 {
		t.Fatalf("distinct insert_id count = %d, want 12", len(seenInsertIDs))
	}
	if len(seenUnixNano) != 12 {
		t.Fatalf("distinct time_unix_nano count = %d, want 12", len(seenUnixNano))
	}
	if len(seenTuples) != 12 {
		t.Fatalf("distinct (log_name, timestamp, insert_id) tuple count = %d, want 12", len(seenTuples))
	}
}

type testTimestampCaptureOTLPServer struct {
	plogotlp.UnimplementedGRPCServer
	mu         sync.Mutex
	timestamps []pcommon.Timestamp
	insertIDs  []string
}

func (s *testTimestampCaptureOTLPServer) Export(_ context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	rls := req.Logs().ResourceLogs()
	s.mu.Lock()
	for i := 0; i < rls.Len(); i++ {
		sls := rls.At(i).ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			lrs := sls.At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				lr := lrs.At(k)
				s.timestamps = append(s.timestamps, lr.Timestamp())
				id := ""
				if v, ok := lr.Attributes().Get("logging.googleapis.com/insertId"); ok {
					id = v.Str()
				}
				s.insertIDs = append(s.insertIDs, id)
			}
		}
	}
	s.mu.Unlock()
	return plogotlp.NewExportResponse(), nil
}

func collectLogIdentities(ld plog.Logs) (timestamps []pcommon.Timestamp, insertIDs []string) {
	rls := ld.ResourceLogs()
	for i := 0; i < rls.Len(); i++ {
		sls := rls.At(i).ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			lrs := sls.At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				lr := lrs.At(k)
				timestamps = append(timestamps, lr.Timestamp())
				id := ""
				if v, ok := lr.Attributes().Get("logging.googleapis.com/insertId"); ok {
					id = v.Str()
				}
				insertIDs = append(insertIDs, id)
			}
		}
	}
	return timestamps, insertIDs
}

type spanIdentitySnapshot struct {
	spanID       pcommon.SpanID
	parentSpanID pcommon.SpanID
	startTS      pcommon.Timestamp
}

func collectSpanIdentities(td ptrace.Traces) []spanIdentitySnapshot {
	var out []spanIdentitySnapshot
	rss := td.ResourceSpans()
	for i := 0; i < rss.Len(); i++ {
		sss := rss.At(i).ScopeSpans()
		for j := 0; j < sss.Len(); j++ {
			spans := sss.At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				sp := spans.At(k)
				out = append(out, spanIdentitySnapshot{
					spanID:       sp.SpanID(),
					parentSpanID: sp.ParentSpanID(),
					startTS:      sp.StartTimestamp(),
				})
			}
		}
	}
	return out
}

func collectMetricTimestamps(md pmetric.Metrics) []pcommon.Timestamp {
	var out []pcommon.Timestamp
	rms := md.ResourceMetrics()
	for i := 0; i < rms.Len(); i++ {
		sms := rms.At(i).ScopeMetrics()
		for j := 0; j < sms.Len(); j++ {
			ms := sms.At(j).Metrics()
			for k := 0; k < ms.Len(); k++ {
				m := ms.At(k)
				switch m.Type() {
				case pmetric.MetricTypeGauge:
					dps := m.Gauge().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						out = append(out, dps.At(p).Timestamp())
					}
				case pmetric.MetricTypeSum:
					dps := m.Sum().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						out = append(out, dps.At(p).Timestamp())
					}
				case pmetric.MetricTypeHistogram:
					dps := m.Histogram().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						out = append(out, dps.At(p).Timestamp())
					}
				case pmetric.MetricTypeExponentialHistogram:
					dps := m.ExponentialHistogram().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						out = append(out, dps.At(p).Timestamp())
					}
				case pmetric.MetricTypeSummary:
					dps := m.Summary().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						out = append(out, dps.At(p).Timestamp())
					}
				case pmetric.MetricTypeEmpty:
				}
			}
		}
	}
	return out
}

func TestCollectorDefaultWorkloadStampsDistinctSignalIdentities(t *testing.T) {
	t.Parallel()
	t.Run("LogsDefaultAndUpstreamInsertID", func(t *testing.T) {
		for _, upstreamInsertID := range []bool{false, true} {
			name := "upstream_insert_id_false"
			if upstreamInsertID {
				name = "upstream_insert_id_true"
			}
			t.Run(name, func(t *testing.T) {
				ld := NewGenerator(GeneratorConfig{UpstreamInsertID: upstreamInsertID}).LogsBatch(2)
				if upstreamInsertID {
					stampFreshLogsIdentity(ld, DefaultBaseTime, 1, true)
				}
				src := []collectorPreparedBatch{{
					logsReq:     plogotlp.NewExportRequestFromLogs(ld),
					recordCount: int64(ld.LogRecordCount()),
				}}
				origTS, origIDs := collectLogIdentities(src[0].logsReq.Logs())

				cloned := cloneCollectorPreparedBatch(src[0])
				seenTS := make(map[pcommon.Timestamp]struct{})
				seenIDs := make(map[string]struct{})

				for dispatchIdx, startSeq := range []uint64{100, 200} {
					stampCollectorPreparedBatchIdentity("logs", cloned, DefaultBaseTime, startSeq, upstreamInsertID)
					gotTS, gotIDs := collectLogIdentities(cloned.logsReq.Logs())
					if len(gotTS) != 2 {
						t.Fatalf("dispatch %d log count = %d, want 2", dispatchIdx, len(gotTS))
					}
					for idx, ts := range gotTS {
						seenTS[ts] = struct{}{}
						if upstreamInsertID {
							if gotIDs[idx] == "" {
								t.Fatalf("dispatch %d record %d missing upstream insertId", dispatchIdx, idx)
							}
							seenIDs[gotIDs[idx]] = struct{}{}
						} else if gotIDs[idx] != "" {
							t.Fatalf("dispatch %d record %d unexpected insertId %q when upstreamInsertID=false", dispatchIdx, idx, gotIDs[idx])
						}
					}
				}
				if len(seenTS) != 4 {
					t.Fatalf("distinct log timestamps across 2 dispatches = %d, want 4", len(seenTS))
				}
				if upstreamInsertID && len(seenIDs) != 4 {
					t.Fatalf("distinct upstream insertIds across 2 dispatches = %d, want 4", len(seenIDs))
				}

				afterSrcTS, afterSrcIDs := collectLogIdentities(src[0].logsReq.Logs())
				if !slices.Equal(origTS, afterSrcTS) || !slices.Equal(origIDs, afterSrcIDs) {
					t.Fatalf("shared src log batch was mutated: orig=(%v, %v), after=(%v, %v)", origTS, origIDs, afterSrcTS, afterSrcIDs)
				}
			})
		}
	})

	t.Run("TracesParentChildPreservedAndTemplateUnmutated", func(t *testing.T) {
		td := NewGenerator(GeneratorConfig{}).TracesBatch(3)
		src := []collectorPreparedBatch{{
			tracesReq:   ptraceotlp.NewExportRequestFromTraces(td),
			recordCount: int64(td.SpanCount()),
		}}
		origSpans := collectSpanIdentities(src[0].tracesReq.Traces())
		if len(origSpans) != 3 {
			t.Fatalf("len(origSpans) = %d, want 3", len(origSpans))
		}
		if !origSpans[0].parentSpanID.IsEmpty() {
			t.Fatalf("expected span[0] to be root, got parent %x", origSpans[0].parentSpanID)
		}
		if origSpans[1].parentSpanID != origSpans[0].spanID || origSpans[2].parentSpanID != origSpans[0].spanID {
			t.Fatalf("expected child spans to reference root %x, got %x and %x",
				origSpans[0].spanID, origSpans[1].parentSpanID, origSpans[2].parentSpanID)
		}

		cloned := cloneCollectorPreparedBatch(src[0])
		seenSpanIDs := make(map[pcommon.SpanID]struct{})
		seenStartTS := make(map[pcommon.Timestamp]struct{})

		for dispatchIdx, startSeq := range []uint64{10, 20} {
			stampCollectorPreparedBatchIdentity("traces", cloned, DefaultBaseTime, startSeq, false)
			snaps := collectSpanIdentities(cloned.tracesReq.Traces())
			if len(snaps) != 3 {
				t.Fatalf("dispatch %d span count = %d, want 3", dispatchIdx, len(snaps))
			}
			if !snaps[0].parentSpanID.IsEmpty() {
				t.Fatalf("dispatch %d root span unexpectedly has parent %x", dispatchIdx, snaps[0].parentSpanID)
			}
			if snaps[1].parentSpanID != snaps[0].spanID || snaps[2].parentSpanID != snaps[0].spanID {
				t.Fatalf("dispatch %d parent/child broken: root=%x child1_parent=%x child2_parent=%x",
					dispatchIdx, snaps[0].spanID, snaps[1].parentSpanID, snaps[2].parentSpanID)
			}
			for _, s := range snaps {
				if s.spanID.IsEmpty() {
					t.Fatalf("dispatch %d produced empty spanID", dispatchIdx)
				}
				seenSpanIDs[s.spanID] = struct{}{}
				seenStartTS[s.startTS] = struct{}{}
			}
		}
		if len(seenSpanIDs) != 6 {
			t.Fatalf("distinct span IDs across 2 dispatches = %d, want 6", len(seenSpanIDs))
		}
		if len(seenStartTS) != 6 {
			t.Fatalf("distinct span timestamps across 2 dispatches = %d, want 6", len(seenStartTS))
		}

		afterOrig := collectSpanIdentities(src[0].tracesReq.Traces())
		if !slices.Equal(origSpans, afterOrig) {
			t.Fatalf("shared src trace batch was mutated: orig=%+v after=%+v", origSpans, afterOrig)
		}
	})

	t.Run("MetricsDatapointTimestampsAdvanceAndTemplateUnmutated", func(t *testing.T) {
		md := NewGenerator(GeneratorConfig{}).MetricsBatch(4)
		src := []collectorPreparedBatch{{
			metricsReq:  pmetricotlp.NewExportRequestFromMetrics(md),
			recordCount: int64(md.DataPointCount()),
		}}
		origTS := collectMetricTimestamps(src[0].metricsReq.Metrics())
		if len(origTS) != 4 {
			t.Fatalf("len(origTS) = %d, want 4", len(origTS))
		}

		cloned := cloneCollectorPreparedBatch(src[0])
		seenTS := make(map[pcommon.Timestamp]struct{})
		for dispatchIdx, startSeq := range []uint64{50, 150} {
			stampCollectorPreparedBatchIdentity("metrics", cloned, DefaultBaseTime, startSeq, false)
			gotTS := collectMetricTimestamps(cloned.metricsReq.Metrics())
			if len(gotTS) != 4 {
				t.Fatalf("dispatch %d datapoint count = %d, want 4", dispatchIdx, len(gotTS))
			}
			for _, ts := range gotTS {
				seenTS[ts] = struct{}{}
			}
		}
		if len(seenTS) != 8 {
			t.Fatalf("distinct metric timestamps across 2 dispatches = %d, want 8", len(seenTS))
		}

		afterOrig := collectMetricTimestamps(src[0].metricsReq.Metrics())
		if !slices.Equal(origTS, afterOrig) {
			t.Fatalf("shared src metrics batch was mutated: orig=%v after=%v", origTS, afterOrig)
		}
	})

	t.Run("WorkerPhaseStampsDistinctTimestampsAcrossConcurrentRingReuses", func(t *testing.T) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		captureSrv := &testTimestampCaptureOTLPServer{}
		grpcSrv := grpc.NewServer()
		plogotlp.RegisterGRPCServer(grpcSrv, captureSrv)
		go func() { _ = grpcSrv.Serve(lis) }()
		defer grpcSrv.Stop()

		conn, err := dialCollectorOTLPClient(lis.Addr().String())
		if err != nil {
			t.Fatalf("dialCollectorOTLPClient: %v", err)
		}
		defer func() { _ = conn.Close() }()

		cfg := RunnerConfig{
			Mode:      ModeCollector,
			Signals:   []string{"logs"},
			Workers:   2,
			BatchSize: 1,
		}
		makeBatch, err := newCollectorBatchBuilder(cfg, "logs")
		if err != nil {
			t.Fatalf("newCollectorBatchBuilder: %v", err)
		}
		const ringLen = 2
		prebuilt := make([]collectorPreparedBatch, ringLen)
		origTemplateTS := make([][]pcommon.Timestamp, ringLen)
		for i := range ringLen {
			b, bErr := makeBatch(cfg.BatchSize)
			if bErr != nil {
				t.Fatalf("makeBatch[%d]: %v", i, bErr)
			}
			prebuilt[i] = b
			origTemplateTS[i], _ = collectLogIdentities(b.logsReq.Logs())
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var seq atomic.Uint64
		stats := runCollectorWorkerPhaseWithSeq(
			ctx,
			cfg,
			"logs",
			5*time.Second,
			10,
			prebuilt,
			makeBatch,
			ptraceotlp.GRPCClient(nil),
			plogotlp.NewGRPCClient(conn),
			pmetricotlp.GRPCClient(nil),
			nil,
			&seq,
		)
		if stats.firstErr != nil {
			t.Fatalf("runCollectorWorkerPhaseWithSeq unexpected error: %v", stats.firstErr)
		}
		if stats.recordsSubmitted != 10 {
			t.Fatalf("recordsSubmitted = %d, want 10", stats.recordsSubmitted)
		}

		captureSrv.mu.Lock()
		gotTS := slices.Clone(captureSrv.timestamps)
		captureSrv.mu.Unlock()
		if len(gotTS) != 10 {
			t.Fatalf("captured log records = %d, want 10", len(gotTS))
		}
		uniqueTS := make(map[pcommon.Timestamp]struct{}, len(gotTS))
		for _, ts := range gotTS {
			uniqueTS[ts] = struct{}{}
		}
		if len(uniqueTS) != 10 {
			t.Fatalf("distinct log timestamps = %d, want 10 (got %v)", len(uniqueTS), gotTS)
		}
		for i := range ringLen {
			afterTS, _ := collectLogIdentities(prebuilt[i].logsReq.Logs())
			if !slices.Equal(origTemplateTS[i], afterTS) {
				t.Fatalf("prebuilt[%d] template mutated: orig=%v after=%v", i, origTemplateTS[i], afterTS)
			}
		}
	})

	t.Run("PacedPartialBatchStampsDistinctSequentialIdentities", func(t *testing.T) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		captureSrv := &testTimestampCaptureOTLPServer{}
		grpcSrv := grpc.NewServer()
		plogotlp.RegisterGRPCServer(grpcSrv, captureSrv)
		go func() { _ = grpcSrv.Serve(lis) }()
		defer grpcSrv.Stop()

		conn, err := dialCollectorOTLPClient(lis.Addr().String())
		if err != nil {
			t.Fatalf("dialCollectorOTLPClient: %v", err)
		}
		defer func() { _ = conn.Close() }()

		// TargetRate=18 for Duration=400ms yields totalBudget=round(7.2)=7 rows
		// with pacedBatchCap=min(4, max(1, 18/4))=4:
		//   - dispatch 0 (epoch 0): full batch of 4 rows -> canonical seq 0,1,2,3
		//   - dispatch 1 (epoch 1, accessStride=12): sliced 3 rows -> canonical seq 12,13,14
		// Preserving (origSeq % 12) keeps pod service_name and severity aligned
		// with sequence numbers across reused templates without chunk fanout.
		cfg := RunnerConfig{
			Mode:             ModeCollector,
			WorkloadProfile:  WorkloadProfileAccessLogs,
			UpstreamInsertID: true,
			Signals:          []string{"logs"},
			Workers:          1,
			BatchSize:        4,
			TargetRate:       18,
			Duration:         400 * time.Millisecond,
			PayloadBytes:     128,
			ResourceAttrs:    DefaultAccessLogsResourceAttrs,
		}
		makeBatch, err := newCollectorBatchBuilder(cfg, "logs")
		if err != nil {
			t.Fatalf("newCollectorBatchBuilder: %v", err)
		}
		b0, err := makeBatch(cfg.BatchSize)
		if err != nil {
			t.Fatalf("makeBatch(4): %v", err)
		}
		prebuilt := []collectorPreparedBatch{b0}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var seq atomic.Uint64
		stats := runCollectorWorkerPhaseWithSeq(
			ctx,
			cfg,
			"logs",
			cfg.Duration,
			0,
			prebuilt,
			makeBatch,
			ptraceotlp.GRPCClient(nil),
			plogotlp.NewGRPCClient(conn),
			pmetricotlp.GRPCClient(nil),
			nil,
			&seq,
		)
		if stats.firstErr != nil {
			t.Fatalf("runCollectorWorkerPhaseWithSeq unexpected error: %v", stats.firstErr)
		}
		if stats.batchesSucceeded != 2 || stats.recordsSubmitted != 7 {
			t.Fatalf("paced stats = (batches=%d, records=%d), want (2, 7)",
				stats.batchesSucceeded, stats.recordsSubmitted)
		}

		captureSrv.mu.Lock()
		gotTS := slices.Clone(captureSrv.timestamps)
		gotIDs := slices.Clone(captureSrv.insertIDs)
		captureSrv.mu.Unlock()
		wantSeqs := []uint64{0, 1, 2, 3, 12, 13, 14}
		if len(gotTS) != len(wantSeqs) || len(gotIDs) != len(wantSeqs) {
			t.Fatalf("captured = (ts=%d, ids=%d), want (%d, %d)", len(gotTS), len(gotIDs), len(wantSeqs), len(wantSeqs))
		}
		for i, wantSeq := range wantSeqs {
			wantTS := pcommon.NewTimestampFromTime(DefaultBaseTime.Add(time.Duration(wantSeq) * 100 * time.Microsecond))
			wantID := fmt.Sprintf("edge-%016x", wantSeq)
			if gotTS[i] != wantTS {
				t.Fatalf("record[%d] timestamp = %v, want %v (seq=%d)", i, gotTS[i], wantTS, wantSeq)
			}
			if gotIDs[i] != wantID {
				t.Fatalf("record[%d] insertId = %q, want %q", i, gotIDs[i], wantID)
			}
		}
	})
}

func TestRunStrictDrainTimeoutWithFailedShutdownStillEmitsCutoffSignalResult(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no SIGTERM graceful shutdown")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	origMinDrain := collectorMinDrainTimeout
	collectorMinDrainTimeout = 200 * time.Millisecond
	t.Cleanup(func() {
		collectorMinDrainTimeout = origMinDrain
	})

	collectorYAML := `extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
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
      exporters: [bigquery]
`
	cfgPath := filepath.Join(t.TempDir(), "collector-drain-stall-sigterm-err.yaml")
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatalf("write collector config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "drain_stall_exit_error_on_sigterm")
	cfgStrict := RunnerConfig{
		Mode:                 ModeCollector,
		CollectorBin:         bin,
		CollectorConfig:      cfgPath,
		Signals:              []string{"logs"},
		Workers:              1,
		BatchSize:            10,
		Duration:             150 * time.Millisecond,
		CallTimeout:          200 * time.Millisecond,
		AllowPartialFailures: false,
		maxBatches:           1,
	}
	if err := cfgStrict.Normalize(); err != nil {
		t.Fatalf("cfgStrict.Normalize: %v", err)
	}

	report, runErr := Run(ctx, cfgStrict)
	if runErr == nil || !strings.Contains(runErr.Error(), "timed out") || !strings.Contains(runErr.Error(), "collector exited with error") || !strings.Contains(runErr.Error(), "post-drain fatal exit") {
		t.Fatalf("Run(cfgStrict) error = %v, want joined drain timeout + collector shutdown error", runErr)
	}
	if report == nil || len(report.Results) != 1 {
		t.Fatalf("report = %+v, want non-nil report with 1 cutoff SignalResult despite failed shutdown", report)
	}

	res := report.Results[0]
	if res.Signal != "logs" {
		t.Fatalf("res.Signal = %q, want %q", res.Signal, "logs")
	}
	if !res.IncompleteDrain {
		t.Fatal("res.IncompleteDrain = false, want true")
	}
	if res.DrainWarning == "" || !strings.Contains(res.DrainWarning, "timed out") {
		t.Fatalf("res.DrainWarning = %q, want non-empty drain timeout warning", res.DrainWarning)
	}
	if res.BatchesFailed < 1 {
		t.Fatalf("res.BatchesFailed = %d, want >= 1", res.BatchesFailed)
	}
	if res.Telemetry.AcknowledgedRows != 5 || res.DeliveredRows != 5 {
		t.Fatalf("cutoff delivery = (acked=%d, delivered=%d), want (5, 5)",
			res.Telemetry.AcknowledgedRows, res.DeliveredRows)
	}
	if res.BytesPerRow != res.AttemptedBytesPerAckedRow {
		t.Fatalf("BytesPerRow (%v) != AttemptedBytesPerAckedRow (%v); post-cutoff shutdown bytes leaked into snapshot",
			res.BytesPerRow, res.AttemptedBytesPerAckedRow)
	}
}

func TestCollectorWarmupReplayCannotHideMissingRecord(t *testing.T) {
	const cfgYAML = `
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
    project: orig-proj
    dataset: orig_ds
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	cfgPath := filepath.Join(t.TempDir(), "warmup-replay-gate.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Run("WarmupReplayFailsStrictWarmupGate", func(t *testing.T) {
		prevMin := collectorMinDrainTimeout
		collectorMinDrainTimeout = 250 * time.Millisecond
		t.Cleanup(func() { collectorMinDrainTimeout = prevMin })

		bin := configureCollectorHelperEnv(t, "replay_with_drop")
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()

		cfg := RunnerConfig{
			Mode:                 ModeCollector,
			CollectorBin:         bin,
			CollectorConfig:      cfgPath,
			Signals:              []string{"logs"},
			Workers:              1,
			BatchSize:            4,
			WarmupDuration:       250 * time.Millisecond,
			Duration:             200 * time.Millisecond,
			AllowPartialFailures: false,
			SimulateAckDelay:     0,
		}
		if normErr := cfg.Normalize(); normErr != nil {
			t.Fatalf("Normalize: %v", normErr)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr == nil {
			t.Fatal("expected warmup error when replay masks dropped warmup record")
		}
		rawCommitted := fakeSrv.AckedRowsForTable("otel_logs")
		uniqueCommitted := fakeSrv.UniqueAckedRowsForTable("otel_logs")
		if uniqueCommitted <= 0 || rawCommitted <= uniqueCommitted {
			t.Fatalf("expected replay to inflate rawCommitted (%d) > uniqueCommitted (%d) > 0", rawCommitted, uniqueCommitted)
		}
		errMsg := hardErr.Error()
		hasUniqueDrainTimeout := strings.Contains(errMsg, "timed out") && strings.Contains(errMsg, "accounted=")
		hasWarmupGateErr := strings.Contains(errMsg, "collector warmup failed gate") && strings.Contains(errMsg, "unique_committed=")
		if !hasUniqueDrainTimeout && !hasWarmupGateErr {
			t.Fatalf("hardErr = %v, want unique-tracked drain timeout ('accounted=') or 'collector warmup failed gate' ('unique_committed=')", hardErr)
		}
	})

	t.Run("WarmupUniqueTrackingPersistsAcrossPhasesWithBoundaryDelta", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			ackDelay time.Duration
		}{
			{name: "faultSimEnabled=false", ackDelay: 0},
			{name: "faultSimEnabled=true", ackDelay: time.Millisecond},
		} {
			t.Run(tc.name, func(t *testing.T) {
				bin := configureCollectorHelperEnv(t, "default")
				fakeSrv, err := bqfake.New()
				if err != nil {
					t.Fatalf("bqfake.New: %v", err)
				}
				defer func() { _ = fakeSrv.Close() }()
				fakeSrv.SetDiscardRows(false)

				cfg := RunnerConfig{
					Mode:             ModeCollector,
					CollectorBin:     bin,
					CollectorConfig:  cfgPath,
					Signals:          []string{"logs"},
					Workers:          1,
					BatchSize:        2,
					maxBatches:       4,
					WarmupDuration:   150 * time.Millisecond,
					Duration:         150 * time.Millisecond,
					SimulateAckDelay: tc.ackDelay,
				}
				if normErr := cfg.Normalize(); normErr != nil {
					t.Fatalf("Normalize: %v", normErr)
				}

				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
				if hardErr != nil || softErr != nil {
					t.Fatalf("unexpected error: hardErr=%v softErr=%v", hardErr, softErr)
				}
				if res.RecordsSubmitted != 8 || res.DeliveredRows != 8 || res.Telemetry.ReplayedRows != 0 {
					t.Fatalf("submitted=%d delivered=%d replayed=%d, want 8/8/0", res.RecordsSubmitted, res.DeliveredRows, res.Telemetry.ReplayedRows)
				}
				if !res.UniqueDeliveryVerified {
					t.Fatal("expected UniqueDeliveryVerified=true")
				}
				totalStored := int64(len(fakeSrv.Rows("otel_logs")))
				if gotUnique := fakeSrv.UniqueAckedRowsForTable("otel_logs"); gotUnique != totalStored || gotUnique <= 8 {
					t.Fatalf("UniqueAckedRowsForTable(otel_logs) = %d (stored=%d), want persisted warmup+steady total > 8", gotUnique, totalStored)
				}
			})
		}

		t.Run("WarmupReplayInSteadyStateFailsStrictDelivery", func(t *testing.T) {
			bin := configureCollectorHelperEnv(t, "replay_warmup_rows")
			fakeSrv, err := bqfake.New()
			if err != nil {
				t.Fatalf("bqfake.New: %v", err)
			}
			defer func() { _ = fakeSrv.Close() }()

			cfg := RunnerConfig{
				Mode:             ModeCollector,
				CollectorBin:     bin,
				CollectorConfig:  cfgPath,
				Signals:          []string{"logs"},
				Workers:          1,
				BatchSize:        2,
				maxBatches:       1,
				WarmupDuration:   150 * time.Millisecond,
				Duration:         150 * time.Millisecond,
				CallTimeout:      500 * time.Millisecond,
				SimulateAckDelay: 0,
			}
			if normErr := cfg.Normalize(); normErr != nil {
				t.Fatalf("Normalize: %v", normErr)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
			if hardErr == nil && lossErr == nil {
				t.Fatalf("expected steady-state replay of warmup rows to fail strict delivery (got delivered=%d submitted=%d replayed=%d)",
					res.DeliveredRows, res.RecordsSubmitted, res.Telemetry.ReplayedRows)
			}
			if res.DeliveredRows >= res.RecordsSubmitted && res.RecordsSubmitted > 0 {
				t.Fatalf("DeliveredRows=%d must be < RecordsSubmitted=%d when warmup rows are replayed in steady state",
					res.DeliveredRows, res.RecordsSubmitted)
			}
		})
	})

	t.Run("WarmupReplayAlongsideSteadyWithFaultSimFailsStrictDelivery", func(t *testing.T) {
		cfgPathLocal := filepath.Join(t.TempDir(), "collector-replay-warmup-faultsim.yaml")
		if wErr := os.WriteFile(cfgPathLocal, []byte(`
extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		bin := configureCollectorHelperEnv(t, "replay_warmup_alongside_steady")
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()

		cfg := RunnerConfig{
			Mode:                  ModeCollector,
			CollectorBin:          bin,
			CollectorConfig:       cfgPathLocal,
			Signals:               []string{"logs"},
			Workers:               1,
			BatchSize:             2,
			maxBatches:            1,
			WarmupDuration:        150 * time.Millisecond,
			Duration:              250 * time.Millisecond,
			CallTimeout:           500 * time.Millisecond,
			SimulateThrottleEvery: 1,
			SimulateAckDelay:      time.Millisecond,
		}
		if normErr := cfg.Normalize(); normErr != nil {
			t.Fatalf("Normalize: %v", normErr)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("unexpected hardErr: %v", hardErr)
		}
		if res.UnexpectedRows != 1 || res.MissingRows != 0 {
			t.Fatalf("missing=%d unexpected=%d, want 0/1 (warmup row replayed alongside steady rows)", res.MissingRows, res.UnexpectedRows)
		}
		lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
		if lossErr == nil || !strings.Contains(lossErr.Error(), "unexpected=1") {
			t.Fatalf("checkSignalResultLossless(faultSim=true) = %v, want strict failure citing unexpected=1", lossErr)
		}
	})

	t.Run("WarmupDuplicateFailsWarmupGateEvenWithSteadyFaultSim", func(t *testing.T) {
		cfgPathLocal := filepath.Join(t.TempDir(), "collector-warmup-dup-faultsim.yaml")
		if wErr := os.WriteFile(cfgPathLocal, []byte(`
extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		bin := configureCollectorHelperEnv(t, "replay_all_delivered")
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()

		cfg := RunnerConfig{
			Mode:                  ModeCollector,
			CollectorBin:          bin,
			CollectorConfig:       cfgPathLocal,
			Signals:               []string{"logs"},
			Workers:               1,
			BatchSize:             2,
			WarmupDuration:        150 * time.Millisecond,
			Duration:              150 * time.Millisecond,
			SimulateThrottleEvery: 2,
			SimulateAckDelay:      time.Millisecond,
		}
		if normErr := cfg.Normalize(); normErr != nil {
			t.Fatalf("Normalize: %v", normErr)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr == nil || !strings.Contains(hardErr.Error(), "collector warmup failed gate") {
			t.Fatalf("expected warmup gate failure when warmup duplicates occur without active warmup faults, got hardErr=%v", hardErr)
		}
	})

	t.Run("WarmupEarlySaturationFailsClosed", func(t *testing.T) {
		bin := configureCollectorHelperEnv(t, "default")
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()
		fakeSrv.SetDiscardRows(true)
		fakeSrv.SetMaxUniqueAckedRows(2)

		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			TargetRate:      0,
			WarmupDuration:  5 * time.Second,
			Duration:        1 * time.Second,
		}
		if normErr := cfg.Normalize(); normErr != nil {
			t.Fatalf("Normalize: %v", normErr)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		start := time.Now()
		_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		elapsed := time.Since(start)
		if hardErr == nil || !strings.Contains(hardErr.Error(), "saturated") || !strings.Contains(hardErr.Error(), "warmup") || strings.Contains(hardErr.Error(), "simulate-throttle-every") {
			t.Fatalf("hardErr = %v, want warmup saturation error without fault-simulation advice", hardErr)
		}
		if elapsed >= 4*time.Second {
			t.Fatalf("elapsed = %s, want < 4s (early saturation should cancel warmup promptly)", elapsed)
		}
	})
}

func TestCollectorLiveCredentialsPreservationAndValidation(t *testing.T) {
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		healthAddr:  "127.0.0.1:13139",
		storageRoot: t.TempDir(),
		useBQFake:   false,
	}

	makeLiveCfg := func(t *testing.T, yamlBody string) RunnerConfig {
		t.Helper()
		p := filepath.Join(t.TempDir(), "live-creds.yaml")
		if err := os.WriteFile(p, []byte(yamlBody), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorAllowLive: true,
			CollectorBin:       os.Args[0],
			CollectorConfig:    p,
			ProjectID:          "live-proj",
			DatasetID:          "live_ds",
			Location:           "US",
			Signals:            []string{"logs"},
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		return cfg
	}

	t.Run("FileAndQuotaProjectEnvExpanded", func(t *testing.T) {
		credsFile := filepath.Join(t.TempDir(), "creds.json")
		if err := os.WriteFile(credsFile, []byte("{}"), 0o600); err != nil {
			t.Fatalf("write creds.json: %v", err)
		}
		t.Setenv("TEST_LIVE_CREDS_FILE", credsFile)
		t.Setenv("TEST_LIVE_QUOTA_PROJECT", "quota-proj-expanded")
		t.Setenv("TEST_LIVE_UNIVERSE_DOMAIN", "apis-tpclp.goog")
		t.Setenv("TEST_LIVE_STS_AUDIENCE", "https://bigquery.apis-tpclp.goog")

		const rawYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    endpoint:
      admin_url: https://localhost:443
    credentials:
      file: "${env:TEST_LIVE_CREDS_FILE}"
      quota_project: "${env:TEST_LIVE_QUOTA_PROJECT}"
      universe_domain: "${env:TEST_LIVE_UNIVERSE_DOMAIN}"
      sts_audience: "${env:TEST_LIVE_STS_AUDIENCE}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		cfg := makeLiveCfg(t, rawYAML)
		_, meta, err := rewriteCollectorLoopbackConfig([]byte(rawYAML), cfg, "logs", ep)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
		}
		if meta.effectiveCredentials.File != credsFile {
			t.Fatalf("effectiveCredentials.File = %q, want %q", meta.effectiveCredentials.File, credsFile)
		}
		if meta.effectiveCredentials.QuotaProject != "quota-proj-expanded" {
			t.Fatalf("effectiveCredentials.QuotaProject = %q, want %q", meta.effectiveCredentials.QuotaProject, "quota-proj-expanded")
		}
		if meta.effectiveCredentials.UniverseDomain != "apis-tpclp.goog" {
			t.Fatalf("effectiveCredentials.UniverseDomain = %q, want %q", meta.effectiveCredentials.UniverseDomain, "apis-tpclp.goog")
		}
		if meta.effectiveCredentials.STSAudience != "https://bigquery.apis-tpclp.goog" {
			t.Fatalf("effectiveCredentials.STSAudience = %q, want %q", meta.effectiveCredentials.STSAudience, "https://bigquery.apis-tpclp.goog")
		}
		if pfErr := validateCollectorPreflightConfig(cfg, "logs"); pfErr != nil {
			t.Fatalf("validateCollectorPreflightConfig unexpected error: %v", pfErr)
		}
	})

	t.Run("JSONStringWithEnvPreservedNotObjectUnmarshaled", func(t *testing.T) {
		const inlineJSON = `{"type":"service_account","client_email":"a@b.iam.gserviceaccount.com"}`
		t.Setenv("TEST_LIVE_CREDS_JSON", inlineJSON)

		const rawYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    credentials:
      json: "${env:TEST_LIVE_CREDS_JSON}"
      quota_project: qp-json
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		cfg := makeLiveCfg(t, rawYAML)
		_, meta, err := rewriteCollectorLoopbackConfig([]byte(rawYAML), cfg, "logs", ep)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
		}
		if string(meta.effectiveCredentials.JSON) != os.Getenv("TEST_LIVE_CREDS_JSON") {
			t.Fatalf("effectiveCredentials.JSON = %q, want %q", string(meta.effectiveCredentials.JSON), inlineJSON)
		}
		if meta.effectiveCredentials.QuotaProject != "qp-json" {
			t.Fatalf("effectiveCredentials.QuotaProject = %q, want %q", meta.effectiveCredentials.QuotaProject, "qp-json")
		}
		if pfErr := validateCollectorPreflightConfig(cfg, "logs"); pfErr != nil {
			t.Fatalf("validateCollectorPreflightConfig unexpected error: %v", pfErr)
		}
	})

	t.Run("NumericAndScalarCredentialEnvStringsPreserved", func(t *testing.T) {
		credsFile := filepath.Join(t.TempDir(), "creds.json")
		if err := os.WriteFile(credsFile, []byte("{}"), 0o600); err != nil {
			t.Fatalf("write creds.json: %v", err)
		}
		t.Setenv("TEST_LIVE_NUM_QUOTA_PROJ", "123456")
		t.Setenv("TEST_LIVE_CREDS_FILE_NUM_ENV", credsFile)
		t.Setenv("TEST_LIVE_BOOL_QUOTA_FILE", "true")
		t.Setenv("TEST_LIVE_BOOL_SA", "false")
		t.Setenv("TEST_LIVE_NUM_DELEGATE", "7890")
		t.Setenv("TEST_LIVE_NUM_UNIVERSE", "42")
		t.Setenv("TEST_LIVE_NUM_STS_AUDIENCE", "998877")

		const rawYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    endpoint:
      admin_url: https://localhost:443
    credentials:
      file: "${env:TEST_LIVE_BOOL_QUOTA_FILE}"
      quota_project: "${env:TEST_LIVE_NUM_QUOTA_PROJ}"
      impersonate_service_account: "${env:TEST_LIVE_BOOL_SA}"
      impersonate_delegates:
        - "${env:TEST_LIVE_NUM_DELEGATE}"
      universe_domain: "${env:TEST_LIVE_NUM_UNIVERSE}"
      sts_audience: "${env:TEST_LIVE_NUM_STS_AUDIENCE}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		cfg := makeLiveCfg(t, rawYAML)
		_, meta, err := rewriteCollectorLoopbackConfig([]byte(rawYAML), cfg, "logs", ep)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(numeric quota_project env) unexpected error: %v", err)
		}
		if meta.effectiveCredentials.QuotaProject != "123456" {
			t.Fatalf("effectiveCredentials.QuotaProject = %q, want %q", meta.effectiveCredentials.QuotaProject, "123456")
		}
		if meta.effectiveCredentials.File != "true" {
			t.Fatalf("effectiveCredentials.File = %q, want %q", meta.effectiveCredentials.File, "true")
		}
		if meta.effectiveCredentials.ImpersonateServiceAccount != "false" {
			t.Fatalf("effectiveCredentials.ImpersonateServiceAccount = %q, want %q", meta.effectiveCredentials.ImpersonateServiceAccount, "false")
		}
		if meta.effectiveCredentials.UniverseDomain != "42" {
			t.Fatalf("effectiveCredentials.UniverseDomain = %q, want %q", meta.effectiveCredentials.UniverseDomain, "42")
		}
		if meta.effectiveCredentials.STSAudience != "998877" {
			t.Fatalf("effectiveCredentials.STSAudience = %q, want %q", meta.effectiveCredentials.STSAudience, "998877")
		}
		if len(meta.effectiveCredentials.ImpersonateDelegates) != 1 || meta.effectiveCredentials.ImpersonateDelegates[0] != "7890" {
			t.Fatalf("effectiveCredentials.ImpersonateDelegates = %v, want [7890]", meta.effectiveCredentials.ImpersonateDelegates)
		}

		// Also verify end-to-end validateCollectorPreflightConfig passes with numeric quota_project.
		const livePreflightYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    endpoint:
      admin_url: https://localhost:443
    credentials:
      file: "${env:TEST_LIVE_CREDS_FILE_NUM_ENV}"
      quota_project: "${env:TEST_LIVE_NUM_QUOTA_PROJ}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		liveCfg := makeLiveCfg(t, livePreflightYAML)
		if pfErr := validateCollectorPreflightConfig(liveCfg, "logs"); pfErr != nil {
			t.Fatalf("validateCollectorPreflightConfig(numeric quota_project) unexpected error: %v", pfErr)
		}

		// Verify standalone numeric/boolean env values on logs string fields stay strings in preflight.
		t.Setenv("TEST_LIVE_NUMERIC_TABLE", "20261120")
		t.Setenv("TEST_LIVE_NUMERIC_ATTR", "9001")
		const numericLogsYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    endpoint:
      admin_url: https://localhost:443
    credentials:
      file: "${env:TEST_LIVE_CREDS_FILE_NUM_ENV}"
    logs:
      table: "${env:TEST_LIVE_NUMERIC_TABLE}"
      log_name_attribute: "${env:TEST_LIVE_NUMERIC_ATTR}"
      labels:
        build: "${env:TEST_LIVE_NUMERIC_TABLE}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		numLogsCfg := makeLiveCfg(t, numericLogsYAML)
		metaLogs, numLogsErr := validateCollectorPreflightConfigWithMeta(numLogsCfg, "logs")
		if numLogsErr != nil {
			t.Fatalf("validateCollectorPreflightConfigWithMeta(numeric logs.table) unexpected error: %v", numLogsErr)
		}
		if metaLogs.effectiveTable != "20261120" || metaLogs.effectiveLogsLogNameAttr != "9001" {
			t.Fatalf("meta = (table=%q, log_name_attr=%q), want (20261120, 9001)", metaLogs.effectiveTable, metaLogs.effectiveLogsLogNameAttr)
		}
	})

	t.Run("GDCHAndSTSAudiencePreflightAndNonStringRejected", func(t *testing.T) {
		const gdchSecret = "GDCH_SECRET_KEY_MARKER_DO_NOT_LEAK"
		const gdchJSON = `{"type":"gdch_service_account","private_key":"` + gdchSecret + `"}`
		gdchFile := filepath.Join(t.TempDir(), "gdch-secret-file.json")
		if err := os.WriteFile(gdchFile, []byte(gdchJSON), 0o600); err != nil {
			t.Fatalf("write gdch file: %v", err)
		}
		t.Setenv("TEST_LIVE_GDCH_FILE", gdchFile)
		t.Setenv("TEST_LIVE_GDCH_JSON", gdchJSON)
		t.Setenv("TEST_LIVE_GDCH_AUD", "https://bigquery.gdch.example.invalid")

		for _, tc := range []struct {
			name     string
			credYAML string
		}{
			{
				name:     "file",
				credYAML: "      file: \"${env:TEST_LIVE_GDCH_FILE}\"",
			},
			{
				name:     "json",
				credYAML: "      json: \"${env:TEST_LIVE_GDCH_JSON}\"",
			},
		} {
			t.Run(tc.name+"_with_sts_audience", func(t *testing.T) {
				rawYAML := "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: live-proj\n    dataset: live_ds\n    location: US\n    credentials:\n" + tc.credYAML + "\n      sts_audience: \"${env:TEST_LIVE_GDCH_AUD}\"\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n"
				cfg := makeLiveCfg(t, rawYAML)
				meta, pfErr := validateCollectorPreflightConfigWithMeta(cfg, "logs")
				if pfErr != nil {
					t.Fatalf("validateCollectorPreflightConfigWithMeta unexpected error: %v", pfErr)
				}
				if meta.effectiveCredentials.STSAudience != "https://bigquery.gdch.example.invalid" {
					t.Fatalf("effectiveCredentials.STSAudience = %q, want %q", meta.effectiveCredentials.STSAudience, "https://bigquery.gdch.example.invalid")
				}
			})

			t.Run(tc.name+"_missing_sts_audience_fails_preflight", func(t *testing.T) {
				rawYAML := "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: live-proj\n    dataset: live_ds\n    location: US\n    credentials:\n" + tc.credYAML + "\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n"
				cfg := makeLiveCfg(t, rawYAML)
				pfErr := validateCollectorPreflightConfig(cfg, "logs")
				if pfErr == nil || !strings.Contains(pfErr.Error(), "credentials.sts_audience") {
					t.Fatalf("validateCollectorPreflightConfig error = %v, want error mentioning credentials.sts_audience", pfErr)
				}
				if strings.Contains(pfErr.Error(), gdchSecret) || strings.Contains(pfErr.Error(), gdchFile) {
					t.Fatalf("validateCollectorPreflightConfig leaked GDCH secret or file path: %v", pfErr)
				}
			})
		}

		const nonStringYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    credentials:
      sts_audience: 12345
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		badCfg := makeLiveCfg(t, nonStringYAML)
		if _, _, err := rewriteCollectorLoopbackConfig([]byte(nonStringYAML), badCfg, "logs", ep); err == nil || !strings.Contains(err.Error(), "credentials.sts_audience must be a string") {
			t.Fatalf("rewriteCollectorLoopbackConfig(non-string sts_audience) error = %v, want string type error", err)
		}
	})

	t.Run("ImpersonateServiceAccountAndDelegatesPreserved", func(t *testing.T) {
		const targetSA = "target-writer@live-proj.iam.gserviceaccount.com"
		const delegateSA = "hop-one@live-proj.iam.gserviceaccount.com"
		t.Setenv("TEST_LIVE_IMPERSONATE_SA", targetSA)
		t.Setenv("TEST_LIVE_IMPERSONATE_DELEGATE", delegateSA)

		const rawYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    credentials:
      impersonate_service_account: "${env:TEST_LIVE_IMPERSONATE_SA}"
      impersonate_delegates:
        - "${env:TEST_LIVE_IMPERSONATE_DELEGATE}"
      quota_project: qp-imp
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		cfg := makeLiveCfg(t, rawYAML)
		_, meta, err := rewriteCollectorLoopbackConfig([]byte(rawYAML), cfg, "logs", ep)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
		}
		if meta.effectiveCredentials.ImpersonateServiceAccount != targetSA {
			t.Fatalf("ImpersonateServiceAccount = %q, want %q", meta.effectiveCredentials.ImpersonateServiceAccount, targetSA)
		}
		if !slices.Equal(meta.effectiveCredentials.ImpersonateDelegates, []string{delegateSA}) {
			t.Fatalf("ImpersonateDelegates = %v, want [%q]", meta.effectiveCredentials.ImpersonateDelegates, delegateSA)
		}
		if meta.effectiveCredentials.QuotaProject != "qp-imp" {
			t.Fatalf("QuotaProject = %q, want %q", meta.effectiveCredentials.QuotaProject, "qp-imp")
		}
		if pfErr := validateCollectorPreflightConfig(cfg, "logs"); pfErr != nil {
			t.Fatalf("validateCollectorPreflightConfig unexpected error: %v", pfErr)
		}
	})

	t.Run("MutuallyExclusiveFileAndJSONFailsClosed", func(t *testing.T) {
		credsFile := filepath.Join(t.TempDir(), "creds.json")
		if err := os.WriteFile(credsFile, []byte("{}"), 0o600); err != nil {
			t.Fatalf("write creds.json: %v", err)
		}
		rawYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    credentials:
      file: %q
      json: '{"type":"service_account"}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, credsFile)
		cfg := makeLiveCfg(t, rawYAML)
		if pfErr := validateCollectorPreflightConfig(cfg, "logs"); pfErr == nil || !strings.Contains(pfErr.Error(), "credentials.file and credentials.json are mutually exclusive") {
			t.Fatalf("validateCollectorPreflightConfig err = %v, want mutually exclusive credentials error", pfErr)
		}
	})

	t.Run("DelegatesWithoutImpersonationFailsClosed", func(t *testing.T) {
		const rawYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    location: US
    credentials:
      impersonate_delegates:
        - hop@live-proj.iam.gserviceaccount.com
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		cfg := makeLiveCfg(t, rawYAML)
		if pfErr := validateCollectorPreflightConfig(cfg, "logs"); pfErr == nil || !strings.Contains(pfErr.Error(), "credentials.impersonate_delegates requires credentials.impersonate_service_account") {
			t.Fatalf("validateCollectorPreflightConfig err = %v, want delegates-without-impersonation error", pfErr)
		}
	})
}

func TestCollectorRejectsUndefinedReceiverExtensionAndProcessorIDs(t *testing.T) {
	tests := []struct {
		name        string
		yaml        string
		wantSubstrs []string
	}{
		{
			name: "undefined_processor_missing_section",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch/missing]
      exporters: [bigquery]
`,
			wantSubstrs: []string{"processors section is missing", "batch/missing"},
		},
		{
			name: "undefined_processor_existing_section",
			yaml: `
receivers:
  otlp: {}
processors:
  batch: {}
exporters:
  bigquery: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/missing]
      exporters: [bigquery]
`,
			wantSubstrs: []string{"undefined processor", "attributes/missing", "batch"},
		},
		{
			name: "undefined_extension_missing_section",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery: {}
service:
  extensions: [health_check/missing]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			wantSubstrs: []string{"extensions section is missing", "health_check/missing"},
		},
		{
			name: "undefined_extension_existing_section",
			yaml: `
extensions:
  health_check: {}
receivers:
  otlp: {}
exporters:
  bigquery: {}
service:
  extensions: [file_storage/missing]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			wantSubstrs: []string{"undefined extension", "file_storage/missing", "health_check"},
		},
		{
			name: "empty_receivers_on_active_pipeline",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery: {}
service:
  pipelines:
    logs:
      receivers: []
      exporters: [bigquery]
`,
			wantSubstrs: []string{"must configure at least 1 otlp receiver"},
		},
		{
			name: "undefined_receiver_missing_section",
			yaml: `
exporters:
  bigquery: {}
service:
  pipelines:
    logs:
      receivers: [otlp/missing]
      exporters: [bigquery]
`,
			wantSubstrs: []string{"receivers section is missing", "otlp/missing"},
		},
		{
			name: "undefined_receiver_existing_section",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery: {}
service:
  pipelines:
    logs:
      receivers: [otlp/missing]
      exporters: [bigquery]
`,
			wantSubstrs: []string{"undefined receiver", "otlp/missing", "otlp"},
		},
		{
			name: "positive_empty_yaml_bodies_succeed",
			yaml: `
extensions:
  health_check:
receivers:
  otlp:
processors:
  batch:
exporters:
  bigquery:
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`,
			wantSubstrs: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "preflight.yaml")
			if err := os.WriteFile(cfgPath, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg := RunnerConfig{
				Mode:               ModeCollector,
				CollectorAllowLive: false,
				CollectorBin:       os.Args[0],
				CollectorConfig:    cfgPath,
				Signals:            []string{"logs"},
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			gotErr := validateCollectorPreflightConfig(cfg, "logs")
			if len(tc.wantSubstrs) == 0 {
				if gotErr != nil {
					t.Fatalf("validateCollectorPreflightConfig unexpected error: %v", gotErr)
				}
				return
			}
			if gotErr == nil {
				t.Fatalf("validateCollectorPreflightConfig = nil, want error containing %v", tc.wantSubstrs)
			}
			for _, sub := range tc.wantSubstrs {
				if !strings.Contains(gotErr.Error(), sub) {
					t.Fatalf("validateCollectorPreflightConfig error = %q, missing substring %q", gotErr.Error(), sub)
				}
			}
		})
	}
}

type testLargeOTLPServer struct {
	plogotlp.UnimplementedGRPCServer
	gotRecords   atomic.Int64
	gotBodyBytes atomic.Int64
}

func (s *testLargeOTLPServer) Export(_ context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	rls := req.Logs().ResourceLogs()
	for i := 0; i < rls.Len(); i++ {
		sls := rls.At(i).ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			lrs := sls.At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				s.gotRecords.Add(1)
				s.gotBodyBytes.Add(int64(len(lrs.At(k).Body().AsString())))
			}
		}
	}
	return plogotlp.NewExportResponse(), nil
}

func TestCollectorOTLPClientNotCappedAt32MiB(t *testing.T) {
	t.Parallel()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := &testLargeOTLPServer{}
	grpcSrv := grpc.NewServer(grpc.MaxRecvMsgSize(64 * 1024 * 1024))
	plogotlp.RegisterGRPCServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	conn, err := dialCollectorOTLPClient(lis.Addr().String())
	if err != nil {
		t.Fatalf("dialCollectorOTLPClient: %v", err)
	}
	defer func() { _ = conn.Close() }()

	const bodyBytes = 34 * 1024 * 1024
	ld := plog.NewLogs()
	lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.Body().SetStr(strings.Repeat("x", bodyBytes))

	req := plogotlp.NewExportRequestFromLogs(ld)
	raw, err := req.MarshalProto()
	if err != nil {
		t.Fatalf("req.MarshalProto: %v", err)
	}
	if len(raw) <= 32*1024*1024 {
		t.Fatalf("marshaled OTLP request bytes = %d, want > 33554432", len(raw))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := plogotlp.NewGRPCClient(conn).Export(ctx, req); err != nil {
		t.Fatalf("Export(>32MiB OTLP payload) unexpected error: %v", err)
	}
	if got := srv.gotRecords.Load(); got != 1 {
		t.Fatalf("srv.gotRecords = %d, want 1", got)
	}
	if got := srv.gotBodyBytes.Load(); got != bodyBytes {
		t.Fatalf("srv.gotBodyBytes = %d, want %d", got, bodyBytes)
	}
}

func TestCollectorCredentialsValidationRedactsSecretsAndRecursiveEnv(t *testing.T) {
	t.Setenv("TEST_CRED_CYCLE_A", "${env:TEST_CRED_CYCLE_B}_SECRET_CYCLE_MARKER_995")
	t.Setenv("TEST_CRED_CYCLE_B", "${env:TEST_CRED_CYCLE_A}")
	t.Setenv("TEST_CRED_BAD_MAP", "{tok: SECRET_MAP_MARKER_997}")

	redactedCases := []struct {
		name             string
		credentialsBlock string
		secretMarkers    []string
		wantSubstrs      []string
	}{
		{
			name:             "scalar_credentials_value_redacted",
			credentialsBlock: `    credentials: "SECRET_SCALAR_CRED_MARKER_991"`,
			secretMarkers:    []string{"SECRET_SCALAR_CRED_MARKER_991"},
			wantSubstrs:      []string{"exporters.bigquery.credentials", "got string"},
		},
		{
			name: "nested_env_in_credentials_json_redacted",
			credentialsBlock: `    credentials:
      json: '{"private_key":"SECRET_JSON_KEY_MARKER_992","tok":"${env:A${env:B}}"}'`,
			secretMarkers: []string{"SECRET_JSON_KEY_MARKER_992"},
			wantSubstrs:   []string{"exporters.bigquery.credentials.json", "nested ${ reference"},
		},
		{
			name: "unclosed_env_with_json_brace_in_credentials_json_redacted",
			credentialsBlock: `    credentials:
      json: '{"private_key":"SECRET_UNCLOSED_KEY_MARKER_992B","tok":"${env:UNCLOSED"}'`,
			secretMarkers: []string{"SECRET_UNCLOSED_KEY_MARKER_992B", "UNCLOSED"},
			wantSubstrs:   []string{"exporters.bigquery.credentials.json", "invalid environment variable name"},
		},
		{
			name: "true_unclosed_env_in_credentials_redacted",
			credentialsBlock: `    credentials:
      json: "SECRET_UNCLOSED_RAW_MARKER_992C_${env:UNCLOSED_TOKEN"`,
			secretMarkers: []string{"SECRET_UNCLOSED_RAW_MARKER_992C", "UNCLOSED_TOKEN"},
			wantSubstrs:   []string{"exporters.bigquery.credentials.json", "unclosed ${...} reference"},
		},
		{
			name: "missing_env_scheme_default_in_credentials_redacted",
			credentialsBlock: `    credentials:
      file: "${FOO:-SECRET_DEFAULT_MARKER_993}"`,
			secretMarkers: []string{"SECRET_DEFAULT_MARKER_993"},
			wantSubstrs:   []string{"exporters.bigquery.credentials.file", "default syntax :- requires explicit env: scheme"},
		},
		{
			name: "unsupported_provider_in_credentials_redacted",
			credentialsBlock: `    credentials:
      quota_project: "${SECRET_SCHEME_MARKER_994:SECRET_REST_994}"`,
			secretMarkers: []string{"SECRET_SCHEME_MARKER_994", "SECRET_REST_994"},
			wantSubstrs:   []string{"exporters.bigquery.credentials.quota_project", "unsupported collector config provider"},
		},
		{
			name: "recursive_cycle_in_credentials_redacted",
			credentialsBlock: `    credentials:
      quota_project: "${env:TEST_CRED_CYCLE_A}"`,
			secretMarkers: []string{"SECRET_CYCLE_MARKER_995", "TEST_CRED_CYCLE_A", "TEST_CRED_CYCLE_B"},
			wantSubstrs:   []string{"exporters.bigquery.credentials.quota_project", "too many recursive expansions"},
		},
		{
			name: "non_string_yaml_decode_in_credentials_redacted",
			credentialsBlock: `    credentials:
      file:
        - "SECRET_SLICE_MARKER_996"`,
			secretMarkers: []string{"SECRET_SLICE_MARKER_996"},
			wantSubstrs:   []string{"exporters.bigquery.credentials.file", "must be a string"},
		},
		{
			name: "non_slice_yaml_decode_in_delegates_redacted",
			credentialsBlock: `    credentials:
      impersonate_delegates: "${env:TEST_CRED_BAD_MAP}"`,
			secretMarkers: []string{"SECRET_MAP_MARKER_997"},
			wantSubstrs:   []string{"exporters.bigquery.credentials.impersonate_delegates", "expected YAML sequence"},
		},
	}

	for _, tc := range redactedCases {
		t.Run(tc.name, func(t *testing.T) {
			yamlDoc := "receivers:\n  otlp:\n    protocols:\n      grpc:\n        endpoint: 127.0.0.1:4317\nexporters:\n  bigquery:\n    project: live-proj\n    dataset: live_ds\n" +
				tc.credentialsBlock + "\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n"
			cfgPath := filepath.Join(t.TempDir(), "cred-redact.yaml")
			if err := os.WriteFile(cfgPath, []byte(yamlDoc), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg := RunnerConfig{
				Mode:               ModeCollector,
				CollectorAllowLive: true,
				CollectorBin:       os.Args[0],
				CollectorConfig:    cfgPath,
				ProjectID:          "live-proj",
				DatasetID:          "live_ds",
				Signals:            []string{"logs"},
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			gotErr := validateCollectorPreflightConfig(cfg, "logs")
			if gotErr == nil {
				t.Fatalf("expected non-nil error for %s", tc.name)
			}
			msg := gotErr.Error()
			for _, secret := range tc.secretMarkers {
				if strings.Contains(msg, secret) {
					t.Fatalf("error leaked secret marker %q: %s", secret, msg)
				}
			}
			for _, want := range tc.wantSubstrs {
				if !strings.Contains(msg, want) {
					t.Fatalf("error %q missing expected diagnostic %q", msg, want)
				}
			}
		})
	}

	t.Run("RecursiveEnvExpansionAndDollarEscaping", func(t *testing.T) {
		envMap := map[string]string{
			"OUTER":   "${env:MID}",
			"MID":     "${env:LEAF}",
			"LEAF":    "otel_logs_chained",
			"CYCLE_A": "${env:CYCLE_B}",
			"CYCLE_B": "${env:CYCLE_A}",
			"ESC_VAL": "$$literal",
		}
		for i := range 18 {
			envMap[fmt.Sprintf("DEPTH_%d", i)] = fmt.Sprintf("${env:DEPTH_%d}", i+1)
		}
		envMap["DEPTH_18"] = "too_deep"
		lookup := func(k string) (string, bool) {
			v, ok := envMap[k]
			return v, ok
		}

		got, err := resolveCollectorEnvStringWithLookup("${env:OUTER}", lookup)
		if err != nil || got != "otel_logs_chained" {
			t.Fatalf("chained expansion = (%q, %v), want (\"otel_logs_chained\", nil)", got, err)
		}

		gotDefault, err := resolveCollectorEnvStringWithLookup("${env:UNSET_VAR:-fallback_$$_val}", lookup)
		if err != nil || gotDefault != "fallback_$_val" {
			t.Fatalf("default escaped = (%q, %v), want (\"fallback_$_val\", nil)", gotDefault, err)
		}

		// Direct cycle fails with "too many recursive expansions".
		if _, err := resolveCollectorEnvStringWithLookup("${env:CYCLE_A}", lookup); err == nil || !strings.Contains(err.Error(), "too many recursive expansions") {
			t.Fatalf("cycle error = %v, want 'too many recursive expansions'", err)
		}
		// Depth > 16 chain also fails with "too many recursive expansions".
		if _, err := resolveCollectorEnvStringWithLookup("${env:DEPTH_0}", lookup); err == nil || !strings.Contains(err.Error(), "too many recursive expansions") {
			t.Fatalf("deep chain error = %v, want 'too many recursive expansions'", err)
		}

		// Escaped $$ emits literal $ and is NOT re-expanded in a subsequent pass.
		gotEsc, err := resolveCollectorEnvStringWithLookup("$${env:LEAF}", lookup)
		if err != nil || gotEsc != "${env:LEAF}" {
			t.Fatalf("escaped $$ = (%q, %v), want (\"${env:LEAF}\", nil)", gotEsc, err)
		}
		gotEscConcat, err := resolveCollectorEnvStringWithLookup("${env:ESC_VAL}{env:LEAF}", lookup)
		if err != nil || gotEscConcat != "$literal{env:LEAF}" {
			t.Fatalf("escaped env concat = (%q, %v), want (\"$literal{env:LEAF}\", nil)", gotEscConcat, err)
		}

		// Bare ${VAR} and nested ${env:A:-${env:B}} fallbacks match Collector confmap rules in both helpers.
		for _, tc := range []struct {
			expr string
			want string
		}{
			{expr: "${LEAF}", want: "otel_logs_chained"},
			{expr: "${env:UNSET_A:-${env:LEAF}}", want: "otel_logs_chained"},
			{expr: "${env:UNSET_A:-${LEAF}}", want: "otel_logs_chained"},
			{expr: "${env:UNSET_A:-${env:UNSET_B:-nested_fallback}}", want: "nested_fallback"},
			{expr: "${env:LEAF:-${env:UNSET_B}}", want: "otel_logs_chained"},
		} {
			gotEnv, errEnv := resolveCollectorEnvStringWithLookup(tc.expr, lookup)
			if errEnv != nil || gotEnv != tc.want {
				t.Fatalf("resolveCollectorEnvStringWithLookup(%q) = (%q, %v), want (%q, nil)", tc.expr, gotEnv, errEnv, tc.want)
			}
			gotConf, okConf := resolveCollectorConfmapString(tc.expr, lookup)
			if !okConf || gotConf != tc.want {
				t.Fatalf("resolveCollectorConfmapString(%q) = (%q, %v), want (%q, true)", tc.expr, gotConf, okConf, tc.want)
			}
		}
		if _, err := resolveCollectorEnvStringWithLookup("${env:LEAF:-${file:/etc/passwd}}", lookup); err == nil || !strings.Contains(err.Error(), "unsupported collector config provider") {
			t.Fatalf("nested unsupported scheme in default error = %v, want unsupported collector config provider", err)
		}
		if _, err := resolveCollectorEnvStringWithLookup("${env:UNSET_A:-${env:UNCLOSED}", lookup); err == nil || !strings.Contains(err.Error(), "unclosed") {
			t.Fatalf("unclosed nested fallback error = %v, want unclosed error", err)
		}
	})

	t.Run("GDCHServiceAccountIdentityAndKeyFieldsRedacted", func(t *testing.T) {
		const (
			longName = "gdch-secret-sa-identity-998"
			longAud  = "https://bigquery.gdch-secret-aud-998.internal"
		)
		for _, nameCase := range []struct {
			label  string
			saName string
			stsAud string
		}{
			{label: "long_name", saName: longName, stsAud: longAud},
			{label: "short_name", saName: "sa1", stsAud: longAud},
			{label: "two_byte_name", saName: "sa", stsAud: longAud},
			{label: "one_byte_name", saName: "a", stsAud: longAud},
			{label: "short_audience", saName: longName, stsAud: "bq1"},
			{label: "two_byte_audience", saName: longName, stsAud: "bq"},
			{label: "one_byte_audience", saName: longName, stsAud: "q"},
		} {
			t.Run(nameCase.label, func(t *testing.T) {
				const (
					proj        = "gdch-proj-998"
					privKeyID   = "gdch-priv-key-id-998"
					privKeyBody = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGDCHSECRETKEY998\n-----END PRIVATE KEY-----\n"
					caPath      = "/etc/gdch/secret-ca-bundle-998.pem"
					tokenURI    = "https://sts.gdch-secret-998.internal/v1/token"
				)
				stsAud := nameCase.stsAud
				synthIdentity := fmt.Sprintf("system:serviceaccount:%s:%s", proj, nameCase.saName)
				rawMap := map[string]string{
					"type":           "gdch_service_account",
					"format_version": "1",
					"project":        proj,
					"name":           nameCase.saName,
					"private_key_id": privKeyID,
					"private_key":    privKeyBody,
					"ca_cert_path":   caPath,
					"token_uri":      tokenURI,
				}
				rawBytes, err := json.Marshal(rawMap)
				if err != nil {
					t.Fatalf("json.Marshal: %v", err)
				}
				gdchJSON := string(rawBytes)
				gdchFile := filepath.Join(t.TempDir(), "gdch-secret-file-998.json")
				if err := os.WriteFile(gdchFile, rawBytes, 0o600); err != nil {
					t.Fatalf("os.WriteFile: %v", err)
				}

				diagInput := strings.Join([]string{
					`exporter startup failed for type=gdch_service_account:`,
					`identity=` + synthIdentity + ` sa_name=` + nameCase.saName,
					`key_id=` + privKeyID + ` ca=` + caPath,
					`sts_endpoint=` + tokenURI + ` sts_audience=` + stsAud,
					`request={"name":"` + nameCase.saName + `","sts_audience":"` + stsAud + `"}`,
					`escaped="{\"name\":\"` + nameCase.saName + `\",\"sts_audience\":\"` + stsAud + `\"}"`,
					`context_words=visa1 abq1`,
					`pem=` + privKeyBody,
					`after_diagnostic_marker_ok`,
				}, "\n")

				// Every value must disappear wherever a diagnostic names it.
				forbidden := []string{
					synthIdentity,
					privKeyID,
					"GDCHSECRETKEY998",
					caPath,
					"secret-ca-bundle-998",
					tokenURI,
					"gdch-secret-998.internal",
					"gdch-secret-aud-998",
					"sa_name=" + nameCase.saName,
					`"name":"` + nameCase.saName + `"`,
					`\"name\":\"` + nameCase.saName + `\"`,
					"sts_audience=" + stsAud,
					`"sts_audience":"` + stsAud + `"`,
					`\"sts_audience\":\"` + stsAud + `\"`,
				}
				// Values of three or more bytes must not survive anywhere, except
				// inside unrelated words that merely contain them.
				var bare []string
				for _, v := range []string{nameCase.saName, stsAud} {
					if len(v) >= 3 {
						bare = append(bare, v)
					}
				}
				preserved := []string{"gdch_service_account", "after_diagnostic_marker_ok", "visa1", "abq1"}
				check := func(t *testing.T, mode, out string) {
					t.Helper()
					for _, sec := range forbidden {
						if strings.Contains(out, sec) {
							t.Fatalf("%s leaked %q:\n%s", mode, sec, out)
						}
					}
					rest := out
					for _, word := range preserved {
						if !strings.Contains(out, word) {
							t.Fatalf("%s over-redacted non-secret context %q:\n%s", mode, word, out)
						}
						rest = strings.ReplaceAll(rest, word, "")
					}
					for _, sec := range bare {
						if strings.Contains(rest, sec) {
							t.Fatalf("%s leaked %q:\n%s", mode, sec, out)
						}
					}
				}

				for _, src := range []struct {
					name  string
					creds bigqueryexporter.CredentialsConfig
				}{
					{
						name: "inline_json",
						creds: bigqueryexporter.CredentialsConfig{
							JSON:        configopaque.String(gdchJSON),
							STSAudience: stsAud,
						},
					},
					{
						name: "credentials_file",
						creds: bigqueryexporter.CredentialsConfig{
							File:        gdchFile,
							STSAudience: stsAud,
						},
					},
				} {
					t.Run(src.name, func(t *testing.T) {
						prepared := diagredact.CollectCollectorCredentialSecrets(src.creds)
						check(t, "direct sanitize", diagredact.SanitizeCollectorDiagnostics(diagInput, prepared, nil))

						var buf diagredact.BoundedDiagBuffer
						buf.SetCredentialRedactions(src.creds)
						for i := 0; i < len(diagInput); i += 13 {
							end := min(len(diagInput), i+13)
							_, _ = buf.Write([]byte(diagInput[i:end]))
						}
						check(t, "streamed diagredact.BoundedDiagBuffer", buf.String())
					})
				}
			})
		}
	})

	t.Run("ADCCredentialFilesInspectedWhateverTheirNameUpToOneMiB", func(t *testing.T) {
		const (
			tokenURI = "https://sts.adc-secret-777.internal/v1/token"
			caPath   = "/etc/gdch/adc-secret-ca-777.pem"
			keyID    = "adc-secret-key-id-777"
			saName   = "adc-secret-sa-777"
		)
		keyJSON, err := json.Marshal(map[string]string{
			"type":           "gdch_service_account",
			"format_version": "1",
			"project":        "adc-proj-777",
			"name":           saName,
			"private_key_id": keyID,
			"private_key":    "-----BEGIN PRIVATE KEY-----\nADCSECRETKEY777\n-----END PRIVATE KEY-----\n",
			"ca_cert_path":   caPath,
			"token_uri":      tokenURI,
		})
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		dir := t.TempDir()
		// writeKey stores the key, padded with trailing whitespace to size bytes.
		writeKey := func(t *testing.T, name string, size int) string {
			t.Helper()
			data := string(keyJSON)
			if pad := size - len(data); pad > 0 {
				data += strings.Repeat(" ", pad)
			}
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatalf("os.WriteFile: %v", err)
			}
			return path
		}
		diagInput := strings.Join([]string{
			`token exchange failed: Post "` + tokenURI + `": tls: failed to verify certificate`,
			`ca_cert_path=` + caPath + ` private_key_id=` + keyID + ` name=` + saName,
			`after_diagnostic_marker_ok`,
		}, "\n")
		forbidden := []string{tokenURI, "adc-secret-777", caPath, keyID, saName}
		check := func(t *testing.T, mode, out string) {
			t.Helper()
			for _, sec := range forbidden {
				if strings.Contains(out, sec) {
					t.Fatalf("%s leaked %q:\n%s", mode, sec, out)
				}
			}
			if !strings.Contains(out, "after_diagnostic_marker_ok") {
				t.Fatalf("%s over-redacted non-secret context:\n%s", mode, out)
			}
		}

		for _, tc := range []struct {
			name string
			file string
			size int
		}{
			{name: "secret_mounted_under_key_name", file: "credentials"},
			{name: "json_suffix", file: "adc.json"},
			{name: "half_MiB", file: "half-mib-adc", size: 512 * 1024},
			{name: "exactly_one_MiB", file: "one-mib-adc", size: 1 << 20},
		} {
			t.Run(tc.name, func(t *testing.T) {
				files := []string{writeKey(t, tc.file, tc.size)}
				prepared := diagredact.CollectCollectorCredentialSecretsWithFiles(bigqueryexporter.CredentialsConfig{}, files)
				check(t, "direct sanitize", diagredact.SanitizeCollectorDiagnostics(diagInput, prepared, nil))

				var buf diagredact.BoundedDiagBuffer
				buf.SetCredentialRedactionsWithFiles(bigqueryexporter.CredentialsConfig{}, files)
				for i := 0; i < len(diagInput); i += 13 {
					end := min(len(diagInput), i+13)
					_, _ = buf.Write([]byte(diagInput[i:end]))
				}
				check(t, "streamed diagredact.BoundedDiagBuffer", buf.String())
			})
		}

		t.Run("credentials_file_up_to_one_MiB", func(t *testing.T) {
			path := writeKey(t, "creds-file.json", 512*1024)
			prepared := diagredact.CollectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{File: path})
			check(t, "direct sanitize", diagredact.SanitizeCollectorDiagnostics(diagInput, prepared, nil))
		})

		t.Run("over_one_MiB_is_not_read", func(t *testing.T) {
			path := writeKey(t, "oversized-adc", 1<<20+1)
			prepared := diagredact.CollectCollectorCredentialSecretsWithFiles(bigqueryexporter.CredentialsConfig{}, []string{path})
			if !slices.Contains(prepared, path) {
				t.Fatalf("prepared secrets omit the oversized file path %q", path)
			}
			if slices.Contains(prepared, tokenURI) {
				t.Fatal("prepared secrets include token_uri from a file over 1 MiB")
			}
		})

		t.Run("fifo_does_not_block", func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("POSIX FIFOs are unsupported on Windows")
			}
			mkfifoBin, lookErr := exec.LookPath("mkfifo")
			if lookErr != nil {
				t.Skipf("mkfifo unavailable: %v", lookErr)
			}
			fifoPath := filepath.Join(t.TempDir(), "credentials")
			mkfifoCtx, mkfifoCancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer mkfifoCancel()
			if err := exec.CommandContext(mkfifoCtx, mkfifoBin, fifoPath).Run(); err != nil {
				t.Fatalf("mkfifo(%s): %v", fifoPath, err)
			}
			done := make(chan []string, 1)
			go func() {
				done <- diagredact.CollectCollectorCredentialSecretsWithFiles(bigqueryexporter.CredentialsConfig{}, []string{fifoPath})
			}()
			prepared := awaitTestbenchValue(t, done, 3*time.Second, "diagredact.CollectCollectorCredentialSecretsWithFiles on named pipe")
			if !slices.Contains(prepared, fifoPath) {
				t.Fatalf("prepared secrets omit the FIFO path %q", fifoPath)
			}
		})
	})
}

func TestCollectorStrictModeDropPlusReplayFailsLossless(t *testing.T) {
	prevDrain := collectorMinDrainTimeout
	collectorMinDrainTimeout = 250 * time.Millisecond
	defer func() { collectorMinDrainTimeout = prevDrain }()

	cfgPath := filepath.Join(t.TempDir(), "collector-b2.yaml")
	rawYAML := `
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
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "replay_one_with_drop")
	cfg := RunnerConfig{
		Mode:                 ModeCollector,
		CollectorBin:         bin,
		CollectorConfig:      cfgPath,
		Signals:              []string{"logs"},
		Workers:              1,
		BatchSize:            4,
		maxBatches:           1,
		Duration:             500 * time.Millisecond,
		CallTimeout:          250 * time.Millisecond,
		UpstreamInsertID:     true,
		AllowPartialFailures: false,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	report, runErr := Run(ctx, cfg)
	if runErr == nil {
		t.Fatal("Run(strict drop+replay with faultSim=false) = nil, want failure")
	}
	if report == nil || len(report.Results) != 1 {
		t.Fatalf("expected 1 cutoff SignalResult in report, got %+v", report)
	}
	res := report.Results[0]
	if !res.UniqueDeliveryVerified || res.DeliveredRows != 3 || res.Telemetry.ReplayedRows != 1 {
		t.Fatalf("verified=%v delivered=%d replayed=%d, want true/3/1",
			res.UniqueDeliveryVerified, res.DeliveredRows, res.Telemetry.ReplayedRows)
	}
}

func TestCollectorMultiSignalPrebuiltCrossJoinParity(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	cfgPath := filepath.Join(t.TempDir(), "collector-multisig.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 16
    timeout: 20ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
    metrics:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(false)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	const (
		workers    = 2
		batchSize  = 4
		maxBatches = 2
		wantSteady = batchSize * maxBatches
	)
	for _, sig := range []string{"traces", "logs", "metrics"} {
		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{sig},
			Workers:          workers,
			BatchSize:        batchSize,
			maxBatches:       maxBatches,
			Duration:         2 * time.Second,
			WarmupDuration:   80 * time.Millisecond,
			UniquePayloads:   false,
			UpstreamInsertID: true,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize(%s): %v", sig, err)
		}
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, sig, fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake(%s) hard=%v soft=%v", sig, hardErr, softErr)
		}
		if res.DeliveredRows != wantSteady || !res.UniqueDeliveryVerified {
			t.Fatalf("%s DeliveredRows=%d UniqueDeliveryVerified=%v, want %d/true",
				sig, res.DeliveredRows, res.UniqueDeliveryVerified, wantSteady)
		}
	}

	maxWarmupNano := DefaultBaseTime.Add(time.Minute).UnixNano()
	type joinKey struct {
		traceID     string
		spanID      string
		serviceName string
	}
	spans := make(map[joinKey]struct{}, wantSteady)
	for _, r := range fakeSrv.Rows("otel_spans") {
		if stNano, _ := r["start_time_unix_nano"].(int64); isWarmupEventTime(DefaultBaseTime, stNano) {
			if stNano >= maxWarmupNano {
				t.Fatalf("warmup span timestamp %d jumped outside phase-local window (>= %d)", stNano, maxWarmupNano)
			}
			continue
		}
		tid, _ := r["trace_id"].(string)
		sid, _ := r["span_id"].(string)
		svc, _ := r["service_name"].(string)
		spans[joinKey{traceID: tid, spanID: sid, serviceName: svc}] = struct{}{}
	}
	if len(spans) != wantSteady {
		t.Fatalf("distinct steady-state collector spans = %d, want %d", len(spans), wantSteady)
	}

	joinedLogs := 0
	for _, r := range fakeSrv.Rows("otel_logs") {
		if tNano, _ := r["time_unix_nano"].(int64); isWarmupEventTime(DefaultBaseTime, tNano) {
			if tNano >= maxWarmupNano {
				t.Fatalf("warmup log timestamp %d jumped outside phase-local window (>= %d)", tNano, maxWarmupNano)
			}
			continue
		}
		tid, _ := r["trace_id"].(string)
		sid, _ := r["span_id"].(string)
		svc, _ := r["service_name"].(string)
		if _, ok := spans[joinKey{traceID: tid, spanID: sid, serviceName: svc}]; !ok {
			t.Fatalf("collector log (%s, %s, %s) failed to join steady-state spans", tid, sid, svc)
		}
		joinedLogs++
	}
	if joinedLogs != wantSteady {
		t.Fatalf("joined collector logs = %d/%d, want 100%%", joinedLogs, wantSteady)
	}

	joinedExemplars := 0
	for _, r := range fakeSrv.Rows("otel_metrics") {
		if tNano, _ := r["time_unix_nano"].(int64); isWarmupEventTime(DefaultBaseTime, tNano) {
			if tNano >= maxWarmupNano {
				t.Fatalf("warmup metric timestamp %d jumped outside phase-local window (>= %d)", tNano, maxWarmupNano)
			}
			continue
		}
		svc, _ := r["service_name"].(string)
		exs, _ := r["exemplars"].([]map[string]any)
		if len(exs) != 1 {
			t.Fatalf("collector metric exemplars len = %d, want 1", len(exs))
		}
		tid, _ := exs[0]["trace_id"].(string)
		sid, _ := exs[0]["span_id"].(string)
		if _, ok := spans[joinKey{traceID: tid, spanID: sid, serviceName: svc}]; !ok {
			t.Fatalf("collector metric exemplar (%s, %s, %s) failed to join steady-state spans", tid, sid, svc)
		}
		joinedExemplars++
	}
	if joinedExemplars != wantSteady {
		t.Fatalf("joined collector metric exemplars = %d/%d, want 100%%", joinedExemplars, wantSteady)
	}
}

func TestCollectorPartialFailuresStillFailWhenThrottleNeverFired(t *testing.T) {
	prevDrain := collectorMinDrainTimeout
	collectorMinDrainTimeout = 250 * time.Millisecond
	defer func() { collectorMinDrainTimeout = prevDrain }()

	cfgPath := filepath.Join(t.TempDir(), "collector-b4.yaml")
	rawYAML := `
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
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "drain_stall")
	cfg := RunnerConfig{
		Mode:                  ModeCollector,
		CollectorBin:          bin,
		CollectorConfig:       cfgPath,
		Signals:               []string{"logs"},
		Workers:               1,
		BatchSize:             4,
		maxBatches:            1,
		Duration:              500 * time.Millisecond,
		CallTimeout:           250 * time.Millisecond,
		SimulateThrottleEvery: 100,
		AllowPartialFailures:  true,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	_, runErr := Run(ctx, cfg)
	if runErr == nil || !strings.Contains(runErr.Error(), "-simulate-throttle-every=100 never fired") {
		t.Fatalf("Run(AllowPartialFailures=true, 0 throttles) = %v, want '-simulate-throttle-every=100 never fired'", runErr)
	}
}

func TestCollectorCustomLoopbackEndpointWithoutAdminURLSkipsPublicREST(t *testing.T) {
	var restCalls atomic.Int64
	prevHook := newBigQueryClientHook
	newBigQueryClientHook = func(projectID string) error {
		restCalls.Add(1)
		return fmt.Errorf("unexpected public BigQuery REST client dial for project %q", projectID)
	}
	defer func() { newBigQueryClientHook = prevHook }()

	cfgPath := filepath.Join(t.TempDir(), "collector-custom-ep.yaml")
	rawYAML := `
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
    project: live-emulator-proj
    dataset: live_emulator_ds
    location: US
    endpoint:
      url: 127.0.0.1:44321
      insecure: true
      without_authentication: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "live_ok")
	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		CollectorBin:       bin,
		CollectorConfig:    cfgPath,
		ProjectID:          "live-emulator-proj",
		DatasetID:          "live_emulator_ds",
		Location:           "US",
		Signals:            []string{"logs"},
		Workers:            1,
		BatchSize:          4,
		maxBatches:         1,
		Duration:           400 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	report, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("Run(custom loopback endpoint without admin_url) unexpected error: %v", err)
	}
	if got := restCalls.Load(); got != 0 {
		t.Fatalf("public REST client calls = %d, want 0", got)
	}
	if len(report.Results) != 1 || report.Results[0].ByteLayers == nil || !strings.Contains(report.Results[0].ByteLayers.BQStorageQueryNote, "without endpoint.admin_url") {
		t.Fatalf("expected BQStorageQueryNote explaining skipped lookup, got %+v", report.Results)
	}

	// EphemeralDataset=true with without_authentication=true fails closed upfront before dialing REST.
	ephNoAuthCfg := cfg
	ephNoAuthCfg.DatasetID = ""
	ephNoAuthCfg.EphemeralDataset = true
	if _, ephErr := Run(ctx, ephNoAuthCfg); ephErr == nil {
		t.Fatal("Run(EphemeralDataset with without_authentication=true) = nil, want error")
	}
	if got := restCalls.Load(); got != 0 {
		t.Fatalf("public REST client calls after no-auth ephemeral rejection = %d, want 0", got)
	}

	// EphemeralDataset=true with custom writer endpoint.url (without_authentication=false) and empty
	// endpoint.admin_url must fail closed requiring endpoint.admin_url before dialing public REST.
	customAuthYAML := strings.ReplaceAll(rawYAML, "without_authentication: true", "without_authentication: false")
	customAuthPath := filepath.Join(t.TempDir(), "collector-custom-ep-auth.yaml")
	if err := os.WriteFile(customAuthPath, []byte(customAuthYAML), 0o600); err != nil {
		t.Fatalf("write auth config: %v", err)
	}
	ephCustomURLCfg := cfg
	ephCustomURLCfg.CollectorConfig = customAuthPath
	ephCustomURLCfg.DatasetID = ""
	ephCustomURLCfg.EphemeralDataset = true
	if _, ephErr := Run(ctx, ephCustomURLCfg); ephErr == nil || !strings.Contains(ephErr.Error(), "endpoint.admin_url") {
		t.Fatalf("Run(EphemeralDataset with custom endpoint.url and empty admin_url) = %v, want error requiring endpoint.admin_url", ephErr)
	}
	if got := restCalls.Load(); got != 0 {
		t.Fatalf("public REST client calls after custom-url ephemeral rejection = %d, want 0", got)
	}
}

func TestCollectorLiveMissingAppendBytesReportsUnavailable(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "collector-missing-bytes.yaml")
	rawYAML := `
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
    project: live-emulator-proj
    dataset: live_emulator_ds
    location: US
    endpoint:
      url: 127.0.0.1:44321
      insecure: true
      without_authentication: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "live_missing_append_bytes")
	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		CollectorBin:       bin,
		CollectorConfig:    cfgPath,
		ProjectID:          "live-emulator-proj",
		DatasetID:          "live_emulator_ds",
		Location:           "US",
		Signals:            []string{"logs"},
		Workers:            1,
		BatchSize:          4,
		maxBatches:         1,
		Duration:           400 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	report, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("Run(live_missing_append_bytes) unexpected error: %v", err)
	}
	if len(report.Results) != 1 {
		t.Fatalf("len(report.Results) = %d, want 1", len(report.Results))
	}
	res := report.Results[0]
	if !res.BytesPerRowUnavailable || res.BytesPerRow != 0 || res.AttemptedBytesPerAckedRow != 0 || res.WireMBPerSec != 0 {
		t.Fatalf("expected BytesPerRowUnavailable=true and zero byte rates, got unavail=%v bpr=%v attemptedBpr=%v wire=%v",
			res.BytesPerRowUnavailable, res.BytesPerRow, res.AttemptedBytesPerAckedRow, res.WireMBPerSec)
	}
	md := FormatMarkdown(report)
	if strings.Count(md, "| unavailable | unavailable |") < 1 {
		t.Fatalf("FormatMarkdown did not render unavailable for Encoded-Row MiB/s and Bytes/Row:\n%s", md)
	}
}

func TestCollectorUniquePayloadsWarmupDisjointFromSteadyStateAndZeroTier2Hashes(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	cfgPath := filepath.Join(t.TempDir(), "collector-tier1-unique-warmup.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 16
    timeout: 20ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
    metrics:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	maxWarmupNano := DefaultBaseTime.Add(time.Minute).UnixNano()

	type sigSpec struct {
		name             string
		signal           string
		table            string
		profile          string
		upstreamInsertID bool
	}
	for _, sp := range []sigSpec{
		{name: "traces", signal: "traces", table: "otel_spans"},
		{name: "logs", signal: "logs", table: "otel_logs"},
		{name: "logs_tracestep_upstream_id", signal: "logs", table: "otel_logs", profile: WorkloadProfileGenAIMixed, upstreamInsertID: true},
		{name: "logs_access_upstream_id", signal: "logs", table: "otel_logs", profile: WorkloadProfileAccessLogs, upstreamInsertID: true},
		{name: "metrics", signal: "metrics", table: "otel_metrics"},
	} {
		t.Run(sp.name, func(t *testing.T) {
			fakeSrv := bqfake.NewServer(t)
			fakeSrv.SetDiscardRows(false)

			const (
				batchSize  = 4
				maxBatches = 2
				wantSteady = batchSize * maxBatches
			)
			cfg := RunnerConfig{
				Mode:             ModeCollector,
				CollectorBin:     collectorBin,
				CollectorConfig:  cfgPath,
				Signals:          []string{sp.signal},
				WorkloadProfile:  sp.profile,
				Workers:          2,
				BatchSize:        batchSize,
				maxBatches:       maxBatches,
				Duration:         2 * time.Second,
				WarmupDuration:   80 * time.Millisecond,
				UniquePayloads:   true,
				UpstreamInsertID: sp.upstreamInsertID,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize(%s): %v", sp.signal, err)
			}

			res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, sp.signal, fakeSrv)
			if hardErr != nil || softErr != nil {
				t.Fatalf("runCollectorSingleSignalWithFake(%s) hard=%v soft=%v", sp.signal, hardErr, softErr)
			}
			if !res.UniqueDeliveryVerified || res.DeliveredRows != wantSteady {
				t.Fatalf("%s UniqueDeliveryVerified=%v DeliveredRows=%d, want true/%d",
					sp.signal, res.UniqueDeliveryVerified, res.DeliveredRows, wantSteady)
			}

			tier1Chunks, tier2Hashes := fakeSrv.UniqueAckedTierCountsForTable(sp.table)
			if tier1Chunks < 1 || tier2Hashes != 0 {
				t.Fatalf("%s Tier counts = (tier1Chunks=%d, tier2Hashes=%d), want (>0, 0)",
					sp.signal, tier1Chunks, tier2Hashes)
			}

			var warmupCount, steadyCount int
			for _, r := range fakeSrv.Rows(sp.table) {
				var tsNano int64
				if sp.signal == "traces" {
					tsNano, _ = r["start_time_unix_nano"].(int64)
				} else {
					tsNano, _ = r["time_unix_nano"].(int64)
				}
				if isWarmupEventTime(DefaultBaseTime, tsNano) {
					if tsNano >= maxWarmupNano {
						t.Fatalf("%s warmup row timestamp %d jumped outside phase-local window (>= %d)", sp.signal, tsNano, maxWarmupNano)
					}
					warmupCount++
				} else {
					steadyCount++
				}
			}
			if warmupCount == 0 {
				t.Fatalf("%s expected warmup rows with phase-local +%dus substep, got 0", sp.signal, warmupTimeSubstepNano/1000)
			}
			if steadyCount != wantSteady {
				t.Fatalf("%s steady rows = %d, want %d (warmup collided with steady range)",
					sp.signal, steadyCount, wantSteady)
			}
		})
	}
}

func TestCollectorWarmupRejectsExtraDistinctRow(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "collector-warmup-extra.yaml")
	rawYAML := `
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
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "extra_distinct_row")
	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	cfg := RunnerConfig{
		Mode:                 ModeCollector,
		CollectorBin:         bin,
		CollectorConfig:      cfgPath,
		Signals:              []string{"logs"},
		Workers:              1,
		BatchSize:            4,
		WarmupDuration:       250 * time.Millisecond,
		Duration:             200 * time.Millisecond,
		AllowPartialFailures: false,
	}
	if normErr := cfg.Normalize(); normErr != nil {
		t.Fatalf("Normalize: %v", normErr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr == nil || !strings.Contains(hardErr.Error(), "collector warmup failed gate") {
		t.Fatalf("runCollectorSingleSignalWithFake(extra_distinct_row in warmup) hardErr = %v, want collector warmup failed gate error", hardErr)
	}
}

func TestCollectorStrictDrainTimeoutAndMissedThrottlePreservesCutoffReport(t *testing.T) {
	prevMin := collectorMinDrainTimeout
	collectorMinDrainTimeout = 200 * time.Millisecond
	t.Cleanup(func() { collectorMinDrainTimeout = prevMin })

	cfgPath := filepath.Join(t.TempDir(), "collector-cutoff-throttle.yaml")
	rawYAML := `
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
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "drain_stall")
	cfg := RunnerConfig{
		Mode:                  ModeCollector,
		CollectorBin:          bin,
		CollectorConfig:       cfgPath,
		Signals:               []string{"logs"},
		Workers:               1,
		BatchSize:             4,
		maxBatches:            1,
		Duration:              500 * time.Millisecond,
		CallTimeout:           250 * time.Millisecond,
		SimulateThrottleEvery: 100,
		AllowPartialFailures:  false,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	report, runErr := Run(ctx, cfg)
	if runErr == nil {
		t.Fatal("Run(drain_stall + missed throttle) unexpected nil error")
	}
	errMsg := runErr.Error()
	if !strings.Contains(errMsg, "timed out") {
		t.Fatalf("Run error = %v, want drain timeout cause preserved", runErr)
	}
	if !strings.Contains(errMsg, "-simulate-throttle-every=100 never fired") {
		t.Fatalf("Run error = %v, want missed-throttle cause preserved", runErr)
	}
	if report == nil || len(report.Results) != 1 {
		t.Fatalf("expected cutoff report with 1 SignalResult, got report=%+v", report)
	}
	res := report.Results[0]
	if !res.IncompleteDrain {
		t.Fatalf("expected cutoff res.IncompleteDrain=true, got false (%+v)", res)
	}
	if res.DeliveredRows <= 0 {
		t.Fatalf("expected partial DeliveredRows > 0 in cutoff result, got %d", res.DeliveredRows)
	}
}

func TestCollectorRewritePreservesEscapedHealthCheckPathAndRealBinaryStarts(t *testing.T) {
	t.Parallel()
	const rawYAML = `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    path: /health/$$$$/ready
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
      exporters: [bigquery]
`
	cfg := RunnerConfig{
		Mode:      ModeCollector,
		ProjectID: "bench-project",
		DatasetID: "otel_bench",
		Location:  "US",
	}
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		healthAddr:  "127.0.0.1:13139",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
	}
	rewritten, meta, err := rewriteCollectorLoopbackConfig([]byte(rawYAML), cfg, "logs", ep)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
	}
	if meta.healthCheckPath != "/health/$$/ready" {
		t.Fatalf("meta.healthCheckPath = %q, want %q", meta.healthCheckPath, "/health/$$/ready")
	}
	var doc map[string]any
	if err := yaml.Unmarshal(rewritten, &doc); err != nil {
		t.Fatalf("yaml.Unmarshal(rewritten): %v", err)
	}
	exts, _ := doc["extensions"].(map[string]any)
	hc, _ := exts["health_check"].(map[string]any)
	if gotPath, _ := hc["path"].(string); gotPath != "/health/$$$$/ready" {
		t.Fatalf("rewritten extensions.health_check.path = %q, want unexpanded %q so child Collector expands $$ once", gotPath, "/health/$$$$/ready")
	}

	collectorBin := findCollectorDistBinary(t)
	cfgPath := filepath.Join(t.TempDir(), "collector-escaped-health.yaml")
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	runCfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    collectorBin,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       4,
		maxBatches:      1,
		Duration:        2 * time.Second,
	}
	if err := runCfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	fakeSrv := bqfake.NewServer(t)
	res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, runCfg, "logs", fakeSrv)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake(escaped health_check) hard=%v soft=%v", hardErr, softErr)
	}
	if res.DeliveredRows != 4 {
		t.Fatalf("DeliveredRows = %d, want 4", res.DeliveredRows)
	}
}

func TestCollectorPacedTracesPreserveParentLinksAndBatchSizeOneCoversAllFrameworks(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)

	cfgPath := filepath.Join(t.TempDir(), "collector-traces.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 16
    timeout: 20ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	assertTraceGraph := func(t *testing.T, rows []map[string]any, wantCount int, wantFrameworks int) {
		t.Helper()
		if len(rows) != wantCount {
			t.Fatalf("len(otel_spans) = %d, want %d", len(rows), wantCount)
		}
		services := make(map[string]struct{})
		spansByTrace := make(map[string]map[string]struct{})
		type spanRef struct {
			traceID string
			spanID  string
			parent  string
		}
		var refs []spanRef
		for _, r := range rows {
			svc, _ := r["service_name"].(string)
			services[svc] = struct{}{}
			tid, _ := r["trace_id"].(string)
			sid, _ := r["span_id"].(string)
			pid, _ := r["parent_span_id"].(string)
			if spansByTrace[tid] == nil {
				spansByTrace[tid] = make(map[string]struct{})
			}
			spansByTrace[tid][sid] = struct{}{}
			refs = append(refs, spanRef{traceID: tid, spanID: sid, parent: pid})
		}
		if wantFrameworks > 0 && len(services) != wantFrameworks {
			t.Fatalf("distinct frameworks = %d (%v), want %d", len(services), services, wantFrameworks)
		}
		var missingParents int
		for _, ref := range refs {
			if ref.parent == "" {
				continue
			}
			if _, ok := spansByTrace[ref.traceID][ref.parent]; !ok {
				missingParents++
			}
		}
		if missingParents > 0 {
			t.Fatalf("found %d spans pointing to absent parent_span_id across %d traces", missingParents, len(spansByTrace))
		}
	}

	t.Run("PacedTracesSingleWorkerBatchFourRateFour", func(t *testing.T) {
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    collectorBin,
			CollectorConfig: cfgPath,
			Signals:         []string{"traces"},
			Workers:         1,
			BatchSize:       4,
			TargetRate:      4,
			Duration:        1 * time.Second,
			WarmupDuration:  250 * time.Millisecond,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "traces", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake(paced traces) hard=%v soft=%v", hardErr, softErr)
		}
		if res.DeliveredRows != 4 || res.RecordsSubmitted != 4 {
			t.Fatalf("DeliveredRows=%d RecordsSubmitted=%d, want 4/4", res.DeliveredRows, res.RecordsSubmitted)
		}
		maxWarmupNano := DefaultBaseTime.Add(time.Minute).UnixNano()
		var warmupRows, steadyRows []map[string]any
		for _, r := range fakeSrv.Rows("otel_spans") {
			tsNano, _ := r["start_time_unix_nano"].(int64)
			if isWarmupEventTime(DefaultBaseTime, tsNano) {
				if tsNano >= maxWarmupNano {
					t.Fatalf("warmup span timestamp %d jumped outside phase-local window (>= %d)", tsNano, maxWarmupNano)
				}
				warmupRows = append(warmupRows, r)
			} else {
				steadyRows = append(steadyRows, r)
			}
		}
		if len(warmupRows) == 0 {
			t.Fatalf("expected phase-local warmup spans when WarmupDuration=250ms, got 0 (steady=%d)", len(steadyRows))
		}
		assertTraceGraph(t, steadyRows, 4, 0)
		_, tier2Hashes := fakeSrv.UniqueAckedTierCountsForTable("otel_spans")
		if tier2Hashes != 0 {
			t.Fatalf("Tier 2 hash count = %d, want 0", tier2Hashes)
		}
	})

	t.Run("PacedTracesShortFinalDispatchContinuesPreviousTrace", func(t *testing.T) {
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		// TargetRate=24 with BatchSize=6 keeps pacedBatchCap=6 so prebuilt mode runs;
		// Duration=334ms yields totalBudget=8 -> dispatches 6 then short final 2.
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    collectorBin,
			CollectorConfig: cfgPath,
			Signals:         []string{"traces"},
			Workers:         1,
			BatchSize:       6,
			TargetRate:      24,
			Duration:        334 * time.Millisecond,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "traces", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake(paced short final) hard=%v soft=%v", hardErr, softErr)
		}
		if res.DeliveredRows != 8 || res.RecordsSubmitted != 8 {
			t.Fatalf("DeliveredRows=%d RecordsSubmitted=%d, want 8/8", res.DeliveredRows, res.RecordsSubmitted)
		}
		rows := fakeSrv.Rows("otel_spans")
		assertTraceGraph(t, rows, 8, 0)

		traceSizes := make(map[string]int)
		for _, r := range rows {
			tid, _ := r["trace_id"].(string)
			traceSizes[tid]++
		}
		if len(traceSizes) != 2 {
			t.Fatalf("trace count = %d (%v), want 2 traces of size 4 each (short final dispatch must continue tree 1, not start trace 3)", len(traceSizes), traceSizes)
		}
		for tid, sz := range traceSizes {
			if sz != 4 {
				t.Fatalf("trace %s span count = %d (%v), want 4", tid, sz, traceSizes)
			}
		}
	})

	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("BatchSizeOneWorkers=%dCoversAllFrameworks", workers), func(t *testing.T) {
			fakeSrv := bqfake.NewServer(t)
			fakeSrv.SetDiscardRows(false)

			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    collectorBin,
				CollectorConfig: cfgPath,
				Signals:         []string{"traces"},
				Workers:         workers,
				BatchSize:       1,
				maxBatches:      28,
				Duration:        5 * time.Second,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "traces", fakeSrv)
			if hardErr != nil || softErr != nil {
				t.Fatalf("runCollectorSingleSignalWithFake(workers=%d) hard=%v soft=%v", workers, hardErr, softErr)
			}
			if res.DeliveredRows != 28 {
				t.Fatalf("DeliveredRows = %d, want 28", res.DeliveredRows)
			}
			assertTraceGraph(t, fakeSrv.Rows("otel_spans"), 28, len(DefaultFrameworks()))
		})
	}

	t.Run("PacedMultiWorkerPausedFirstReservationPreservesOrdinalAndParentLinks", func(t *testing.T) {
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()

		var firstReserved atomic.Bool
		secondReached := make(chan struct{})
		releaseSecond := sync.OnceFunc(func() { close(secondReached) })
		defer releaseSecond()

		// Workers=2, TargetRate=20, BatchSize=5, Duration=400ms reserves totalBudget=8:
		// reservation 0 has batchRows=5 (slot 0 spans 0..4), reservation 1 has batchRows=3
		// (slot 1 spans 5..9 sliced to 5..7). Pausing reservation 0 after pacer lock release
		// must keep ordinal 0 paired with batchRows=5 so span 5's parent span 4 is not dropped.
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    collectorBin,
			CollectorConfig: cfgPath,
			Signals:         []string{"traces"},
			Workers:         2,
			BatchSize:       5,
			TargetRate:      20,
			Duration:        400 * time.Millisecond,
			workerHook: func(_, _ int) {
				if firstReserved.CompareAndSwap(false, true) {
					waitTimer := time.NewTimer(5 * time.Second)
					defer waitTimer.Stop()
					select {
					case <-secondReached:
					case <-ctx.Done():
						return
					case <-waitTimer.C:
					}
					pauseTimer := time.NewTimer(25 * time.Millisecond)
					defer pauseTimer.Stop()
					select {
					case <-pauseTimer.C:
					case <-ctx.Done():
					}
					return
				}
				releaseSecond()
			},
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "traces", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake(paused reservation) hard=%v soft=%v", hardErr, softErr)
		}
		if res.DeliveredRows != 8 || res.RecordsSubmitted != 8 {
			t.Fatalf("DeliveredRows=%d RecordsSubmitted=%d, want 8/8", res.DeliveredRows, res.RecordsSubmitted)
		}
		rows := fakeSrv.Rows("otel_spans")
		assertTraceGraph(t, rows, 8, 0)
		traceSizes := make(map[string]int)
		for _, r := range rows {
			tid, _ := r["trace_id"].(string)
			traceSizes[tid]++
		}
		if len(traceSizes) != 2 {
			t.Fatalf("trace count = %d (%v), want 2 complete traces", len(traceSizes), traceSizes)
		}
		for tid, sz := range traceSizes {
			if sz != 4 {
				t.Fatalf("trace %s span count = %d (%v), want 4", tid, sz, traceSizes)
			}
		}
	})
}

func TestCollectorIntegrationAttributesProcessorEdgeInsertIDDoesNotCollapse(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	cfgPath := filepath.Join(t.TempDir(), "collector-attributes-edge-id.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  attributes/edge_insert_id:
    actions:
      - key: logging.googleapis.com/insertId
        value: edge-0000000000000001
        action: upsert
  batch:
    send_batch_size: 4
    timeout: 20ms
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
      processors: [attributes/edge_insert_id, batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(false)

	cfg := RunnerConfig{
		Mode:             ModeCollector,
		CollectorBin:     collectorBin,
		CollectorConfig:  cfgPath,
		Signals:          []string{"logs"},
		WorkloadProfile:  WorkloadProfileAccessLogs,
		Workers:          1,
		BatchSize:        4,
		maxBatches:       1,
		Duration:         5 * time.Second,
		UpstreamInsertID: false,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
	}
	if res.DeliveredRows != 4 || res.RecordsSubmitted != 4 || res.Telemetry.ReplayedRows != 0 {
		t.Fatalf("delivered=%d submitted=%d replayed=%d, want 4/4/0 (processor-overwritten edge- insertId must not collapse distinct logs)",
			res.DeliveredRows, res.RecordsSubmitted, res.Telemetry.ReplayedRows)
	}
	if res.UniqueDeliveryVerified {
		t.Fatal("expected UniqueDeliveryVerified=false when identity-altering processor skips upstream SubmittedKeySet reconciliation")
	}
	if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
		t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
	}
}

func TestCollectorBuildWorkerBatchesAndPacedSliceContinuity(t *testing.T) {
	t.Parallel()
	cfg := RunnerConfig{
		Mode:      ModeCollector,
		Signals:   []string{"traces"},
		Workers:   2,
		BatchSize: 6,
	}
	t.Run("OwnWorkerZeroMovesSeedsWithoutCloningAndPreservesWorkerIndependence", func(t *testing.T) {
		logCfg := cfg
		logCfg.Signals = []string{"logs"}
		mkLog, err := newCollectorBatchBuilder(logCfg, "logs")
		if err != nil {
			t.Fatalf("newCollectorBatchBuilder(logs): %v", err)
		}
		seed1, err := mkLog(4)
		if err != nil {
			t.Fatalf("mkLog: %v", err)
		}
		origLog := seed1.logsReq.Logs()
		seeds1 := []collectorPreparedBatch{seed1}
		wb1 := buildCollectorWorkerBatchesFromPrebuilt(1, seeds1, true)
		if len(wb1) != 1 || len(wb1[0]) != 1 {
			t.Fatalf("wb1 dims = (%d), want (1x1)", len(wb1))
		}
		if seeds1[0].recordCount != 0 || seeds1[0].logsReq != (plogotlp.ExportRequest{}) {
			t.Fatalf("expected owned seeds1[0] to be cleared after handoff, got %+v", seeds1[0])
		}
		// Mutating worker 0's record updates origLog in-place (confirming zero extra clone allocation).
		wb1[0][0].batch.logsReq.Logs().ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().SetStr("shared-owner-sentinel")
		if got := origLog.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().AsString(); got != "shared-owner-sentinel" {
			t.Fatalf("expected worker 0 to take direct ownership of seed batch without cloning, orig body=%q", got)
		}

		seed2A, _ := mkLog(4)
		seed2B, _ := mkLog(4)
		orig2A := seed2A.logsReq.Logs()
		seeds2 := []collectorPreparedBatch{seed2A, seed2B}
		wb2 := buildCollectorWorkerBatchesFromPrebuilt(2, seeds2, true)
		if len(wb2) != 2 || len(wb2[0]) != 2 || len(wb2[1]) != 2 {
			t.Fatalf("wb2 dims unexpected: %d workers", len(wb2))
		}
		wb2[1][0].batch.logsReq.Logs().ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().SetStr("worker1-clone-only")
		if got := orig2A.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().AsString(); got == "worker1-clone-only" {
			t.Fatal("worker 1 clone aliased worker 0 owned storage")
		}

		seed3, _ := mkLog(4)
		origBody3 := seed3.logsReq.Logs().ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().AsString()
		seeds3 := []collectorPreparedBatch{seed3}
		wb3 := buildCollectorWorkerBatchesFromPrebuilt(2, seeds3, false)
		wb3[0][0].batch.logsReq.Logs().ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().SetStr("caller-isolated")
		if got := seed3.logsReq.Logs().ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().AsString(); got != origBody3 {
			t.Fatalf("ownWorkerZero=false mutated caller seed: got %q, want %q", got, origBody3)
		}
	})

	t.Run("SliceCollectorPreparedBatchPreservesTraceTreeAndCountsAcrossSignals", func(t *testing.T) {
		for _, sig := range []string{"traces", "logs", "metrics"} {
			mk, err := newCollectorBatchBuilder(cfg, sig)
			if err != nil {
				t.Fatalf("newCollectorBatchBuilder(%s): %v", sig, err)
			}
			b0, err := mk(6)
			if err != nil {
				t.Fatalf("mk[0](%s): %v", sig, err)
			}
			b1, err := mk(6)
			if err != nil {
				t.Fatalf("mk[1](%s): %v", sig, err)
			}
			sliced, err := sliceCollectorPreparedBatch(b1, sig, 2)
			if err != nil {
				t.Fatalf("sliceCollectorPreparedBatch(%s, 2): %v", sig, err)
			}
			if sliced.recordCount != 2 || sliced.otlpBytes <= 0 || sliced.sourceBytes <= 0 {
				t.Fatalf("%s sliced counts unexpected: %+v", sig, sliced)
			}
			if b1.recordCount != 6 {
				t.Fatalf("%s source batch mutated to recordCount=%d, want 6", sig, b1.recordCount)
			}
			if sig == "traces" {
				// b0 has spans 0..5 (tree 0 full + tree 1 root/child); sliced b1 takes spans 6..7 (tree 1 steps 2..3).
				// Combined trace sizes must be 4, 4 with zero orphan parent links.
				if sliced.tracesReq.Traces().SpanCount() != 2 {
					t.Fatalf("sliced SpanCount = %d, want 2", sliced.tracesReq.Traces().SpanCount())
				}
				counts := make(map[string]int)
				byID := make(map[string]bool)
				var parents []string
				collectSpans := func(td ptrace.Traces) {
					for i := 0; i < td.ResourceSpans().Len(); i++ {
						ss := td.ResourceSpans().At(i).ScopeSpans()
						for j := 0; j < ss.Len(); j++ {
							sp := ss.At(j).Spans()
							for k := 0; k < sp.Len(); k++ {
								s := sp.At(k)
								counts[s.TraceID().String()]++
								byID[s.TraceID().String()+"/"+s.SpanID().String()] = true
								if !s.ParentSpanID().IsEmpty() {
									parents = append(parents, s.TraceID().String()+"/"+s.ParentSpanID().String())
								}
							}
						}
					}
				}
				collectSpans(b0.tracesReq.Traces())
				collectSpans(sliced.tracesReq.Traces())
				if len(counts) != 2 {
					t.Fatalf("combined sliced trace count = %d (%v), want 2", len(counts), counts)
				}
				for tid, c := range counts {
					if c != 4 {
						t.Fatalf("trace %s size = %d (%v), want 4", tid, c, counts)
					}
				}
				for _, pKey := range parents {
					if !byID[pKey] {
						t.Fatalf("orphan parent %s after slice", pKey)
					}
				}
			}
		}

		mkTrace, err := newCollectorBatchBuilder(cfg, "traces")
		if err != nil {
			t.Fatalf("newCollectorBatchBuilder(traces): %v", err)
		}
		mkMetric, err := newCollectorBatchBuilder(cfg, "metrics")
		if err != nil {
			t.Fatalf("newCollectorBatchBuilder(metrics): %v", err)
		}
		traceFull, err := mkTrace(4)
		if err != nil {
			t.Fatalf("mkTrace(4): %v", err)
		}
		metricFull, err := mkMetric(4)
		if err != nil {
			t.Fatalf("mkMetric(4): %v", err)
		}
		traceSlice, err := sliceCollectorPreparedBatch(traceFull, "traces", 2)
		if err != nil {
			t.Fatalf("sliceCollectorPreparedBatch(traces, 2): %v", err)
		}
		metricSlice, err := sliceCollectorPreparedBatch(metricFull, "metrics", 2)
		if err != nil {
			t.Fatalf("sliceCollectorPreparedBatch(metrics, 2): %v", err)
		}
		spanKeys := make(map[string]struct{})
		td := traceSlice.tracesReq.Traces()
		for i := 0; i < td.ResourceSpans().Len(); i++ {
			sss := td.ResourceSpans().At(i).ScopeSpans()
			for j := 0; j < sss.Len(); j++ {
				spans := sss.At(j).Spans()
				for k := 0; k < spans.Len(); k++ {
					sp := spans.At(k)
					spanKeys[sp.TraceID().String()+"/"+sp.SpanID().String()] = struct{}{}
				}
			}
		}
		if len(spanKeys) != 2 {
			t.Fatalf("sliced spanKeys count = %d, want 2", len(spanKeys))
		}
		md := metricSlice.metricsReq.Metrics()
		exemplarCount := 0
		for i := 0; i < md.ResourceMetrics().Len(); i++ {
			sms := md.ResourceMetrics().At(i).ScopeMetrics()
			for j := 0; j < sms.Len(); j++ {
				ms := sms.At(j).Metrics()
				for k := 0; k < ms.Len(); k++ {
					dps := ms.At(k).Histogram().DataPoints()
					for l := 0; l < dps.Len(); l++ {
						exs := dps.At(l).Exemplars()
						for e := 0; e < exs.Len(); e++ {
							ex := exs.At(e)
							exemplarCount++
							key := ex.TraceID().String() + "/" + ex.SpanID().String()
							if _, ok := spanKeys[key]; !ok {
								t.Fatalf("dangling metric exemplar %s after slice (not in sliced spans %v)", key, spanKeys)
							}
						}
					}
				}
			}
		}
		if exemplarCount != 2 {
			t.Fatalf("exemplarCount = %d, want 2", exemplarCount)
		}
	})

	t.Run("SliceBatchSizeAboveFrameworkCycleAlignsTracesLogsMetrics", func(t *testing.T) {
		wrapCfg := cfg
		wrapCfg.BatchSize = 32
		mkT, err := newCollectorBatchBuilder(wrapCfg, "traces")
		if err != nil {
			t.Fatalf("newCollectorBatchBuilder(traces): %v", err)
		}
		mkL, err := newCollectorBatchBuilder(wrapCfg, "logs")
		if err != nil {
			t.Fatalf("newCollectorBatchBuilder(logs): %v", err)
		}
		mkM, err := newCollectorBatchBuilder(wrapCfg, "metrics")
		if err != nil {
			t.Fatalf("newCollectorBatchBuilder(metrics): %v", err)
		}
		fullT, _ := mkT(32)
		fullL, _ := mkL(32)
		fullM, _ := mkM(32)

		slT, err := sliceCollectorPreparedBatch(fullT, "traces", 18)
		if err != nil {
			t.Fatalf("slice(traces, 18): %v", err)
		}
		slL, err := sliceCollectorPreparedBatch(fullL, "logs", 18)
		if err != nil {
			t.Fatalf("slice(logs, 18): %v", err)
		}
		slM, err := sliceCollectorPreparedBatch(fullM, "metrics", 18)
		if err != nil {
			t.Fatalf("slice(metrics, 18): %v", err)
		}

		var spanIDs, logIDs, metricIDs []string
		td := slT.tracesReq.Traces()
		for i := 0; i < td.ResourceSpans().Len(); i++ {
			sss := td.ResourceSpans().At(i).ScopeSpans()
			for j := 0; j < sss.Len(); j++ {
				spans := sss.At(j).Spans()
				for k := 0; k < spans.Len(); k++ {
					sp := spans.At(k)
					spanIDs = append(spanIDs, sp.TraceID().String()+"/"+sp.SpanID().String())
				}
			}
		}
		ld := slL.logsReq.Logs()
		for i := 0; i < ld.ResourceLogs().Len(); i++ {
			sls := ld.ResourceLogs().At(i).ScopeLogs()
			for j := 0; j < sls.Len(); j++ {
				lrs := sls.At(j).LogRecords()
				for k := 0; k < lrs.Len(); k++ {
					lr := lrs.At(k)
					logIDs = append(logIDs, lr.TraceID().String()+"/"+lr.SpanID().String())
				}
			}
		}
		md := slM.metricsReq.Metrics()
		for i := 0; i < md.ResourceMetrics().Len(); i++ {
			sms := md.ResourceMetrics().At(i).ScopeMetrics()
			for j := 0; j < sms.Len(); j++ {
				ms := sms.At(j).Metrics()
				for k := 0; k < ms.Len(); k++ {
					dps := ms.At(k).Histogram().DataPoints()
					for l := 0; l < dps.Len(); l++ {
						exs := dps.At(l).Exemplars()
						for e := 0; e < exs.Len(); e++ {
							ex := exs.At(e)
							metricIDs = append(metricIDs, ex.TraceID().String()+"/"+ex.SpanID().String())
						}
					}
				}
			}
		}
		slices.Sort(spanIDs)
		slices.Sort(logIDs)
		slices.Sort(metricIDs)
		if len(spanIDs) != 18 || !slices.Equal(spanIDs, logIDs) || !slices.Equal(spanIDs, metricIDs) {
			t.Fatalf("sliced (trace_id, span_id) mismatch across signals (lens %d/%d/%d):\nspans=%v\nlogs=%v\nmetrics=%v",
				len(spanIDs), len(logIDs), len(metricIDs), spanIDs, logIDs, metricIDs)
		}
	})
}

func TestCollectorIntegrationPacedTracesAndMetricsJoinWithoutDanglingExemplar(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	cfgPath := filepath.Join(t.TempDir(), "collector-traces-metrics.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 16
    timeout: 20ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
    metrics:
      receivers: [otlp]
      processors: [batch]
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
		Signals:         []string{"traces", "metrics"},
		Workers:         1,
		BatchSize:       4,
		TargetRate:      20,
		Duration:        300 * time.Millisecond,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, sig := range []string{"traces", "metrics"} {
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, sig, fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake(%s) hard=%v soft=%v", sig, hardErr, softErr)
		}
		if res.DeliveredRows != 6 || res.RecordsSubmitted != 6 {
			t.Fatalf("%s DeliveredRows=%d RecordsSubmitted=%d, want 6/6", sig, res.DeliveredRows, res.RecordsSubmitted)
		}
	}

	spanKeys := make(map[string]struct{})
	for _, r := range fakeSrv.Rows("otel_spans") {
		tid, _ := r["trace_id"].(string)
		sid, _ := r["span_id"].(string)
		spanKeys[tid+"/"+sid] = struct{}{}
	}
	if len(spanKeys) != 6 {
		t.Fatalf("spanKeys count = %d, want 6", len(spanKeys))
	}

	joinedExemplars := 0
	for _, r := range fakeSrv.Rows("otel_metrics") {
		exs, _ := r["exemplars"].([]map[string]any)
		for _, em := range exs {
			tid, _ := em["trace_id"].(string)
			sid, _ := em["span_id"].(string)
			joinedExemplars++
			if _, ok := spanKeys[tid+"/"+sid]; !ok {
				t.Fatalf("dangling metric exemplar %s/%s not present in otel_spans %v", tid, sid, spanKeys)
			}
		}
	}
	if joinedExemplars != 6 {
		t.Fatalf("joinedExemplars = %d, want 6", joinedExemplars)
	}
}

func TestCollectorIntegrationFaultSimPreservesPayloadBodiesWhenUniquePayloadsFalse(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	cfgPath := filepath.Join(t.TempDir(), "collector-faultsim-bodies.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 8
    timeout: 20ms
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
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	runBodies := func(ackDelay time.Duration) []string {
		t.Helper()
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileGenAIMixed,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       2,
			Duration:         5 * time.Second,
			UniquePayloads:   false,
			SimulateAckDelay: ackDelay,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize(ackDelay=%s): %v", ackDelay, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake(ackDelay=%s) hard=%v soft=%v", ackDelay, hardErr, softErr)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != 8 || res.RecordsSubmitted != 8 {
			t.Fatalf("ackDelay=%s got delivered=%d submitted=%d verified=%v", ackDelay, res.DeliveredRows, res.RecordsSubmitted, res.UniqueDeliveryVerified)
		}
		_, tier2Hashes := fakeSrv.UniqueAckedTierCountsForTable("otel_logs")
		if tier2Hashes != 0 {
			t.Fatalf("ackDelay=%s tier2Hashes=%d, want 0", ackDelay, tier2Hashes)
		}
		rows := fakeSrv.Rows("otel_logs")
		type rowItem struct {
			ts   int64
			body string
		}
		items := make([]rowItem, 0, len(rows))
		for _, r := range rows {
			tsNano, _ := r["time_unix_nano"].(int64)
			body, _ := r["body"].(string)
			items = append(items, rowItem{ts: tsNano, body: body})
		}
		slices.SortFunc(items, func(a, b rowItem) int {
			if a.ts < b.ts {
				return -1
			}
			if a.ts > b.ts {
				return 1
			}
			return 0
		})
		out := make([]string, len(items))
		for i, it := range items {
			out[i] = it.body
		}
		return out
	}

	baselineBodies := runBodies(0)
	delayedBodies := runBodies(time.Millisecond)
	if !slices.Equal(baselineBodies, delayedBodies) {
		t.Fatalf("SimulateAckDelay changed generated log bodies when UniquePayloads=false:\nbaseline=%v\ndelayed=%v", baselineBodies, delayedBodies)
	}
}

func TestCollectorLiveWithoutAuthenticationSkipsAmbientADC(t *testing.T) {
	badADC := filepath.Join(t.TempDir(), "poisoned-adc-must-not-be-read.json")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", badADC)
	t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

	var (
		mu              sync.Mutex
		authHeadersSeen []string
		existingDS      = map[string]bool{"live_ds": true}
		datasetCreated  bool
		datasetDeleted  bool
		tableQueried    bool
	)
	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeadersSeen = append(authHeadersSeen, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/datasets"):
			mu.Lock()
			datasetCreated = true
			existingDS["ephemeral_ds_temp"] = true
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
				DatasetReference: &bigqueryapi.DatasetReference{ProjectId: "live-noauth-proj", DatasetId: "ephemeral_ds_temp"},
				Location:         "US",
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/"):
			dsName := filepath.Base(r.URL.Path)
			mu.Lock()
			exists := existingDS[dsName]
			mu.Unlock()
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
				DatasetReference: &bigqueryapi.DatasetReference{ProjectId: "live-noauth-proj", DatasetId: dsName},
				Location:         "US",
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/queries"):
			mu.Lock()
			tableQueried = true
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(&bigqueryapi.QueryResponse{
				JobComplete: true,
				Schema: &bigqueryapi.TableSchema{
					Fields: []*bigqueryapi.TableFieldSchema{
						{Name: "total_rows", Type: "INTEGER"},
						{Name: "total_logical_bytes", Type: "INTEGER"},
						{Name: "active_physical_bytes", Type: "INTEGER"},
						{Name: "long_term_physical_bytes", Type: "INTEGER"},
						{Name: "time_travel_physical_bytes", Type: "INTEGER"},
						{Name: "fail_safe_physical_bytes", Type: "INTEGER"},
					},
				},
				Rows: []*bigqueryapi.TableRow{{F: []*bigqueryapi.TableCell{
					{V: "4"}, {V: "4096"}, {V: "2048"}, {V: "0"}, {V: "512"}, {V: "256"},
				}}},
			})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/datasets/"):
			mu.Lock()
			datasetDeleted = true
			delete(existingDS, filepath.Base(r.URL.Path))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer adminSrv.Close()

	cfgPath := filepath.Join(t.TempDir(), "collector-noauth.yaml")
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
    project: live-noauth-proj
    dataset: placeholder_ds
    location: US
    endpoint:
      url: 127.0.0.1:44321
      admin_url: %s/bigquery/v2/
      insecure: true
      without_authentication: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, adminSrv.URL)
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "live_ok")
	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		CollectorBin:       bin,
		CollectorConfig:    cfgPath,
		ProjectID:          "live-noauth-proj",
		DatasetID:          "live_ds",
		Location:           "US",
		Signals:            []string{"logs"},
		Workers:            1,
		BatchSize:          4,
		maxBatches:         1,
		Duration:           400 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rep, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("Run(without_authentication=true with admin_url): %v", err)
	}
	if len(rep.Results) != 1 || rep.Results[0].ByteLayers == nil || rep.Results[0].ByteLayers.BQTotalRows != 4 || rep.Results[0].ByteLayers.BQStorageQueryNote != "" {
		t.Fatalf("unexpected TABLE_STORAGE ByteLayers: %+v", rep.Results)
	}
	// Verify validateRunConfig propagates endpoint.without_authentication into RunnerConfig
	// and ephemeral dataset helpers honor it without ambient ADC.
	ephCfg := cfg
	ephCfg.DatasetID = "ephemeral_ds_temp"
	if vErr := validateRunConfig(ctx, &ephCfg, nil); vErr != nil {
		t.Fatalf("validateRunConfig(without_authentication=true): %v", vErr)
	}
	if !ephCfg.collectorWithoutAuth || ephCfg.collectorAdminURL != adminSrv.URL+"/bigquery/v2/" {
		t.Fatalf("validateRunConfig propagated (withoutAuth=%v, adminURL=%q), want (true, %q)",
			ephCfg.collectorWithoutAuth, ephCfg.collectorAdminURL, adminSrv.URL+"/bigquery/v2/")
	}
	ephOpts, closeEphOpts, optErr := buildLiveRESTClientOptions(ctx, ephCfg, "", nil)
	if optErr != nil {
		t.Fatalf("buildLiveRESTClientOptions(collectorWithoutAuth): %v", optErr)
	}
	defer closeEphOpts()
	if cErr := createEphemeralDataset(ctx, ephCfg.ProjectID, ephCfg.DatasetID, ephCfg.Location, ephOpts...); cErr != nil {
		t.Fatalf("createEphemeralDataset(without_authentication=true): %v", cErr)
	}
	if dErr := DeleteDatasetWithContents(ctx, ephCfg.ProjectID, ephCfg.DatasetID, ephOpts...); dErr != nil {
		t.Fatalf("DeleteDatasetWithContents(without_authentication=true): %v", dErr)
	}
	mu.Lock()
	defer mu.Unlock()
	if !datasetCreated || !datasetDeleted || !tableQueried {
		t.Fatalf("missing REST calls: created=%v deleted=%v queried=%v", datasetCreated, datasetDeleted, tableQueried)
	}
	for i, authHdr := range authHeadersSeen {
		if authHdr != "" {
			t.Fatalf("REST call %d unexpectedly included Authorization header %q", i, authHdr)
		}
	}

	t.Run("ConflictingWithoutAuthenticationAcrossSignalsFails", func(t *testing.T) {
		noAuthLogsPath := filepath.Join(t.TempDir(), "collector-conflict.yaml")
		conflictYAML := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/logs:
    project: live-noauth-proj
    dataset: ds
    location: US
    endpoint:
      url: 127.0.0.1:44321
      insecure: true
      admin_url: %[1]s/bigquery/v2/
      without_authentication: true
  bigquery/traces:
    project: live-noauth-proj
    dataset: ds
    location: US
    endpoint:
      admin_url: %[1]s/bigquery/v2/
      without_authentication: false
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
`, adminSrv.URL)
		if wErr := os.WriteFile(noAuthLogsPath, []byte(conflictYAML), 0o600); wErr != nil {
			t.Fatalf("write conflict config: %v", wErr)
		}
		conflictCfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorAllowLive: true,
			CollectorBin:       bin,
			CollectorConfig:    noAuthLogsPath,
			ProjectID:          "live-noauth-proj",
			DatasetID:          "ds",
			Location:           "US",
			Signals:            []string{"logs", "traces"},
			Workers:            1,
			BatchSize:          4,
			Duration:           time.Second,
		}
		if vErr := validateRunConfig(ctx, &conflictCfg, nil); vErr == nil || !strings.Contains(vErr.Error(), "conflicting collector endpoint.without_authentication") {
			t.Fatalf("validateRunConfig error = %v, want conflicting collector endpoint.without_authentication", vErr)
		}
	})
}

func TestRewriteCollectorLoopbackConfigIsolatesFakeModeTelemetry(t *testing.T) {
	t.Parallel()
	baseYAML := []byte(`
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
    project: p
    dataset: d
    location: US
service:
  extensions: [health_check]
  telemetry:
    logs:
      level: warn
      encoding: json
      output_paths: ["/tmp/operator-telemetry.log"]
      error_output_paths: ["/tmp/operator-telemetry-err.log"]
      processors:
        - simple:
            exporter:
              otlp:
                protocol: http/protobuf
                endpoint: http://127.0.0.1:4318/v1/logs
    traces:
      level: normal
      processors:
        - simple:
            exporter:
              otlp:
                protocol: http/protobuf
                endpoint: http://127.0.0.1:4318/v1/traces
    metrics:
      level: detailed
      address: 0.0.0.0:8888
      readers:
        - periodic:
            exporter:
              otlp:
                protocol: http/protobuf
                endpoint: http://127.0.0.1:4318/v1/metrics
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
	cfg := RunnerConfig{Mode: ModeCollector}
	rewrittenFake, _, err := rewriteCollectorLoopbackConfig(baseYAML, cfg, "logs", collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		metricsHost: "127.0.0.1",
		metricsPort: 8889,
		storageRoot: "preflight",
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
		dryRun:      true,
	})
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig(useBQFake=true): %v", err)
	}
	var fakeDoc map[string]any
	if uErr := yaml.Unmarshal(rewrittenFake, &fakeDoc); uErr != nil {
		t.Fatalf("unmarshal fake rewritten YAML: %v", uErr)
	}
	svc := fakeDoc["service"].(map[string]any)
	telem := svc["telemetry"].(map[string]any)
	if _, hasTraces := telem["traces"]; hasTraces {
		t.Fatalf("expected service.telemetry.traces deleted in fake mode, got %v", telem["traces"])
	}
	logsCfg := telem["logs"].(map[string]any)
	if _, hasProcs := logsCfg["processors"]; hasProcs {
		t.Fatalf("expected service.telemetry.logs.processors deleted in fake mode, got %v", logsCfg["processors"])
	}
	if logsCfg["level"] != "warn" || logsCfg["encoding"] != "json" {
		t.Fatalf("expected scalar level/encoding preserved, got %v", logsCfg)
	}
	for _, pathKey := range []string{"output_paths", "error_output_paths"} {
		gotPaths, _ := extractYAMLStringSlice(logsCfg[pathKey])
		if !slices.Equal(gotPaths, []string{"stderr"}) {
			t.Fatalf("%s = %v, want [stderr]", pathKey, gotPaths)
		}
	}
	metricsCfg := telem["metrics"].(map[string]any)
	if _, hasAddr := metricsCfg["address"]; hasAddr {
		t.Fatalf("expected deprecated service.telemetry.metrics.address stripped, got %v", metricsCfg["address"])
	}
	readers, _ := metricsCfg["readers"].([]any)
	if len(readers) != 1 {
		t.Fatalf("len(metrics.readers) = %d, want 1 loopback prometheus pull reader", len(readers))
	}

	// Non-inline external provider reference inside service.telemetry.logs/traces must fail closed.
	for _, badKey := range []string{"logs: ${file:/tmp/logs.yaml}", "traces: ${file:/tmp/traces.yaml}"} {
		var badYAML string
		if badKey == "logs: ${file:/tmp/logs.yaml}" {
			badYAML = strings.Replace(string(baseYAML), "    logs:\n      level: warn\n      encoding: json\n      output_paths: [\"/tmp/operator-telemetry.log\"]\n      error_output_paths: [\"/tmp/operator-telemetry-err.log\"]\n      processors:\n        - simple:\n            exporter:\n              otlp:\n                protocol: http/protobuf\n                endpoint: http://127.0.0.1:4318/v1/logs", "    logs: ${file:/tmp/logs.yaml}", 1)
		} else {
			badYAML = strings.Replace(string(baseYAML), "    traces:\n      level: normal\n      processors:\n        - simple:\n            exporter:\n              otlp:\n                protocol: http/protobuf\n                endpoint: http://127.0.0.1:4318/v1/traces", "    traces: ${file:/tmp/traces.yaml}", 1)
		}
		if _, _, badErr := rewriteCollectorLoopbackConfig([]byte(badYAML), cfg, "logs", collectorEndpointOverride{
			otlpAddr: "127.0.0.1:4317", storageRoot: "preflight", useBQFake: true, fakeGRPCURL: "127.0.0.1:50051", fakeRESTURL: "http://127.0.0.1:8080", dryRun: true,
		}); badErr == nil {
			t.Fatalf("expected error for non-map %s, got nil", badKey)
		}
	}
}
