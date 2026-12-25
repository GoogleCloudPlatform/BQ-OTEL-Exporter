// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

type capturedAppend struct {
	stream    string
	userAgent string
	traceID   string
}

type captureWriteServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	mu                  sync.Mutex
	getStreamUserAgents []string
	appends             []capturedAppend
}

func (s *captureWriteServer) GetWriteStream(
	ctx context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if vals := md.Get("user-agent"); len(vals) > 0 {
			s.mu.Lock()
			s.getStreamUserAgents = append(s.getStreamUserAgents, strings.Join(vals, " "))
			s.mu.Unlock()
		}
	}
	return &storagepb.WriteStream{
		Name:     req.GetName(),
		Type:     storagepb.WriteStream_COMMITTED,
		Location: "US",
	}, nil
}

func (s *captureWriteServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	var ua string
	if md, ok := metadata.FromIncomingContext(srv.Context()); ok {
		if vals := md.Get("user-agent"); len(vals) > 0 {
			ua = strings.Join(vals, " ")
		}
	}
	for {
		req, err := srv.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.appends = append(s.appends, capturedAppend{
			stream:    req.GetWriteStream(),
			userAgent: ua,
			traceID:   req.GetTraceId(),
		})
		s.mu.Unlock()
		if err := srv.Send(&storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
		}); err != nil {
			return err
		}
	}
}

func startCaptureWriteServer(t *testing.T) (string, *captureWriteServer) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := grpc.NewServer()
	capture := &captureWriteServer{}
	storagepb.RegisterBigQueryWriteServer(srv, capture)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.Stop()
		exporterTestWaitClosed(t, done, exporterTestWaitTimeout, "capture write server shutdown")
	})
	return lis.Addr().String(), capture
}

func makeMinimalTraceBatch() ptrace.Traces {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "attribution-test")
	ss := rs.ScopeSpans().AppendEmpty()
	sp := ss.Spans().AppendEmpty()
	sp.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}))
	sp.SetSpanID(pcommon.SpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 8}))
	sp.SetName("test-span")
	now := time.Now().UTC()
	sp.SetStartTimestamp(pcommon.NewTimestampFromTime(now))
	sp.SetEndTimestamp(pcommon.NewTimestampFromTime(now.Add(10 * time.Millisecond)))
	return td
}

func makeMinimalLogBatch() plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "attribution-test")
	sl := rl.ScopeLogs().AppendEmpty()
	lr := sl.LogRecords().AppendEmpty()
	now := time.Now().UTC()
	lr.SetTimestamp(pcommon.NewTimestampFromTime(now))
	lr.SetObservedTimestamp(pcommon.NewTimestampFromTime(now))
	lr.Body().SetStr("hello attribution")
	return ld
}

func makeMinimalMetricBatch() pmetric.Metrics {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "attribution-test")
	sm := rm.ScopeMetrics().AppendEmpty()
	m := sm.Metrics().AppendEmpty()
	m.SetName("test.gauge")
	dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
	dp.SetTimestamp(pcommon.NewTimestampFromTime(time.Now().UTC()))
	dp.SetDoubleValue(42.0)
	return md
}

func assertWriteCaptureHasAttribution(t *testing.T, capture *captureWriteServer, wantStreamSubstr, wantAgent string) {
	t.Helper()
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if len(capture.getStreamUserAgents) == 0 {
		t.Fatal("expected at least one GetWriteStream call")
	}
	if !slices.Contains(strings.Fields(capture.getStreamUserAgents[0]), wantAgent) {
		t.Errorf("GetWriteStream user-agent = %q, want exact token %q", capture.getStreamUserAgents[0], wantAgent)
	}
	if len(capture.appends) == 0 {
		t.Fatal("expected at least one AppendRows call")
	}
	wantTraceID := testsupport.ExpectedManagedWriterTraceID(t, wantAgent)
	matchedStream := false
	var gotTraceIDs []string
	for _, a := range capture.appends {
		if wantStreamSubstr == "" || strings.Contains(a.stream, wantStreamSubstr) {
			matchedStream = true
			if !slices.Contains(strings.Fields(a.userAgent), wantAgent) {
				t.Errorf("AppendRows(stream=%q) user-agent = %q, want exact token %q", a.stream, a.userAgent, wantAgent)
			}
			if a.traceID != "" {
				gotTraceIDs = append(gotTraceIDs, a.traceID)
				if a.traceID != wantTraceID {
					t.Errorf("AppendRows(stream=%q) trace_id = %q, want exact %q", a.stream, a.traceID, wantTraceID)
				}
			}
		}
	}
	if !matchedStream {
		t.Fatalf("expected AppendRows on stream containing %q, got %+v", wantStreamSubstr, capture.appends)
	}
	if len(gotTraceIDs) == 0 {
		t.Errorf("expected at least one non-empty AppendRowsRequest.trace_id = %q on stream %q, got %+v",
			wantTraceID, wantStreamSubstr, capture.appends)
	}
}

func TestStorageWriteAPIAttribution_WireHeadersAndTraceID(t *testing.T) {
	emptyWantAgent := clientinfo.ExporterToken
	if modVer := clientinfo.ModuleVersion(); modVer != "" {
		emptyWantAgent = clientinfo.ExporterToken + "/" + modVer
	}
	for _, tc := range []struct {
		name         string
		buildVersion string
		wantAgent    string
	}{
		{
			name:         "stamped release version",
			buildVersion: "v0.2.1",
			wantAgent:    "otel-bigqueryexporter/0.2.1",
		},
		{
			name:         "plain semver version",
			buildVersion: "0.3.0-rc.1",
			wantAgent:    "otel-bigqueryexporter/0.3.0-rc.1",
		},
		{
			name:         "empty version falls back cleanly",
			buildVersion: "",
			wantAgent:    emptyWantAgent,
		},
		{
			name:         "devel placeholder falls back cleanly",
			buildVersion: "(devel)",
			wantAgent:    emptyWantAgent,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, capture := startCaptureWriteServer(t)
			cfg := createDefaultConfig().(*Config)
			cfg.Project = "attr-proj"
			cfg.Dataset = "otel"
			cfg.Endpoint.URL = addr
			cfg.Endpoint.Insecure = true
			cfg.Endpoint.WithoutAuthentication = true
			cfg.BackOffConfig.Enabled = false
			cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()

			set := exportertest.NewNopSettings(component.MustNewType("bigquery"))
			set.BuildInfo.Version = tc.buildVersion

			exp, err := CreateTracesExporter(context.Background(), set, cfg)
			if err != nil {
				t.Fatalf("CreateTracesExporter: %v", err)
			}
			if err := exp.Start(context.Background(), componenttest.NewNopHost()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			rootTestShutdownCleanup(t, "traces exporter Shutdown", exp.Shutdown)

			if err := exp.ConsumeTraces(context.Background(), makeMinimalTraceBatch()); err != nil {
				t.Fatalf("ConsumeTraces: %v", err)
			}

			assertWriteCaptureHasAttribution(t, capture, "/tables/otel_spans/", tc.wantAgent)
		})
	}
}

func TestStorageWriteAPIAttribution_QuarantineAndLogsMetricsBuildVersion(t *testing.T) {
	t.Run("logs exporter stamps versioned trace_id and user-agent", func(t *testing.T) {
		addr, capture := startCaptureWriteServer(t)
		cfg := createDefaultConfig().(*Config)
		cfg.Project = "attr-proj"
		cfg.Dataset = "otel"
		cfg.Endpoint.URL = addr
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.BackOffConfig.Enabled = false
		cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()

		set := exportertest.NewNopSettings(component.MustNewType("bigquery"))
		set.BuildInfo.Version = "0.2.5"

		exp, err := CreateLogsExporter(context.Background(), set, cfg)
		if err != nil {
			t.Fatalf("CreateLogsExporter: %v", err)
		}
		if err := exp.Start(context.Background(), componenttest.NewNopHost()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		rootTestShutdownCleanup(t, "exporter Shutdown", exp.Shutdown)

		if err := exp.ConsumeLogs(context.Background(), makeMinimalLogBatch()); err != nil {
			t.Fatalf("ConsumeLogs: %v", err)
		}
		assertWriteCaptureHasAttribution(t, capture, "/tables/otel_logs/", "otel-bigqueryexporter/0.2.5")
	})

	t.Run("metrics exporter stamps versioned trace_id and user-agent", func(t *testing.T) {
		addr, capture := startCaptureWriteServer(t)
		cfg := createDefaultConfig().(*Config)
		cfg.Project = "attr-proj"
		cfg.Dataset = "otel"
		cfg.Endpoint.URL = addr
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.BackOffConfig.Enabled = false
		cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()

		set := exportertest.NewNopSettings(component.MustNewType("bigquery"))
		set.BuildInfo.Version = "0.2.6"

		exp, err := CreateMetricsExporter(context.Background(), set, cfg)
		if err != nil {
			t.Fatalf("CreateMetricsExporter: %v", err)
		}
		if err := exp.Start(context.Background(), componenttest.NewNopHost()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		rootTestShutdownCleanup(t, "exporter Shutdown", exp.Shutdown)

		if err := exp.ConsumeMetrics(context.Background(), makeMinimalMetricBatch()); err != nil {
			t.Fatalf("ConsumeMetrics: %v", err)
		}
		assertWriteCaptureHasAttribution(t, capture, "/tables/otel_metrics/", "otel-bigqueryexporter/0.2.6")
	})

	t.Run("quarantine writer inherits versioned trace_id and user-agent", func(t *testing.T) {
		addr, capture := startCaptureWriteServer(t)
		cfg := createDefaultConfig().(*Config)
		cfg.Project = "attr-proj"
		cfg.Dataset = "otel"
		cfg.Endpoint.URL = addr
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.BackOffConfig.Enabled = false
		cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()
		cfg.Quarantine.Enabled = true
		cfg.Write.MaxRowBytes = 1024

		set := exportertest.NewNopSettings(component.MustNewType("bigquery"))
		set.BuildInfo.Version = "0.2.9"

		exp, err := CreateTracesExporter(context.Background(), set, cfg)
		if err != nil {
			t.Fatalf("CreateTracesExporter: %v", err)
		}
		if err := exp.Start(context.Background(), componenttest.NewNopHost()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		rootTestShutdownCleanup(t, "exporter Shutdown", exp.Shutdown)

		// Build an oversized span so it routes to the quarantine writer.
		td := makeMinimalTraceBatch()
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("oversized", strings.Repeat("x", 4096))
		if err := exp.ConsumeTraces(context.Background(), td); err != nil {
			t.Fatalf("ConsumeTraces: %v", err)
		}

		assertWriteCaptureHasAttribution(t, capture, "/tables/otel_quarantine/", "otel-bigqueryexporter/0.2.9")
	})
}

func TestBigQueryRESTAndDDLAttribution_UserAgentAndJobLabels(t *testing.T) {
	var (
		mu             sync.Mutex
		userAgents     []string
		jobLabels      map[string]string
		sawJobInsert   bool
		sawDatasetRead bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		userAgents = append(userAgents, r.Header.Get("User-Agent"))
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/otel"):
			mu.Lock()
			sawDatasetRead = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"attr-proj","datasetId":"otel"},"location":"US"}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/jobs"):
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				Configuration struct {
					Labels map[string]string `json:"labels"`
				} `json:"configuration"`
			}
			_ = json.Unmarshal(body, &payload)
			mu.Lock()
			sawJobInsert = true
			jobLabels = payload.Configuration.Labels
			mu.Unlock()
			_, _ = w.Write([]byte(`{"jobReference":{"projectId":"attr-proj","jobId":"ddl-1","location":"US"},"status":{"state":"DONE"}}`))
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/jobs/ddl-1"):
			_, _ = w.Write([]byte(`{"jobReference":{"projectId":"attr-proj","jobId":"ddl-1","location":"US"},"status":{"state":"DONE"}}`))
		default:
			http.Error(w, "unexpected request "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := createDefaultConfig().(*Config)
	cfg.Project = "attr-proj"
	cfg.Dataset = "otel"
	cfg.Endpoint.AdminURL = srv.URL
	se := newSignalExporter(componentTelemetryForTest(), cfg, cfg.Traces.Table, schema.SpansTableSchema())
	se.buildVersion = "v0.2.1"

	metaOpts, err := se.metadataClientOptions(context.Background())
	if err != nil {
		t.Fatalf("metadataClientOptions: %v", err)
	}
	// metadataClientOptions intentionally configures auth options for production
	// ADC; append WithoutAuthentication here so the wire test runs without
	// ambient credentials while still exercising metadataClientOptions's
	// endpoint and User-Agent options.
	metaOpts = append(metaOpts, option.WithoutAuthentication())
	admin, err := newDestinationAdmin(context.Background(), "attr-proj", "otel", metaOpts...)
	if err != nil {
		t.Fatalf("newDestinationAdmin: %v", err)
	}
	t.Cleanup(func() { _ = admin.Close() })

	if _, err := admin.DatasetMetadata(context.Background()); err != nil {
		t.Fatalf("DatasetMetadata: %v", err)
	}
	if err := admin.RunDDL(context.Background(), "CREATE SEARCH INDEX idx ON `attr-proj.otel.otel_logs`(ALL COLUMNS)"); err != nil {
		t.Fatalf("RunDDL: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawDatasetRead || !sawJobInsert {
		t.Fatalf("sawDatasetRead=%v sawJobInsert=%v, want both true", sawDatasetRead, sawJobInsert)
	}
	for i, gotUA := range userAgents {
		if !strings.Contains(gotUA, "otel-bigqueryexporter/0.2.1") {
			t.Errorf("request[%d] User-Agent = %q, want substring %q", i, gotUA, "otel-bigqueryexporter/0.2.1")
		}
	}
	if got := jobLabels[clientinfo.JobLabelKey]; got != clientinfo.JobLabelDDL {
		t.Errorf("DDL job label %q = %q (all labels: %v), want %q",
			clientinfo.JobLabelKey, got, jobLabels, clientinfo.JobLabelDDL)
	}
}

func TestOffloadClientAttribution_UserAgent(t *testing.T) {
	t.Run("without authentication sends User-Agent on GCS upload", func(t *testing.T) {
		var (
			mu     sync.Mutex
			gotUA  string
			sawPut bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			sawPut = true
			gotUA = r.Header.Get("User-Agent")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"generation":"1","updated":"2026-12-08T00:00:00Z"}`))
		}))
		t.Cleanup(srv.Close)

		cfg := createDefaultConfig().(*Config)
		cfg.Project = "attr-proj"
		cfg.Dataset = "otel"
		cfg.Endpoint.WithoutAuthentication = true
		se := newSignalExporter(componentTelemetryForTest(), cfg, cfg.Traces.Table, schema.SpansTableSchema())
		se.buildVersion = "0.2.1"

		opts, err := se.offloadClientOptions(context.Background())
		if err != nil {
			t.Fatalf("offloadClientOptions: %v", err)
		}
		opts = append(opts, option.WithEndpoint(srv.URL))
		store, err := offload.NewGCSBlobStore(context.Background(), opts...)
		if err != nil {
			t.Fatalf("NewGCSBlobStore: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		if _, err := store.WriteObject(context.Background(), "bkt", "obj", "text/plain", []byte("payload")); err != nil {
			t.Fatalf("WriteObject: %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if !sawPut {
			t.Fatal("expected GCS upload request")
		}
		if !strings.Contains(gotUA, "otel-bigqueryexporter/0.2.1") {
			t.Errorf("GCS offload User-Agent = %q, want substring %q", gotUA, "otel-bigqueryexporter/0.2.1")
		}
	})

	t.Run("authenticated offload options include versioned User-Agent", func(t *testing.T) {
		cfg := createDefaultConfig().(*Config)
		cfg.Project = "attr-proj"
		cfg.Dataset = "otel"
		cfg.Credentials.JSON = configopaque.String(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok"}`)
		se := newSignalExporter(componentTelemetryForTest(), cfg, cfg.Traces.Table, schema.SpansTableSchema())
		se.buildVersion = "0.2.1"

		opts, err := se.offloadClientOptions(context.Background())
		if err != nil {
			t.Fatalf("offloadClientOptions: %v", err)
		}
		wantOpt := option.ClientOption(option.WithUserAgent("otel-bigqueryexporter/0.2.1"))
		if !slices.Contains(opts, wantOpt) {
			t.Errorf("authenticated offloadClientOptions missing %v, got %#v", wantOpt, opts)
		}
	})
}

func TestUserAgentSuffixAttribution_AllPlanes(t *testing.T) {
	const suffix = "my-platform/1.2.3 (team-a)"
	const wantPrimary = "otel-bigqueryexporter/0.4.0"
	const wantCombined = wantPrimary + " " + suffix

	assertOrderedAgent := func(t *testing.T, got, label string) {
		t.Helper()
		for off := 0; off < len(got); {
			rel := strings.Index(got[off:], wantCombined)
			if rel < 0 {
				break
			}
			start := off + rel
			end := start + len(wantCombined)
			leftOK := start == 0 || got[start-1] == ' '
			rightOK := end == len(got) || got[end] == ' '
			if leftOK && rightOK {
				return
			}
			off = start + 1
		}
		t.Errorf("%s = %q, want space-delimited token sequence %q preserving primary attribution before suffix", label, got, wantCombined)
	}

	t.Run("storage write grpc user-agent and trace_id preserve primary attribution first", func(t *testing.T) {
		addr, capture := startCaptureWriteServer(t)
		cfg := createDefaultConfig().(*Config)
		cfg.Project = "attr-proj"
		cfg.Dataset = "otel"
		cfg.UserAgent = suffix
		cfg.Endpoint.URL = addr
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.BackOffConfig.Enabled = false
		cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()
		cfg.Quarantine.Enabled = true
		cfg.Write.MaxRowBytes = 1024

		set := exportertest.NewNopSettings(component.MustNewType("bigquery"))
		set.BuildInfo.Version = "v0.4.0"

		exp, err := CreateTracesExporter(context.Background(), set, cfg)
		if err != nil {
			t.Fatalf("CreateTracesExporter: %v", err)
		}
		if err := exp.Start(context.Background(), componenttest.NewNopHost()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		rootTestShutdownCleanup(t, "exporter Shutdown", exp.Shutdown)

		td := makeMinimalTraceBatch()
		spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
		spans.At(0).Attributes().PutStr("oversized", strings.Repeat("x", 4096))
		normal := spans.AppendEmpty()
		normal.SetTraceID(pcommon.TraceID([16]byte{2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}))
		normal.SetSpanID(pcommon.SpanID([8]byte{2, 2, 3, 4, 5, 6, 7, 8}))
		normal.SetName("normal-span")
		now := time.Now()
		normal.SetStartTimestamp(pcommon.NewTimestampFromTime(now))
		normal.SetEndTimestamp(pcommon.NewTimestampFromTime(now.Add(time.Millisecond)))
		if err := exp.ConsumeTraces(context.Background(), td); err != nil {
			t.Fatalf("ConsumeTraces: %v", err)
		}

		wantTraceID := testsupport.ExpectedManagedWriterTraceID(t, wantCombined)
		capture.mu.Lock()
		defer capture.mu.Unlock()
		if len(capture.getStreamUserAgents) == 0 {
			t.Fatal("expected GetWriteStream call")
		}
		assertOrderedAgent(t, capture.getStreamUserAgents[0], "GetWriteStream user-agent")
		var sawPrimaryTraceID, sawQuarantineTraceID bool
		for _, a := range capture.appends {
			assertOrderedAgent(t, a.userAgent, "AppendRows user-agent")
			if a.traceID != "" {
				if a.traceID != wantTraceID {
					t.Errorf("AppendRows(stream=%q) trace_id = %q, want %q", a.stream, a.traceID, wantTraceID)
				}
				if strings.Contains(a.stream, "/tables/otel_spans/") {
					sawPrimaryTraceID = true
				}
				if strings.Contains(a.stream, "/tables/otel_quarantine/") {
					sawQuarantineTraceID = true
				}
			}
		}
		if !sawPrimaryTraceID {
			t.Errorf("expected primary otel_spans AppendRows trace_id = %q", wantTraceID)
		}
		if !sawQuarantineTraceID {
			t.Errorf("expected quarantine AppendRows trace_id = %q", wantTraceID)
		}
	})

	t.Run("bigquery rest user-agent appends suffix after primary token", func(t *testing.T) {
		var mu sync.Mutex
		var gotUAs []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gotUAs = append(gotUAs, r.Header.Get("User-Agent"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"attr-proj","datasetId":"otel"},"location":"US"}`))
		}))
		t.Cleanup(srv.Close)

		cfg := createDefaultConfig().(*Config)
		cfg.Project = "attr-proj"
		cfg.Dataset = "otel"
		cfg.UserAgent = suffix
		cfg.Endpoint.AdminURL = srv.URL
		se := newSignalExporter(componentTelemetryForTest(), cfg, cfg.Traces.Table, schema.SpansTableSchema())
		se.buildVersion = "v0.4.0"

		metaOpts, err := se.metadataClientOptions(context.Background())
		if err != nil {
			t.Fatalf("metadataClientOptions: %v", err)
		}
		admin, err := newDestinationAdmin(context.Background(), "attr-proj", "otel", append(metaOpts, option.WithoutAuthentication())...)
		if err != nil {
			t.Fatalf("newDestinationAdmin: %v", err)
		}
		t.Cleanup(func() { _ = admin.Close() })

		if _, err := admin.DatasetMetadata(context.Background()); err != nil {
			t.Fatalf("DatasetMetadata: %v", err)
		}
		mu.Lock()
		uas := slices.Clone(gotUAs)
		mu.Unlock()
		if len(uas) == 0 {
			t.Fatal("expected REST request")
		}
		assertOrderedAgent(t, uas[0], "REST User-Agent")
	})

	t.Run("gcs offload user-agent appends suffix after primary token", func(t *testing.T) {
		var mu sync.Mutex
		var gotUA string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gotUA = r.Header.Get("User-Agent")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"generation":"1","updated":"2026-12-08T00:00:00Z"}`))
		}))
		t.Cleanup(srv.Close)

		cfg := createDefaultConfig().(*Config)
		cfg.Project = "attr-proj"
		cfg.Dataset = "otel"
		cfg.UserAgent = suffix
		cfg.Endpoint.WithoutAuthentication = true
		se := newSignalExporter(componentTelemetryForTest(), cfg, cfg.Traces.Table, schema.SpansTableSchema())
		se.buildVersion = "v0.4.0"

		opts, err := se.offloadClientOptions(context.Background())
		if err != nil {
			t.Fatalf("offloadClientOptions: %v", err)
		}
		store, err := offload.NewGCSBlobStore(context.Background(), append(opts, option.WithEndpoint(srv.URL))...)
		if err != nil {
			t.Fatalf("NewGCSBlobStore: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		if _, err := store.WriteObject(context.Background(), "bkt", "obj", "text/plain", []byte("payload")); err != nil {
			t.Fatalf("WriteObject: %v", err)
		}
		mu.Lock()
		ua := gotUA
		mu.Unlock()
		assertOrderedAgent(t, ua, "GCS offload User-Agent")
	})
}
