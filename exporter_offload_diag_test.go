// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	stdhttp "net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/plog"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/api/option"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

func TestPermanentOffloadDropWarningLogIsContentFree(t *testing.T) {
	payload := strings.Repeat("P", 128)
	payloadSum := sha256.Sum256([]byte(payload))
	payloadSHA := hex.EncodeToString(payloadSum[:])
	localMD5 := md5.Sum([]byte(payload))
	localMD5Hex := hex.EncodeToString(localMD5[:])

	corruptMD5 := md5.Sum([]byte(strings.Repeat("Q", 128)))
	corruptMD5Hex := hex.EncodeToString(corruptMD5[:])
	corruptMD5B64 := base64.StdEncoding.EncodeToString(corruptMD5[:])

	// storeSize is the size the store reports for the existing object. At 17
	// digits it is longer than the 16-hex-digit append_operation_id in the
	// same log line, so finding it there means the size itself leaked; a short
	// value such as "999" also turns up by chance inside a random ID.
	const storeSize = "98765432109876543"

	cases := []struct {
		name           string
		metaResp       map[string]string
		wantErrCode    string
		wantDetail     string
		forbiddenExtra []string
	}{
		{
			name: "md5_mismatch",
			metaResp: map[string]string{
				"generation":  "909",
				"size":        fmt.Sprintf("%d", len(payload)),
				"contentType": "text/plain; charset=utf-8",
				"md5Hash":     corruptMD5B64,
			},
			wantErrCode:    "md5_mismatch",
			wantDetail:     "offload_permanent: md5_mismatch: existing object md5 does not match upload",
			forbiddenExtra: []string{corruptMD5Hex, localMD5Hex},
		},
		{
			name: "size_mismatch",
			metaResp: map[string]string{
				"generation":  "910",
				"size":        storeSize,
				"contentType": "text/plain; charset=utf-8",
			},
			wantErrCode:    "size_mismatch",
			wantDetail:     "offload_permanent: size_mismatch: existing object size does not match upload",
			forbiddenExtra: []string{storeSize},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const bucket = "diag-privacy-bucket"
			srv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				switch {
				case r.Method == stdhttp.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o":
					if strings.Contains(r.URL.Query().Get("name"), "quarantine/") {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"generation":"q-1"}`))
						return
					}
					w.WriteHeader(stdhttp.StatusPreconditionFailed)
					_, _ = w.Write([]byte(`{"error":{"code":412,"message":"Precondition Failed"}}`))
				case r.Method == stdhttp.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/"+bucket+"/o/"):
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(tc.metaResp)
				default:
					w.WriteHeader(stdhttp.StatusNotFound)
				}
			}))
			defer srv.Close()

			store, err := offload.NewGCSBlobStore(
				context.Background(),
				option.WithEndpoint(srv.URL),
				option.WithoutAuthentication(),
			)
			if err != nil {
				t.Fatalf("NewGCSBlobStore() error = %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })

			core, recorded := observer.New(zap.WarnLevel)
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			cfg := validConfig()
			cfg.Offload.Enabled = true
			cfg.Offload.Bucket = bucket
			cfg.Offload.MinBytes = 64
			cfg.Offload.MaxConcurrency = 1
			cfg.Quarantine.Enabled = true

			e, err := newTracesExporter(component.TelemetrySettings{
				Logger:        zap.New(core),
				MeterProvider: mp,
			}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			e.offloader.SetStore(store)

			enc, err := protoenc.New(schema.SpansTableSchema())
			if err != nil {
				t.Fatal(err)
			}
			e.enc = enc
			primary := &fakeAppender{}
			e.writer = primary
			quarantined, _ := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

			td := newTestTraces(1)
			td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("prompt", payload)

			if err := e.pushTraceData(context.Background(), td); err != nil {
				t.Fatalf("pushTraceData returned %v, want nil (permanent offload error must quarantine)", err)
			}
			if primary.appended != 0 {
				t.Fatalf("primary appends = %d, want 0", primary.appended)
			}
			if len(quarantined.rows) != 1 {
				t.Fatalf("quarantine rows = %d, want 1", len(quarantined.rows))
			}
			if got := quarantined.rows[0]["error_code"]; got != "OFFLOAD_PERMANENT" {
				t.Errorf("quarantine error_code = %v, want OFFLOAD_PERMANENT", got)
			}
			if got := quarantined.rows[0]["error_message"]; got != tc.wantDetail {
				t.Errorf("quarantine error_message = %q, want %q", got, tc.wantDetail)
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", "offload_permanent"); got != 1 {
				t.Errorf("rejected_rows{reason=offload_permanent} = %d, want 1", got)
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_quarantined_rows", "reason", "offload_permanent"); got != 1 {
				t.Errorf("quarantined_rows{reason=offload_permanent} = %d, want 1", got)
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_offload_errors", "class", tc.wantErrCode); got != 1 {
				t.Errorf("offload_errors{class=%s} = %d, want 1", tc.wantErrCode, got)
			}

			entries := recorded.FilterMessage("dropping record due to permanent payload offload error").All()
			if len(entries) != 1 {
				t.Fatalf("permanent offload drop warning count = %d, want 1 (all=%+v)", len(entries), recorded.All())
			}
			ctxMap := entries[0].ContextMap()
			if gotErrCode, _ := ctxMap["error_code"].(string); gotErrCode != tc.wantErrCode {
				t.Errorf("warning log error_code = %v, want %q", ctxMap["error_code"], tc.wantErrCode)
			}
			if _, hasErr := ctxMap["error"]; hasErr {
				t.Errorf("warning log unexpectedly contains raw error field: %+v", ctxMap)
			}
			encodedFields, err := json.Marshal(ctxMap)
			if err != nil {
				t.Fatalf("marshal log context: %v", err)
			}
			serialized := string(encodedFields)
			forbidden := append([]string{"otel-offload", payloadSHA}, tc.forbiddenExtra...)
			for _, tok := range forbidden {
				if strings.Contains(serialized, tok) {
					t.Errorf("warning log context %s leaked %q", serialized, tok)
				}
			}
		})
	}
}

func TestOffloadHTTP401RetryableAndBoundedHorizon(t *testing.T) {
	const bucket = "auth-retry-bucket"
	payload := strings.Repeat("U", 128)

	startExporterWithGCSHandler := func(
		t *testing.T,
		maxElapsed time.Duration,
		handler stdhttp.HandlerFunc,
	) (exporter.Traces, *bqfake.Server, *sdkmetric.ManualReader) {
		t.Helper()
		gcsSrv := httptest.NewServer(handler)
		t.Cleanup(gcsSrv.Close)

		origNewBlobStore := newBlobStore
		newBlobStore = func(ctx context.Context, _ ...option.ClientOption) (offload.BlobStore, error) {
			return offload.NewGCSBlobStore(
				ctx,
				option.WithEndpoint(gcsSrv.URL),
				option.WithoutAuthentication(),
			)
		}
		t.Cleanup(func() { newBlobStore = origNewBlobStore })

		bqSrv := bqfake.NewServer(t)
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

		cfg := CreateDefaultConfig().(*Config)
		cfg.Project = "my-project"
		cfg.Dataset = "otel"
		cfg.Endpoint.URL = bqSrv.Addr()
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = bucket
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxConcurrency = 1
		cfg.Quarantine.Enabled = true
		cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()
		cfg.BackOffConfig.Enabled = true
		cfg.BackOffConfig.InitialInterval = 15 * time.Millisecond
		cfg.BackOffConfig.MaxInterval = 30 * time.Millisecond
		cfg.BackOffConfig.MaxElapsedTime = maxElapsed

		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate: %v", err)
		}

		set := exportertest.NewNopSettings(metadata.Type)
		set.MeterProvider = mp
		exp, err := CreateTracesExporter(context.Background(), set, cfg)
		if err != nil {
			t.Fatalf("CreateTracesExporter: %v", err)
		}
		if err := exp.Start(context.Background(), componenttest.NewNopHost()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		rootTestShutdownCleanup(t, "traces exporter Shutdown", exp.Shutdown)
		return exp, bqSrv, reader
	}

	t.Run("transient 401 followed by 200 succeeds via exporterhelper retry with zero drops", func(t *testing.T) {
		var attempts, quarantineAttempts atomic.Int32
		exp, bqSrv, reader := startExporterWithGCSHandler(t, 2*time.Second, func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if r.Method != stdhttp.MethodPost || r.URL.Path != "/upload/storage/v1/b/"+bucket+"/o" {
				w.WriteHeader(stdhttp.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Query().Get("name"), "quarantine/") {
				quarantineAttempts.Add(1)
				_, _ = w.Write([]byte(`{"generation":"q-401"}`))
				return
			}
			n := attempts.Add(1)
			if n == 1 {
				w.WriteHeader(stdhttp.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":401,"message":"Invalid Credentials"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"generation":"401200"}`))
		})

		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("prompt", payload)

		if err := exp.ConsumeTraces(context.Background(), td); err != nil {
			t.Fatalf("ConsumeTraces returned %v, want nil after transient 401 retry recovery", err)
		}
		if got := attempts.Load(); got != 2 {
			t.Errorf("primary GCS upload attempts = %d, want 2 (1 transient 401 + 1 successful retry)", got)
		}
		if got := quarantineAttempts.Load(); got != 0 {
			t.Errorf("quarantine GCS upload attempts = %d, want 0", got)
		}
		if got := bqSrv.RowCount("otel_spans"); got != 1 {
			t.Errorf("otel_spans row count = %d, want 1", got)
		}
		if got := bqSrv.RowCount("otel_quarantine"); got != 0 {
			t.Errorf("otel_quarantine row count = %d, want 0", got)
		}
		if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", "offload_permanent"); got != 0 {
			t.Errorf("rejected_rows{reason=offload_permanent} = %d, want 0", got)
		}
		if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_quarantined_rows", "reason", "offload_permanent"); got != 0 {
			t.Errorf("quarantined_rows{reason=offload_permanent} = %d, want 0", got)
		}
		if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_offload_errors", "class", "http_401"); got != 1 {
			t.Errorf("offload_errors{class=http_401} = %d, want 1", got)
		}
		if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_offloaded_payloads"); got != 1 {
			t.Errorf("offloaded_payloads = %d, want 1", got)
		}
	})

	t.Run("persistent 401 terminates cleanly once max_elapsed_time expires", func(t *testing.T) {
		var attempts, quarantineAttempts atomic.Int32
		exp, bqSrv, reader := startExporterWithGCSHandler(t, 150*time.Millisecond, func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if r.Method != stdhttp.MethodPost || r.URL.Path != "/upload/storage/v1/b/"+bucket+"/o" {
				w.WriteHeader(stdhttp.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Query().Get("name"), "quarantine/") {
				quarantineAttempts.Add(1)
				_, _ = w.Write([]byte(`{"generation":"q-401-persist"}`))
				return
			}
			attempts.Add(1)
			w.WriteHeader(stdhttp.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":401,"message":"Expired OAuth2 token"}}`))
		})

		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("prompt", payload)

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		start := time.Now()
		err := exp.ConsumeTraces(ctx, td)
		elapsed := time.Since(start)

		if err == nil {
			t.Fatal("ConsumeTraces succeeded on persistent 401, want retry-horizon error")
		}
		if ctx.Err() != nil {
			t.Fatalf("persistent 401 did not terminate within retry_on_failure.max_elapsed_time (hit outer 3s ctx timeout: %v)", ctx.Err())
		}
		if elapsed > 2*time.Second {
			t.Errorf("persistent 401 took %v, want bounded termination near 150ms max_elapsed_time", elapsed)
		}
		if got := attempts.Load(); got < 2 {
			t.Errorf("primary GCS upload attempts = %d, want >= 2 retries before max_elapsed_time expiry", got)
		}
		if got := quarantineAttempts.Load(); got != 0 {
			t.Errorf("quarantine GCS upload attempts = %d, want 0", got)
		}
		if got := bqSrv.RowCount("otel_spans"); got != 0 {
			t.Errorf("otel_spans row count = %d, want 0", got)
		}
		if got := bqSrv.RowCount("otel_quarantine"); got != 0 {
			t.Errorf("otel_quarantine row count = %d, want 0 (401 is retryable, never quarantined)", got)
		}
		if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", "offload_permanent"); got != 0 {
			t.Errorf("rejected_rows{reason=offload_permanent} = %d, want 0 (401 is retryable, not offload_permanent)", got)
		}
		if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_offload_errors", "class", "http_401"); got < 2 {
			t.Errorf("offload_errors{class=http_401} = %d, want >= 2 (each persistent 401 retry attempt must be recorded)", got)
		}
	})

	t.Run("403 Forbidden remains fail-fast permanent without retrying", func(t *testing.T) {
		var primaryAttempts atomic.Int32
		exp, bqSrv, reader := startExporterWithGCSHandler(t, 2*time.Second, func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if r.Method != stdhttp.MethodPost || r.URL.Path != "/upload/storage/v1/b/"+bucket+"/o" {
				w.WriteHeader(stdhttp.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Query().Get("name"), "quarantine/") {
				_, _ = w.Write([]byte(`{"generation":"q-403"}`))
				return
			}
			primaryAttempts.Add(1)
			w.WriteHeader(stdhttp.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"message":"storage.objects.create denied"}}`))
		})

		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("prompt", payload)

		if err := exp.ConsumeTraces(context.Background(), td); err != nil {
			t.Fatalf("ConsumeTraces returned %v, want nil (403 permanent offload failure routes to quarantine without retry)", err)
		}
		if got := primaryAttempts.Load(); got != 1 {
			t.Errorf("primary 403 upload attempts = %d, want 1 (fail-fast permanent without retry)", got)
		}
		if got := bqSrv.RowCount("otel_spans"); got != 0 {
			t.Errorf("otel_spans row count = %d, want 0", got)
		}
		if got := bqSrv.RowCount("otel_quarantine"); got != 1 {
			t.Errorf("otel_quarantine row count = %d, want 1", got)
		}
		if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", "offload_permanent"); got != 1 {
			t.Errorf("rejected_rows{reason=offload_permanent} = %d, want 1", got)
		}
		if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_quarantined_rows", "reason", "offload_permanent"); got != 1 {
			t.Errorf("quarantined_rows{reason=offload_permanent} = %d, want 1", got)
		}
	})

	t.Run("307 Temporary Redirect remains fail-fast permanent without retrying", func(t *testing.T) {
		var primaryAttempts, redirectTargetHits atomic.Int32
		redirectTargetSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
			redirectTargetHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"generation":"redirected-307"}`))
		}))
		t.Cleanup(redirectTargetSrv.Close)

		handler := func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if r.Method != stdhttp.MethodPost || r.URL.Path != "/upload/storage/v1/b/"+bucket+"/o" {
				w.WriteHeader(stdhttp.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Query().Get("name"), "quarantine/") {
				_, _ = w.Write([]byte(`{"generation":"q-307"}`))
				return
			}
			primaryAttempts.Add(1)
			w.Header().Set("Location", redirectTargetSrv.URL+"/upload/storage/v1/b/"+bucket+"/o")
			w.WriteHeader(stdhttp.StatusTemporaryRedirect)
			_, _ = w.Write([]byte(`{"error":{"code":307,"message":"Temporary Redirect"}}`))
		}
		exp, bqSrv, reader := startExporterWithGCSHandler(t, 2*time.Second, handler)

		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("prompt", payload)

		if err := exp.ConsumeTraces(context.Background(), td); err != nil {
			t.Fatalf(
				"ConsumeTraces returned %v, want nil (307 permanent offload routes to quarantine without retry)",
				err,
			)
		}
		if got := primaryAttempts.Load(); got != 1 {
			t.Errorf("primary 307 upload attempts = %d, want 1 (fail-fast permanent without retry)", got)
		}
		if got := redirectTargetHits.Load(); got != 0 {
			t.Errorf("redirect target hits = %d, want 0 (refused 307 must never be followed)", got)
		}
		if got := bqSrv.RowCount("otel_spans"); got != 0 {
			t.Errorf("otel_spans row count = %d, want 0", got)
		}
		if got := bqSrv.RowCount("otel_quarantine"); got != 1 {
			t.Errorf("otel_quarantine row count = %d, want 1", got)
		}
		const rejectedMetric = "otelcol_exporter_bigquery_rejected_rows"
		if got := metricInt64SumWithAttr(t, reader, rejectedMetric, "reason", "offload_permanent"); got != 1 {
			t.Errorf("rejected_rows{reason=offload_permanent} = %d, want 1", got)
		}
		const quarantinedMetric = "otelcol_exporter_bigquery_quarantined_rows"
		if got := metricInt64SumWithAttr(t, reader, quarantinedMetric, "reason", "offload_permanent"); got != 1 {
			t.Errorf("quarantined_rows{reason=offload_permanent} = %d, want 1", got)
		}
		const offloadErrMetric = "otelcol_exporter_bigquery_offload_errors"
		if got := metricInt64SumWithAttr(t, reader, offloadErrMetric, "class", "invalid_argument"); got != 1 {
			t.Errorf("offload_errors{class=invalid_argument} = %d, want 1", got)
		}
	})

	t.Run("transient 401 on logs offload succeeds via exporterhelper retry with zero drops", func(t *testing.T) {
		var attempts, quarantineAttempts atomic.Int32
		gcsSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if r.Method != stdhttp.MethodPost || r.URL.Path != "/upload/storage/v1/b/"+bucket+"/o" {
				w.WriteHeader(stdhttp.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Query().Get("name"), "quarantine/") {
				quarantineAttempts.Add(1)
				_, _ = w.Write([]byte(`{"generation":"q-401-logs"}`))
				return
			}
			n := attempts.Add(1)
			if n == 1 {
				w.WriteHeader(stdhttp.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":401,"message":"Token refreshing"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"generation":"401201"}`))
		}))
		t.Cleanup(gcsSrv.Close)

		origNewBlobStore := newBlobStore
		newBlobStore = func(ctx context.Context, _ ...option.ClientOption) (offload.BlobStore, error) {
			return offload.NewGCSBlobStore(
				ctx,
				option.WithEndpoint(gcsSrv.URL),
				option.WithoutAuthentication(),
			)
		}
		t.Cleanup(func() { newBlobStore = origNewBlobStore })

		bqSrv := bqfake.NewServer(t)
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

		cfg := CreateDefaultConfig().(*Config)
		cfg.Project = "my-project"
		cfg.Dataset = "otel"
		cfg.Endpoint.URL = bqSrv.Addr()
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = bucket
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxConcurrency = 1
		cfg.Quarantine.Enabled = true
		cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()
		cfg.BackOffConfig.Enabled = true
		cfg.BackOffConfig.InitialInterval = 15 * time.Millisecond
		cfg.BackOffConfig.MaxInterval = 30 * time.Millisecond
		cfg.BackOffConfig.MaxElapsedTime = 2 * time.Second

		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate: %v", err)
		}

		set := exportertest.NewNopSettings(metadata.Type)
		set.MeterProvider = mp
		logsExp, err := CreateLogsExporter(context.Background(), set, cfg)
		if err != nil {
			t.Fatalf("CreateLogsExporter: %v", err)
		}
		if err := logsExp.Start(context.Background(), componenttest.NewNopHost()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		rootTestShutdownCleanup(t, "logs exporter Shutdown", logsExp.Shutdown)

		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(1_700_000_000_000_000_000)
		lr.Body().SetStr(payload)

		if err := logsExp.ConsumeLogs(context.Background(), ld); err != nil {
			t.Fatalf("ConsumeLogs returned %v, want nil after transient 401 retry recovery", err)
		}
		if got := attempts.Load(); got != 2 {
			t.Errorf("primary GCS log upload attempts = %d, want 2", got)
		}
		if got := quarantineAttempts.Load(); got != 0 {
			t.Errorf("quarantine GCS log upload attempts = %d, want 0", got)
		}
		if got := bqSrv.RowCount("otel_logs"); got != 1 {
			t.Errorf("otel_logs row count = %d, want 1", got)
		}
		if got := bqSrv.RowCount("otel_quarantine"); got != 0 {
			t.Errorf("otel_quarantine row count = %d, want 0", got)
		}
		if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", "offload_permanent"); got != 0 {
			t.Errorf("rejected_rows{reason=offload_permanent} = %d, want 0", got)
		}
		if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_offload_errors", "class", "http_401"); got != 1 {
			t.Errorf("offload_errors{class=http_401} = %d, want 1", got)
		}
		if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_offloaded_payloads"); got != 1 {
			t.Errorf("offloaded_payloads = %d, want 1", got)
		}
	})
}
