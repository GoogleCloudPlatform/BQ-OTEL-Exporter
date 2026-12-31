// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"io"
	stdhttp "net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/pdata/plog"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.uber.org/zap"
	"google.golang.org/api/option"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

func TestExporterOffloadRepeated412SkipsQuarantineReupload(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	truncatedJSON412 := `{"error":{"code":412,"message":"Precondition Failed","errors":[{"domain":"global","reason":"conditionNotMet","message":"Precondition Failed"}]}}` +
		strings.Repeat(" ", 65*1024)
	cases := []struct {
		name        string
		contentType string
		body412     string
	}{
		{
			name:        "proxy_html_412",
			contentType: "text/html",
			body412:     "<html><body>412 Precondition Failed</body></html>",
		},
		{
			name:        "truncated_over_64kib_json_412",
			contentType: "application/json",
			body412:     truncatedJSON412,
		},
	}

	for _, tc := range cases {
		for _, conc := range []int{1, 2} {
			for _, signal := range []string{"traces", "logs"} {
				subName := tc.name + "_" + signal
				if conc > 1 {
					subName += "_deferred_quarantine"
				} else {
					subName += "_inline_quarantine"
				}
				t.Run(subName, func(t *testing.T) {
					const bucket = "repeated-412-bucket"
					var postCalls, getCalls, quarantinePostCalls atomic.Int32
					srv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
						switch {
						case r.Method == stdhttp.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o":
							_, _ = io.ReadAll(r.Body)
							postCalls.Add(1)
							if strings.Contains(r.URL.Query().Get("name"), "quarantine/") {
								quarantinePostCalls.Add(1)
							}
							w.Header().Set("Content-Type", tc.contentType)
							w.WriteHeader(stdhttp.StatusPreconditionFailed)
							_, _ = io.WriteString(w, tc.body412)
						case r.Method == stdhttp.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/"+bucket+"/o/"):
							getCalls.Add(1)
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(stdhttp.StatusNotFound)
							_, _ = io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
						default:
							w.WriteHeader(stdhttp.StatusMethodNotAllowed)
						}
					}))
					defer srv.Close()

					store, err := offload.NewGCSBlobStore(
						t.Context(),
						option.WithEndpoint(srv.URL),
						option.WithoutAuthentication(),
					)
					if err != nil {
						t.Fatalf("NewGCSBlobStore: %v", err)
					}
					t.Cleanup(func() { _ = store.Close() })

					reader := sdkmetric.NewManualReader()
					mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
					rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

					cfg := validConfig()
					cfg.Offload.Enabled = true
					cfg.Offload.Bucket = bucket
					cfg.Offload.MinBytes = 64
					cfg.Offload.MaxConcurrency = conc
					cfg.Quarantine.Enabled = true
					cfg.Quarantine.MaxRawPayloadBytes = 256

					telSettings := component.TelemetrySettings{
						Logger:        zap.NewNop(),
						MeterProvider: mp,
					}
					oversizePayload := strings.Repeat("oversize-telemetry-payload-", 24)

					primary := &fakeAppender{}
					var quarantined *recordingEncoder

					if signal == "traces" {
						e, err := newTracesExporter(telSettings, cfg)
						if err != nil {
							t.Fatal(err)
						}
						e.offloader.SetStore(store)
						enc, err := protoenc.New(schema.SpansTableSchema())
						if err != nil {
							t.Fatal(err)
						}
						e.enc = enc
						e.writer = primary
						quarantined, _ = withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

						td := newTestTraces(1)
						td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("prompt", oversizePayload)
						if err := e.pushTraceData(context.Background(), td); err != nil {
							t.Fatalf("pushTraceData() error = %v, want nil (quarantined)", err)
						}
					} else {
						e, err := newLogsExporter(telSettings, cfg)
						if err != nil {
							t.Fatal(err)
						}
						e.offloader.SetStore(store)
						enc, err := protoenc.New(schema.LogsTableSchema())
						if err != nil {
							t.Fatal(err)
						}
						e.enc = enc
						e.writer = primary
						quarantined, _ = withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

						ld := plog.NewLogs()
						lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
						lr.Body().SetStr(oversizePayload)
						if err := e.pushLogData(context.Background(), ld); err != nil {
							t.Fatalf("pushLogData() error = %v, want nil (quarantined)", err)
						}
					}

					if primary.appended != 0 {
						t.Fatalf("primary appends = %d, want 0", primary.appended)
					}
					if gotQPosts := quarantinePostCalls.Load(); gotQPosts != 0 {
						t.Fatalf("quarantine GCS POST calls = %d, want 0 (OffloadQuarantine must be skipped)", gotQPosts)
					}
					if gotPosts, gotGets := postCalls.Load(), getCalls.Load(); gotPosts != 2 || gotGets != 2 {
						t.Fatalf("GCS calls = (POST=%d, GET=%d), want (2, 2) with no OffloadQuarantine re-upload", gotPosts, gotGets)
					}
					if len(quarantined.rows) != 1 {
						t.Fatalf("quarantine rows = %d, want 1", len(quarantined.rows))
					}
					row := quarantined.rows[0]
					if got := row["error_code"]; got != "OFFLOAD_PERMANENT" {
						t.Errorf("quarantine error_code = %v, want OFFLOAD_PERMANENT", got)
					}
					if got := row["payload_ref"]; got != nil {
						t.Errorf("quarantine payload_ref = %v, want nil", got)
					}
					rawPayload, _ := row["raw_payload"].(string)
					if rawPayload == "" {
						t.Errorf("quarantine raw_payload is empty, want inline fallback payload")
					}
					errMsg, _ := row["error_message"].(string)
					if !strings.Contains(errMsg, "offload_permanent: http_4xx") || strings.Contains(errMsg, "http_404") {
						t.Errorf("quarantine error_message = %q, want http_4xx without http_404", errMsg)
					}
					if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_offload_errors", "class", "http_4xx"); got != 1 {
						t.Errorf("offload_errors{class=http_4xx} = %d, want 1", got)
					}
					if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_offload_errors", "class", "http_404"); got != 0 {
						t.Errorf("offload_errors{class=http_404} = %d, want 0", got)
					}
					if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", "offload_permanent"); got != 1 {
						t.Errorf("rejected_rows{reason=offload_permanent} = %d, want 1", got)
					}
					if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_quarantined_rows", "reason", "offload_permanent"); got != 1 {
						t.Errorf("quarantined_rows{reason=offload_permanent} = %d, want 1", got)
					}
				})
			}
		}
	}
}
