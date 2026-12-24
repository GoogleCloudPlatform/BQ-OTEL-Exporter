// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/descriptorpb"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func TestBuildLiveRESTClientOptionsSanitizesCredentialAndAuthErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	assertNoLeaks := func(t *testing.T, note string, secrets []string) {
		t.Helper()
		for _, sec := range secrets {
			if strings.Contains(note, sec) {
				t.Fatalf("sanitized error/report leaked %q:\n%s", sec, note)
			}
		}
		rep := &BenchmarkReport{
			Config: RunnerConfig{Mode: ModeLive},
			Results: []SignalResult{{
				Signal:     "logs",
				Mode:       ModeLive,
				ByteLayers: &ByteLayersSummary{ProtoRowsBytesPerRow: 100, BQStorageQueryNote: note},
			}},
		}
		rawJSON, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		md := FormatMarkdown(rep)
		for _, sec := range secrets {
			if strings.Contains(string(rawJSON), sec) {
				t.Fatalf("JSON report leaked %q:\n%s", sec, string(rawJSON))
			}
			if strings.Contains(md, sec) {
				t.Fatalf("Markdown report leaked %q:\n%s", sec, md)
			}
		}
	}

	t.Run("PastedJSONInCredentialsFileNeverLeaksPathOrPayload", func(t *testing.T) {
		pastedShort := `{"type":"service_account","private_key":"SECRET_KEY_MARKER_SHORT"}`
		pastedLong := fmt.Sprintf(`{"type":"service_account","private_key":"SECRET_KEY_MARKER_LONG_%s"}`, strings.Repeat("A", 320))
		missingPath := filepath.Join(t.TempDir(), "missing-creds-SECRET_PATH_MARKER.json")
		for _, tc := range []struct {
			name        string
			fileVal     string
			secrets     []string
			wantTarget  error
			posixTarget error
		}{
			{
				name:    "ShortNonexistentPathPreservesErrno",
				fileVal: pastedShort,
				secrets: []string{"SECRET_KEY_MARKER_SHORT", "private_key", "service_account"},
			},
			{
				name:        "LongPastedJSONPreservesErrno",
				fileVal:     pastedLong,
				secrets:     []string{"SECRET_KEY_MARKER_LONG", "private_key", "service_account"},
				posixTarget: syscall.ENAMETOOLONG,
			},
			{
				name:       "RegularMissingFilePreservesNotExist",
				fileVal:    missingPath,
				secrets:    []string{missingPath, "SECRET_PATH_MARKER"},
				wantTarget: os.ErrNotExist,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, readErr := os.ReadFile(tc.fileVal)
				var pathErr *os.PathError
				if !errors.As(readErr, &pathErr) || pathErr.Err == nil {
					t.Fatalf("expected *os.PathError from os.ReadFile(%q), got %v", tc.fileVal, readErr)
				}
				wantErr := pathErr.Err.Error()

				creds := &bigqueryexporter.CredentialsConfig{
					File: tc.fileVal,
				}
				_, _, err := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, "", creds)
				if err == nil {
					t.Fatal("expected buildLiveRESTClientOptions error, got nil")
				}
				if !strings.Contains(err.Error(), "credentials.file") || !strings.Contains(err.Error(), wantErr) {
					t.Fatalf("err = %q, want credentials.file and %q", err.Error(), wantErr)
				}
				if tc.wantTarget != nil && !errors.Is(err, tc.wantTarget) {
					t.Fatalf("err = %v, want errors.Is(_, %v)", err, tc.wantTarget)
				}
				if tc.posixTarget != nil && runtime.GOOS != "windows" && !errors.Is(err, tc.posixTarget) {
					t.Fatalf("err = %v, want errors.Is(_, %v) on %s", err, tc.posixTarget, runtime.GOOS)
				}
				assertNoLeaks(t, err.Error(), tc.secrets)

				layers := &ByteLayersSummary{ProtoRowsBytesPerRow: 100}
				populateLiveTableStorageWithCollectorOptions(
					ctx,
					RunnerConfig{Mode: ModeLive, ProjectID: "p", DatasetID: "d", Location: "US"},
					"otel_logs",
					nil,
					creds,
					layers,
				)
				if !strings.Contains(layers.BQStorageQueryNote, "credentials.file") || !strings.Contains(layers.BQStorageQueryNote, wantErr) {
					t.Fatalf("BQStorageQueryNote = %q, want credentials.file and %q", layers.BQStorageQueryNote, wantErr)
				}
				assertNoLeaks(t, layers.BQStorageQueryNote, tc.secrets)
			})
		}
	})

	t.Run("InvalidFileContentsNeverLeakPathOrContents", func(t *testing.T) {
		badJSONPath := filepath.Join(t.TempDir(), "secret-creds-path.json")
		if err := os.WriteFile(badJSONPath, []byte(`{bad_secret_token`), 0o600); err != nil {
			t.Fatalf("write bad json: %v", err)
		}
		_, _, err := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, "", &bigqueryexporter.CredentialsConfig{File: badJSONPath})
		if err == nil || !strings.Contains(err.Error(), "parsing credentials.file: invalid JSON") {
			t.Fatalf("err = %v, want parsing credentials.file: invalid JSON", err)
		}
		assertNoLeaks(t, err.Error(), []string{badJSONPath, "secret-creds-path", "bad_secret_token"})

		badTypePath := filepath.Join(t.TempDir(), "secret-type-path.json")
		if err := os.WriteFile(badTypePath, []byte(`{"type":"UNSUPPORTED_FILE_TYPE_SECRET"}`), 0o600); err != nil {
			t.Fatalf("write bad type: %v", err)
		}
		_, _, err = buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, "", &bigqueryexporter.CredentialsConfig{File: badTypePath})
		if err == nil || !strings.Contains(err.Error(), "loading credentials.file: unsupported credentials type") {
			t.Fatalf("err = %v, want loading credentials.file: unsupported credentials type", err)
		}
		assertNoLeaks(t, err.Error(), []string{badTypePath, "secret-type-path", "UNSUPPORTED_FILE_TYPE_SECRET"})
	})

	t.Run("InlineJSONAndImpersonationErrorsNeverLeakSecretsOrIdentities", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			creds   *bigqueryexporter.CredentialsConfig
			wantSub string
			secrets []string
		}{
			{
				name:    "InvalidJSON",
				creds:   &bigqueryexporter.CredentialsConfig{JSON: configopaque.String(`{"secret_field": BAD_RAW_SECRET}`)},
				wantSub: "loading credentials.json: invalid JSON",
				secrets: []string{"BAD_RAW_SECRET", "secret_field"},
			},
			{
				name:    "UnsupportedType",
				creds:   &bigqueryexporter.CredentialsConfig{JSON: configopaque.String(`{"type":"SECRET_CUSTOM_TYPE_MARKER"}`)},
				wantSub: "loading credentials.json: unsupported credentials type",
				secrets: []string{"SECRET_CUSTOM_TYPE_MARKER"},
			},
			{
				name:    "RejectedExternalAccountJSON",
				creds:   &bigqueryexporter.CredentialsConfig{JSON: configopaque.String(`{"type":"external_account","audience":"SECRET_AUD_MARKER"}`)},
				wantSub: "loading credentials.json: invalid or rejected credentials",
				secrets: []string{"SECRET_AUD_MARKER", "external_account"},
			},
			{
				name:    "RejectedServiceAccountPEMInNewClient",
				creds:   &bigqueryexporter.CredentialsConfig{JSON: configopaque.String(`{"type":"service_account","client_email":"sa@example.invalid","client_id":"SECRET_CLIENT_ID_MARKER","private_key":"invalid-pem"}`)},
				wantSub: "INFORMATION_SCHEMA.TABLE_STORAGE client error:",
				secrets: []string{"SECRET_CLIENT_ID_MARKER", "invalid-pem", "sa@example.invalid", "service_account"},
			},
			{
				name:    "ImpersonateServiceAccount",
				creds:   &bigqueryexporter.CredentialsConfig{ImpersonateServiceAccount: "sa-secret@example.invalid"},
				wantSub: "loading credentials.impersonate_service_account:",
				secrets: []string{"sa-secret@example.invalid", "example.invalid"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.name == "ImpersonateServiceAccount" {
					t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing-adc-secret.json"))
					t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")
					tc.secrets = append(tc.secrets, "missing-adc-secret")
				}
				layers := &ByteLayersSummary{ProtoRowsBytesPerRow: 100}
				populateLiveTableStorageWithCollectorOptions(
					ctx,
					RunnerConfig{Mode: ModeLive, ProjectID: "p", DatasetID: "d", Location: "US"},
					"otel_logs",
					nil,
					tc.creds,
					layers,
				)
				if !strings.Contains(layers.BQStorageQueryNote, tc.wantSub) {
					t.Fatalf("BQStorageQueryNote = %q, want substring %q", layers.BQStorageQueryNote, tc.wantSub)
				}
				assertNoLeaks(t, layers.BQStorageQueryNote, tc.secrets)
			})
		}
	})

	t.Run("PoisonedADCAndHTTPErrorBodiesNeverLeakIntoBQStorageQueryNote", func(t *testing.T) {
		badADC := filepath.Join(t.TempDir(), "poisoned-adc-secret-path.json")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", badADC)
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

		layers := &ByteLayersSummary{ProtoRowsBytesPerRow: 100}
		populateLiveTableStorageWithCollectorOptions(
			ctx,
			RunnerConfig{Mode: ModeLive, ProjectID: "p", DatasetID: "d", Location: "US"},
			"otel_logs",
			nil,
			nil,
			layers,
		)
		if !strings.Contains(layers.BQStorageQueryNote, "INFORMATION_SCHEMA.TABLE_STORAGE client error:") {
			t.Fatalf("BQStorageQueryNote = %q, want client error note", layers.BQStorageQueryNote)
		}
		assertNoLeaks(t, layers.BQStorageQueryNote, []string{badADC, "poisoned-adc-secret-path"})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"message":"SECRET_SERVER_BODY_LEAK https://secret-token.invalid/?access_token=abc"}}`))
		}))
		defer srv.Close()

		httpLayers := &ByteLayersSummary{ProtoRowsBytesPerRow: 100}
		populateLiveTableStorage(
			ctx,
			RunnerConfig{
				Mode:      ModeLive,
				ProjectID: "p",
				DatasetID: "d",
				Location:  "US",
				ClientOptions: []option.ClientOption{
					option.WithEndpoint(srv.URL + "/bigquery/v2/"),
					option.WithoutAuthentication(),
				},
			},
			"otel_logs",
			httpLayers,
		)
		if !strings.Contains(httpLayers.BQStorageQueryNote, "HTTP 403") {
			t.Fatalf("BQStorageQueryNote = %q, want 'HTTP 403'", httpLayers.BQStorageQueryNote)
		}
		assertNoLeaks(t, httpLayers.BQStorageQueryNote, []string{"SECRET_SERVER_BODY_LEAK", "secret-token.invalid", "access_token=abc"})
	})
}

func TestBuildLiveRESTClientOptionsWithoutAuthIgnoresPoisonedADC(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	badADC := filepath.Join(t.TempDir(), "bad-adc-should-not-read.json")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", badADC)
	t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

	var gotAuthHeaders []string
	var mu sync.Mutex
	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuthHeaders = append(gotAuthHeaders, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/test_ds"):
			_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
				DatasetReference: &bigqueryapi.DatasetReference{ProjectId: "test-proj", DatasetId: "test_ds"},
				Location:         "US",
			})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/queries"):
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
					{V: "100"}, {V: "20000"}, {V: "5000"}, {V: "0"}, {V: "1000"}, {V: "500"},
				}}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer adminSrv.Close()

	layers := &ByteLayersSummary{ProtoRowsBytesPerRow: 100}
	populateLiveTableStorageWithCollectorOptions(
		ctx,
		RunnerConfig{Mode: ModeLive, ProjectID: "test-proj", DatasetID: "test_ds"},
		"otel_logs",
		&bigqueryexporter.EndpointConfig{
			URL:                   "127.0.0.1:44321",
			AdminURL:              adminSrv.URL + "/bigquery/v2/",
			Insecure:              true,
			WithoutAuthentication: true,
		},
		&bigqueryexporter.CredentialsConfig{
			File: badADC,
		},
		layers,
	)
	if layers.BQStorageQueryNote != "" || layers.BQTotalRows != 100 || layers.BQLogicalBytes != 20000 {
		t.Fatalf("unexpected TABLE_STORAGE result: %+v", layers)
	}
	mu.Lock()
	headers := slices.Clone(gotAuthHeaders)
	mu.Unlock()
	if len(headers) < 2 {
		t.Fatalf("expected >= 2 REST calls (dataset metadata + query), got %d", len(headers))
	}
	for i, authHdr := range headers {
		if authHdr != "" {
			t.Fatalf("REST call %d unexpectedly sent Authorization header %q under without_authentication=true", i, authHdr)
		}
	}
}

func findProtoFieldNumber(t *testing.T, desc *descriptorpb.DescriptorProto, name string) protowire.Number {
	t.Helper()
	for _, f := range desc.GetField() {
		if f.GetName() == name {
			return protowire.Number(f.GetNumber())
		}
	}
	t.Fatalf("field %q not found in descriptor %s", name, desc.GetName())
	return 0
}

func bumpProtoVarintField(t *testing.T, raw []byte, targetNum protowire.Number, delta int64) []byte {
	t.Helper()
	var out []byte
	found := false
	b := raw
	for len(b) > 0 {
		num, typ, tagLen := protowire.ConsumeTag(b)
		if tagLen < 0 {
			t.Fatalf("protowire.ConsumeTag: %v", protowire.ParseError(tagLen))
		}
		valLen := protowire.ConsumeFieldValue(num, typ, b[tagLen:])
		if valLen < 0 {
			t.Fatalf("protowire.ConsumeFieldValue: %v", protowire.ParseError(valLen))
		}
		fieldBytes := b[:tagLen+valLen]
		b = b[tagLen+valLen:]
		if num == targetNum && typ == protowire.VarintType {
			v, vLen := protowire.ConsumeVarint(fieldBytes[tagLen:])
			if vLen < 0 {
				t.Fatalf("protowire.ConsumeVarint: %v", protowire.ParseError(vLen))
			}
			out = protowire.AppendTag(out, num, protowire.VarintType)
			out = protowire.AppendVarint(out, uint64(int64(v)+delta))
			found = true
			continue
		}
		out = append(out, fieldBytes...)
	}
	if !found {
		out = protowire.AppendTag(out, targetNum, protowire.VarintType)
		out = protowire.AppendVarint(out, uint64(DefaultBaseTime.UnixNano()+delta))
	}
	return out
}

func encodeRogueSubstitutionLogRow(t *testing.T, logEnc *protoenc.Encoder, insertID string) []byte {
	t.Helper()
	rogueTS := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	raw, err := logEnc.Encode(transform.Row{
		"timestamp":               rogueTS.UnixMicro(),
		"timestamp_source":        "event",
		"time_unix_nano":          rogueTS.UnixNano(),
		"observed_time_unix_nano": rogueTS.UnixNano(),
		"receive_time":            rogueTS.UnixMicro(),
		"receive_time_unix_nano":  rogueTS.UnixNano(),
		"severity_number":         int64(9),
		"service_name":            "rogue-service",
		"log_name":                "rogue-log",
		"insert_id":               insertID,
		"body":                    `"rogue"`,
	})
	if err != nil {
		t.Fatalf("encode rogue log row: %v", err)
	}
	return raw
}

func TestModeBQFakeObservedTimeReplayAndSubstitutionFailsLossless(t *testing.T) {
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	obsFieldNum := findProtoFieldNumber(t, logEnc.Descriptor(), "observed_time_unix_nano")

	for _, upstreamInsertID := range []bool{true, false} {
		t.Run(fmt.Sprintf("ObservedTimeReplay_upstreamInsertID=%t", upstreamInsertID), func(t *testing.T) {
			fakeSrv := bqfake.NewServer(t)
			fakeSrv.SetDiscardRows(true)
			fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
				if table == "otel_logs" && len(serialized) == 4 {
					mut := slices.Clone(serialized)
					mut[3] = bumpProtoVarintField(t, serialized[0], obsFieldNum, 1_000_000)
					return mut
				}
				return serialized
			})

			cfg := RunnerConfig{
				Mode:             ModeBQFake,
				Signals:          []string{"logs"},
				WorkloadProfile:  WorkloadProfileAccessLogs,
				Workers:          1,
				BatchSize:        4,
				maxBatches:       1,
				Duration:         5 * time.Second,
				UpstreamInsertID: upstreamInsertID,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			if hardErr != nil {
				t.Fatalf("runSingleSignalWithFake hardErr = %v, want nil", hardErr)
			}
			if res.RecordsSubmitted != 4 || res.Telemetry.AcknowledgedRows != 4 {
				t.Fatalf("submitted=%d acked=%d, want 4/4", res.RecordsSubmitted, res.Telemetry.AcknowledgedRows)
			}
			if !res.UniqueDeliveryVerified || res.DeliveredRows != 3 || res.Telemetry.ReplayedRows != 1 {
				t.Fatalf("verified=%v delivered=%d replayed=%d, want true/3/1",
					res.UniqueDeliveryVerified, res.DeliveredRows, res.Telemetry.ReplayedRows)
			}
			if res.MissingRows != 1 || res.UnexpectedRows != 0 {
				t.Fatalf("missing=%d unexpected=%d, want 1/0", res.MissingRows, res.UnexpectedRows)
			}
			lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
			if lossErr == nil || !strings.Contains(lossErr.Error(), "delivered=3") || !strings.Contains(lossErr.Error(), "replayed=1") || !strings.Contains(lossErr.Error(), "missing=1") {
				t.Fatalf("checkSignalResultLossless = %v, want delivered=3, replayed=1, missing=1", lossErr)
			}
		})

		t.Run(fmt.Sprintf("RowSubstitution_upstreamInsertID=%t", upstreamInsertID), func(t *testing.T) {
			fakeSrv := bqfake.NewServer(t)
			fakeSrv.SetDiscardRows(true)
			rogueInsertID := "rogue-subst-99"
			if !upstreamInsertID {
				rogueInsertID = "id1:0000000000000000"
			}
			rogueRow := encodeRogueSubstitutionLogRow(t, logEnc, rogueInsertID)
			fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
				if table == "otel_logs" && len(serialized) == 4 {
					mut := slices.Clone(serialized)
					mut[3] = rogueRow
					return mut
				}
				return serialized
			})

			cfg := RunnerConfig{
				Mode:             ModeBQFake,
				Signals:          []string{"logs"},
				WorkloadProfile:  WorkloadProfileAccessLogs,
				Workers:          1,
				BatchSize:        4,
				maxBatches:       1,
				Duration:         5 * time.Second,
				UpstreamInsertID: upstreamInsertID,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			if hardErr != nil {
				t.Fatalf("runSingleSignalWithFake hardErr = %v, want nil", hardErr)
			}
			if res.RecordsSubmitted != 4 || res.Telemetry.AcknowledgedRows != 4 || res.DeliveredRows != 4 || res.Telemetry.ReplayedRows != 0 {
				t.Fatalf("submitted=%d acked=%d delivered=%d replayed=%d, want 4/4/4/0",
					res.RecordsSubmitted, res.Telemetry.AcknowledgedRows, res.DeliveredRows, res.Telemetry.ReplayedRows)
			}
			if res.MissingRows != 1 || res.UnexpectedRows != 1 {
				t.Fatalf("missing=%d unexpected=%d, want 1/1", res.MissingRows, res.UnexpectedRows)
			}
			lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
			if lossErr == nil || !strings.Contains(lossErr.Error(), "missing=1") || !strings.Contains(lossErr.Error(), "unexpected=1") {
				t.Fatalf("checkSignalResultLossless = %v, want missing=1, unexpected=1", lossErr)
			}
		})
	}
}

func mutateProtoStringField(t *testing.T, raw []byte, targetNum protowire.Number, transformFn func(string) string) []byte {
	t.Helper()
	var out []byte
	found := false
	b := raw
	for len(b) > 0 {
		num, typ, tagLen := protowire.ConsumeTag(b)
		if tagLen < 0 {
			t.Fatalf("protowire.ConsumeTag: %v", protowire.ParseError(tagLen))
		}
		valLen := protowire.ConsumeFieldValue(num, typ, b[tagLen:])
		if valLen < 0 {
			t.Fatalf("protowire.ConsumeFieldValue: %v", protowire.ParseError(valLen))
		}
		fieldBytes := b[:tagLen+valLen]
		b = b[tagLen+valLen:]
		if num == targetNum && typ == protowire.BytesType {
			s, sLen := protowire.ConsumeString(fieldBytes[tagLen:])
			if sLen < 0 {
				t.Fatalf("protowire.ConsumeString: %v", protowire.ParseError(sLen))
			}
			out = protowire.AppendTag(out, num, protowire.BytesType)
			out = protowire.AppendString(out, transformFn(s))
			found = true
			continue
		}
		out = append(out, fieldBytes...)
	}
	if !found {
		t.Fatalf("string field %d not present in serialized row", targetNum)
	}
	return out
}

func flipLastTagChar(s string) string {
	if s == "" {
		return "mutated"
	}
	b := []byte(s)
	if b[len(b)-1] == '0' {
		b[len(b)-1] = '1'
	} else {
		b[len(b)-1] = '0'
	}
	return string(b)
}

func TestModeBQFakeMutatedInsertIDAndMetricFingerprintFailsLossless(t *testing.T) {
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	insertIDFieldNum := findProtoFieldNumber(t, logEnc.Descriptor(), "insert_id")

	metricEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(MetricsTableSchema): %v", err)
	}
	fpFieldNum := findProtoFieldNumber(t, metricEnc.Descriptor(), "point_fingerprint")

	for _, redaction := range []bool{false, true} {
		t.Run(fmt.Sprintf("MutatedSynthesizedInsertID_redaction=%t", redaction), func(t *testing.T) {
			fakeSrv := bqfake.NewServer(t)
			fakeSrv.SetDiscardRows(true)
			fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
				if table == "otel_logs" && len(serialized) == 4 {
					mut := slices.Clone(serialized)
					mut[3] = mutateProtoStringField(t, serialized[3], insertIDFieldNum, flipLastTagChar)
					return mut
				}
				return serialized
			})

			cfg := RunnerConfig{
				Mode:             ModeBQFake,
				Signals:          []string{"logs"},
				WorkloadProfile:  WorkloadProfileAccessLogs,
				Workers:          1,
				BatchSize:        4,
				maxBatches:       1,
				Duration:         5 * time.Second,
				Redaction:        redaction,
				UpstreamInsertID: false,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			if hardErr != nil {
				t.Fatalf("runSingleSignalWithFake hardErr = %v, want nil", hardErr)
			}
			if res.DeliveredRows != 4 || res.Telemetry.ReplayedRows != 0 {
				t.Fatalf("delivered=%d replayed=%d, want 4/0", res.DeliveredRows, res.Telemetry.ReplayedRows)
			}
			if res.MissingRows != 1 || res.UnexpectedRows != 1 {
				t.Fatalf("missing=%d unexpected=%d, want 1/1", res.MissingRows, res.UnexpectedRows)
			}
			lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
			if lossErr == nil || !strings.Contains(lossErr.Error(), "missing=1") || !strings.Contains(lossErr.Error(), "unexpected=1") {
				t.Fatalf("checkSignalResultLossless = %v, want missing=1, unexpected=1", lossErr)
			}
		})

		t.Run(fmt.Sprintf("MutatedMetricPointFingerprint_redaction=%t", redaction), func(t *testing.T) {
			fakeSrv := bqfake.NewServer(t)
			fakeSrv.SetDiscardRows(true)
			fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
				if table == "otel_metrics" && len(serialized) == 4 {
					mut := slices.Clone(serialized)
					mut[3] = mutateProtoStringField(t, serialized[3], fpFieldNum, flipLastTagChar)
					return mut
				}
				return serialized
			})

			cfg := RunnerConfig{
				Mode:       ModeBQFake,
				Signals:    []string{"metrics"},
				Workers:    1,
				BatchSize:  4,
				maxBatches: 1,
				Duration:   5 * time.Second,
				Redaction:  redaction,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "metrics", fakeSrv)
			if hardErr != nil {
				t.Fatalf("runSingleSignalWithFake hardErr = %v, want nil", hardErr)
			}
			if res.DeliveredRows != 4 || res.Telemetry.ReplayedRows != 0 {
				t.Fatalf("delivered=%d replayed=%d, want 4/0", res.DeliveredRows, res.Telemetry.ReplayedRows)
			}
			if res.MissingRows != 1 || res.UnexpectedRows != 1 {
				t.Fatalf("missing=%d unexpected=%d, want 1/1", res.MissingRows, res.UnexpectedRows)
			}
			lossErr := checkSignalResultLossless(cfg, "metrics", res, softErr)
			if lossErr == nil || !strings.Contains(lossErr.Error(), "missing=1") || !strings.Contains(lossErr.Error(), "unexpected=1") {
				t.Fatalf("checkSignalResultLossless = %v, want missing=1, unexpected=1", lossErr)
			}
		})
	}
}

func TestCheckSignalResultLosslessRejectsExtraAcksWithoutFaultInjection(t *testing.T) {
	t.Parallel()
	baseRes := SignalResult{
		Signal:                 "logs",
		Mode:                   ModeCollector,
		BatchesAttempted:       1,
		BatchesSucceeded:       1,
		RecordsSubmitted:       4,
		DeliveredRows:          4,
		UniqueDeliveryVerified: true,
		Latency:                LatencySummary{Samples: 1},
		Telemetry: TelemetrySnapshot{
			AcknowledgedRows: 5,
			ReplayedRows:     0,
		},
	}

	for _, verified := range []bool{true, false} {
		for _, mode := range []string{ModeCollector, ModeBQFake} {
			res := baseRes
			res.UniqueDeliveryVerified = verified
			res.Mode = mode
			cfg := RunnerConfig{Mode: mode, Signals: []string{"logs"}}
			err := checkSignalResultLossless(cfg, "logs", res, nil)
			if err == nil || !strings.Contains(err.Error(), "acked=5") {
				t.Fatalf("verified=%v mode=%s: checkSignalResultLossless = %v, want strict mismatch error citing acked=5", verified, mode, err)
			}

			okRes := res
			okRes.Telemetry.AcknowledgedRows = 4
			if okErr := checkSignalResultLossless(cfg, "logs", okRes, nil); okErr != nil {
				t.Fatalf("verified=%v mode=%s: expected nil when acked==submitted==4, got %v", verified, mode, okErr)
			}
		}
	}

	// With fault simulation ON and UniqueDeliveryVerified=true, acked must be bounded to [submitted, delivered+replayed].
	faultCfg := RunnerConfig{Mode: ModeCollector, Signals: []string{"logs"}, SimulateThrottleEvery: 1}
	extraAckNoReplay := baseRes
	extraAckNoReplay.UniqueDeliveryVerified = true
	if err := checkSignalResultLossless(faultCfg, "logs", extraAckNoReplay, nil); err == nil || !strings.Contains(err.Error(), "acked=5") {
		t.Fatalf("FaultSimExtraAckWithoutReplay: checkSignalResultLossless = %v, want strict mismatch citing acked=5", err)
	}

	underAck := baseRes
	underAck.UniqueDeliveryVerified = true
	underAck.Telemetry.AcknowledgedRows = 3
	underAck.Telemetry.ReplayedRows = 1
	if err := checkSignalResultLossless(faultCfg, "logs", underAck, nil); err == nil || !strings.Contains(err.Error(), "acked=3") {
		t.Fatalf("FaultSimUnderAck: checkSignalResultLossless = %v, want strict mismatch citing acked=3", err)
	}

	withinCommitsUnobserved := baseRes
	withinCommitsUnobserved.UniqueDeliveryVerified = true
	withinCommitsUnobserved.Telemetry.AcknowledgedRows = 5
	withinCommitsUnobserved.Telemetry.ReplayedRows = 1
	if err := checkSignalResultLossless(faultCfg, "logs", withinCommitsUnobserved, nil); err == nil {
		t.Fatal("FaultSimAckWithinRawCommits(retries=0, uncertain=0): unexpected nil error")
	}

	withinCommits := withinCommitsUnobserved
	withinCommits.ObservedUncertainCommitFaults = 1
	withinCommits.ObservedUncertainCommitRows = 1
	withinCommits.Telemetry.Retries = 1
	if err := checkSignalResultLossless(faultCfg, "logs", withinCommits, nil); err != nil {
		t.Fatalf("FaultSimAckWithinRawCommits: unexpected error %v", err)
	}
}

func TestWarmupReplayInSteadyStateFailsStrictGateWithFaultSim(t *testing.T) {
	for _, signal := range []string{"traces", "logs", "metrics"} {
		t.Run(signal, func(t *testing.T) {
			fakeSrv := bqfake.NewServer(t)
			fakeSrv.SetDiscardRows(true)

			var (
				mu            sync.Mutex
				savedWarmup   []byte
				warmupSeqSeen atomic.Bool
				inSteady      atomic.Bool
				injected      atomic.Bool
			)
			fakeSrv.SetBeforeCommitHook(func(_ string, serialized [][]byte) [][]byte {
				if len(serialized) == 0 {
					return serialized
				}
				mu.Lock()
				defer mu.Unlock()
				if !inSteady.Load() {
					if savedWarmup == nil {
						savedWarmup = slices.Clone(serialized[0])
					}
					return serialized
				}
				if savedWarmup != nil && !injected.Swap(true) {
					out := slices.Clone(serialized)
					return append(out, slices.Clone(savedWarmup))
				}
				return serialized
			})

			cfg := RunnerConfig{
				Mode:                  ModeBQFake,
				Signals:               []string{signal},
				WorkloadProfile:       WorkloadProfileAccessLogs,
				Workers:               1,
				BatchSize:             2,
				TargetRate:            20,
				WarmupDuration:        150 * time.Millisecond,
				Duration:              250 * time.Millisecond,
				SimulateThrottleEvery: 1,
				SimulateAckDelay:      time.Millisecond,
				workerHook: func(_ int, seq int) {
					if seq == 1 {
						if !warmupSeqSeen.CompareAndSwap(false, true) {
							inSteady.Store(true)
						}
					}
				},
			}
			if signal != "logs" {
				cfg.WorkloadProfile = WorkloadProfileGenAIMixed
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, signal, fakeSrv)
			if hardErr != nil {
				t.Fatalf("runSingleSignalWithFake(%s) hardErr = %v, want nil", signal, hardErr)
			}
			if !injected.Load() {
				t.Fatalf("warmup replay injection hook never fired during steady state for %s", signal)
			}
			if res.UnexpectedRows != 1 || res.MissingRows != 0 {
				t.Fatalf("missing=%d unexpected=%d, want 0/1", res.MissingRows, res.UnexpectedRows)
			}
			lossErr := checkSignalResultLossless(cfg, signal, res, softErr)
			if lossErr == nil || !strings.Contains(lossErr.Error(), "unexpected=1") {
				t.Fatalf("checkSignalResultLossless(%s, faultSim=true) = %v, want strict failure citing unexpected=1", signal, lossErr)
			}
		})
	}
}

func TestEffectiveUniqueSaturatedLimitUsesExactBreachedLimit(t *testing.T) {
	// Safe in parallel: deterministic unit limit checks plus a single-batch
	// ModeBQFake run bounded by maxBatches=1 with generous Duration/timeout headroom.
	t.Parallel()
	fakeSrv := bqfake.NewServer(t)

	// Snapshot NULL-ID saturation (2,000,000) must beat tagged chunk cap (16,777,216).
	snapSat := bqfake.TableStatsSnapshot{
		UniqueSaturated:      true,
		UniqueSaturatedLimit: bqfake.DefaultMaxUniqueAckedRows,
		UniqueSaturatedUnit:  bqfake.SaturationUnitRows,
	}
	if got, unit := effectiveUniqueSaturatedLimit(fakeSrv, "otel_logs", "logs", true, snapSat, bqfake.ReconciliationResult{}); got != bqfake.DefaultMaxUniqueAckedRows || unit != bqfake.SaturationUnitRows {
		t.Fatalf("snapshot limit = (%d, %q), want (%d, %q)", got, unit, bqfake.DefaultMaxUniqueAckedRows, bqfake.SaturationUnitRows)
	}

	// Reconciliation-only saturation (e.g. phaseSubmitted.saturatedLimit = 2,000,000) must beat tagged cap.
	recSat := bqfake.ReconciliationResult{
		Saturated:      true,
		SaturatedLimit: bqfake.DefaultMaxUniqueAckedRows,
		SaturatedUnit:  bqfake.SaturationUnitRows,
	}
	if got, unit := effectiveUniqueSaturatedLimit(fakeSrv, "otel_logs", "logs", true, bqfake.TableStatsSnapshot{}, recSat); got != bqfake.DefaultMaxUniqueAckedRows || unit != bqfake.SaturationUnitRows {
		t.Fatalf("reconcile limit = (%d, %q), want (%d, %q)", got, unit, bqfake.DefaultMaxUniqueAckedRows, bqfake.SaturationUnitRows)
	}

	// Tag byte-budget saturation (268,435,456) carries "tag bytes" unit, never "unique rows".
	byteBudget := 256 * 1024 * 1024
	byteSat := bqfake.TableStatsSnapshot{
		UniqueSaturated:      true,
		UniqueSaturatedLimit: byteBudget,
		UniqueSaturatedUnit:  bqfake.SaturationUnitTagBytes,
	}
	if got, unit := effectiveUniqueSaturatedLimit(fakeSrv, "otel_logs", "logs", true, byteSat, recSat); got != byteBudget || unit != bqfake.SaturationUnitTagBytes {
		t.Fatalf("byte-budget limit = (%d, %q), want (%d, %q)", got, unit, byteBudget, bqfake.SaturationUnitTagBytes)
	}

	// End-to-end ModeBQFake saturation with custom 3-row limit on tagged logs must report 3 (not 16,777,216).
	satSrv := bqfake.NewServer(t)
	satSrv.SetDiscardRows(true)
	satSrv.SetMaxUniqueAckedRows(3)
	cfg := RunnerConfig{
		Mode:            ModeBQFake,
		WorkloadProfile: WorkloadProfileAccessLogs,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       4,
		maxBatches:      1,
		Duration:        15 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	_, _, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", satSrv)
	if hardErr == nil || !strings.Contains(hardErr.Error(), "at 3 unique rows") || strings.Contains(hardErr.Error(), "16777216") {
		t.Fatalf("runSingleSignalWithFake saturation err = %v, want exact limit 3 (not 16777216)", hardErr)
	}
}

func TestRunModeBQFakeWarmupDuplicateCommitFailsStrictMode(t *testing.T) {
	satSrv := bqfake.NewServer(t)
	satSrv.SetDiscardRows(true)

	var (
		mu    sync.Mutex
		duped bool
	)
	satSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
		if table != "otel_logs" || len(serialized) == 0 {
			return serialized
		}
		mu.Lock()
		defer mu.Unlock()
		if !duped {
			duped = true
			out := make([][]byte, len(serialized)+1)
			copy(out, serialized)
			out[len(serialized)] = serialized[0]
			return out
		}
		return serialized
	})

	cfg := RunnerConfig{
		Mode:            ModeBQFake,
		WorkloadProfile: WorkloadProfileAccessLogs,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       4,
		TargetRate:      4,
		WarmupDuration:  400 * time.Millisecond,
		Duration:        250 * time.Millisecond,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	_, _, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", satSrv)
	if hardErr == nil || !strings.Contains(hardErr.Error(), "warmup failed gate") || !strings.Contains(hardErr.Error(), "replayed=1") {
		t.Fatalf("runSingleSignalWithFake(warmup duplicate commit) hardErr = %v, want warmup gate failure citing replayed=1", hardErr)
	}
}

func TestValidateRunConfigAdminURLConflictRedactsURLValues(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "conflict-admin.yaml")
	const (
		secretURLTraces = "https://alice:top_secret_pw1@psc-traces.internal.example/bigquery/v2?token=signed_tok_alpha"
		secretURLLogs   = "https://bob:top_secret_pw2@psc-logs.internal.example/bigquery/v2?sig=signed_tok_beta"
	)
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
  bigquery/traces:
    project: my-gcp-proj
    dataset: otel_bench
    location: US
    endpoint:
      url: bigquerystorage.googleapis.com:443
      admin_url: %q
  bigquery/logs:
    project: my-gcp-proj
    dataset: otel_bench
    location: US
    endpoint:
      url: bigquerystorage.googleapis.com:443
      admin_url: %q
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
`, secretURLTraces, secretURLLogs)
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		CollectorBin:       os.Args[0],
		CollectorConfig:    cfgPath,
		ProjectID:          "my-gcp-proj",
		DatasetID:          "otel_bench",
		Signals:            []string{"traces", "logs"},
		Workers:            1,
		BatchSize:          2,
		Duration:           time.Second,
	}
	err := validateRunConfig(t.Context(), &cfg, []int{1})
	if err == nil {
		t.Fatal("validateRunConfig succeeded, want conflicting collector endpoint.admin_url error")
	}
	msg := err.Error()
	for _, want := range []string{"conflicting collector endpoint.admin_url across signals", `"traces"`, `"logs"`} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error %q missing expected signal/field context %q", msg, want)
		}
	}
	for _, forbidden := range []string{
		"alice", "bob", "top_secret_pw1", "top_secret_pw2",
		"psc-traces.internal.example", "psc-logs.internal.example",
		"signed_tok_alpha", "signed_tok_beta", "https://",
	} {
		if strings.Contains(msg, forbidden) {
			t.Fatalf("error leaked sensitive admin_url content %q: %s", forbidden, msg)
		}
	}
}

func TestComputeFakePhaseDeliveryStatsNullIDRepeatHandling(t *testing.T) {
	t.Parallel()
	// 1. Fault-enabled run: 4 submitted NULL-ID rows committed twice via retry (8 rows, 4 repeats).
	d, b, r, u := computeFakePhaseDeliveryStats(
		8, 8, 1600,
		4, 800,
		bqfake.ReconciliationResult{SubmittedRows: 4, MatchedRows: 4, ReplayedNullIDRows: 4},
		true, true,
	)
	if d != 4 || b != 800 || r != 4 || u != 0 {
		t.Fatalf("fault replay stats = (%d, %d, %d, %d), want (4, 800, 4, 0)", d, b, r, u)
	}

	// 2. Non-fault run: extra NULL-ID commits count as unexpected delivered rows, not fault replays.
	d, b, r, u = computeFakePhaseDeliveryStats(
		5, 5, 1000,
		1, 200,
		bqfake.ReconciliationResult{SubmittedRows: 4, MatchedRows: 4, ReplayedNullIDRows: 1},
		true, false,
	)
	if d != 5 || b != 1000 || r != 0 || u != 1 {
		t.Fatalf("non-fault duplicate stats = (%d, %d, %d, %d), want (5, 1000, 0, 1)", d, b, r, u)
	}

	// 3. Intentionally repeated submitted payloads (8 total: 4 distinct + 4 intentional repeats)
	// plus 4 fault replays => NullIDRepeatRows=8, ReplayedNullIDRows=4, scaled subtraction=800.
	d, b, r, u = computeFakePhaseDeliveryStats(
		12, 12, 2400,
		8, 1600,
		bqfake.ReconciliationResult{SubmittedRows: 8, MatchedRows: 8, ReplayedNullIDRows: 4},
		true, true,
	)
	if d != 8 || b != 1600 || r != 4 || u != 0 {
		t.Fatalf("scaled repeat stats = (%d, %d, %d, %d), want (8, 1600, 4, 0)", d, b, r, u)
	}

	// 4. Unreconciled phase falls back cleanly to table-level NullIDRepeatRows/Bytes.
	d, b, r, u = computeFakePhaseDeliveryStats(
		8, 8, 1600,
		4, 800,
		bqfake.ReconciliationResult{},
		false, true,
	)
	if d != 4 || b != 800 || r != 4 || u != 0 {
		t.Fatalf("unreconciled fallback stats = (%d, %d, %d, %d), want (4, 800, 4, 0)", d, b, r, u)
	}

	// 5. Cross-phase warmup NULL-ID replay during fault-simulated steady phase:
	// warmup row was not submitted in steady state (so ReplayedNullIDRows=0, UnexpectedRows=1),
	// while table-level NullIDRepeatRows=1, NullIDRepeatBytes=200. Fault-sim mode must subtract
	// the unsubmitted repeat from DeliveredRows/Bytes and attribute it to ReplayedRows=1.
	d, b, r, u = computeFakePhaseDeliveryStats(
		5, 5, 1000,
		1, 200,
		bqfake.ReconciliationResult{SubmittedRows: 4, MatchedRows: 4, ReplayedNullIDRows: 0, UnexpectedRows: 1},
		true, true,
	)
	if d != 4 || b != 800 || r != 1 || u != 1 {
		t.Fatalf("cross-phase warmup NULL-ID replay (faultSim=true) = (%d, %d, %d, %d), want (4, 800, 1, 1)", d, b, r, u)
	}

	// 6. Combined intentional steady repeats (8 submitted: 4 distinct + 4 intentional) + 4 fault
	// replays + 1 warmup NULL-ID replay => NullIDRepeatRows=9, ReplayedNullIDRows=4, UnexpectedRows=1.
	d, b, r, u = computeFakePhaseDeliveryStats(
		13, 13, 2600,
		9, 1800,
		bqfake.ReconciliationResult{SubmittedRows: 8, MatchedRows: 8, ReplayedNullIDRows: 4, UnexpectedRows: 1},
		true, true,
	)
	if d != 8 || b != 1600 || r != 5 || u != 1 {
		t.Fatalf("combined intentional+fault+warmup NULL-ID replay = (%d, %d, %d, %d), want (8, 1600, 5, 1)", d, b, r, u)
	}

	// 7. Cross-phase warmup NULL-ID replay without fault simulation preserves physical accounting.
	d, b, r, u = computeFakePhaseDeliveryStats(
		5, 5, 1000,
		1, 200,
		bqfake.ReconciliationResult{SubmittedRows: 4, MatchedRows: 4, ReplayedNullIDRows: 0, UnexpectedRows: 1},
		true, false,
	)
	if d != 5 || b != 1000 || r != 0 || u != 1 {
		t.Fatalf("cross-phase warmup NULL-ID replay (faultSim=false) = (%d, %d, %d, %d), want (5, 1000, 0, 1)", d, b, r, u)
	}
}

func TestModeBQFakeWarmupNullIDReplayInSteadyStateStatsAndGate(t *testing.T) {
	runWithWarmupNullReplay := func(t *testing.T, allowPartial bool) (SignalResult, error, error) {
		t.Helper()
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)

		var (
			mu            sync.Mutex
			savedWarmup   []byte
			warmupSeqSeen atomic.Bool
			inSteady      atomic.Bool
			injected      atomic.Bool
		)
		fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table != "otel_logs" || len(serialized) == 0 {
				return serialized
			}
			mu.Lock()
			defer mu.Unlock()
			if !inSteady.Load() {
				if savedWarmup == nil {
					savedWarmup = slices.Clone(serialized[0])
				}
				return serialized
			}
			if savedWarmup != nil && !injected.Swap(true) {
				out := slices.Clone(serialized)
				return append(out, slices.Clone(savedWarmup))
			}
			return serialized
		})

		cfg := RunnerConfig{
			Mode:                  ModeBQFake,
			Signals:               []string{"logs"},
			WorkloadProfile:       WorkloadProfileAccessLogs,
			UpstreamInsertID:      false, // NULL-insert_id logs (synthesized_insert_id=false in runner)
			Workers:               1,
			BatchSize:             2,
			maxBatches:            2,
			TargetRate:            20,
			WarmupDuration:        150 * time.Millisecond,
			Duration:              500 * time.Millisecond,
			SimulateThrottleEvery: 1,
			SimulateAckDelay:      time.Millisecond,
			AllowPartialFailures:  allowPartial,
			workerHook: func(_ int, seq int) {
				if seq == 1 {
					if !warmupSeqSeen.CompareAndSwap(false, true) {
						inSteady.Store(true)
					}
				}
			},
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("runSingleSignalWithFake hardErr = %v, want nil", hardErr)
		}
		if !injected.Load() {
			t.Fatal("warmup NULL-ID replay injection hook never fired in steady state")
		}
		return res, softErr, hardErr
	}

	t.Run("StrictGateFailsOnUnexpectedWarmupNullIDRow", func(t *testing.T) {
		res, softErr, _ := runWithWarmupNullReplay(t, false)
		if res.DeliveredRows != res.RecordsSubmitted || res.UnexpectedRows != 1 || res.Telemetry.ReplayedRows < 1 {
			t.Fatalf("delivered=%d submitted=%d unexpected=%d replayed=%d, want delivered==submitted unexpected=1 replayed>=1",
				res.DeliveredRows, res.RecordsSubmitted, res.UnexpectedRows, res.Telemetry.ReplayedRows)
		}
		strictCfg := RunnerConfig{
			Mode:                  ModeBQFake,
			Signals:               []string{"logs"},
			SimulateThrottleEvery: 1,
			SimulateAckDelay:      time.Millisecond,
			AllowPartialFailures:  false,
		}
		lossErr := checkSignalResultLossless(strictCfg, "logs", res, softErr)
		if lossErr == nil || !strings.Contains(lossErr.Error(), "unexpected=1") {
			t.Fatalf("checkSignalResultLossless = %v, want strict failure citing unexpected=1", lossErr)
		}
	})

	t.Run("AllowPartialFailuresSeparatesDeliveredAndReplayedStats", func(t *testing.T) {
		res, _, _ := runWithWarmupNullReplay(t, true)
		if res.RecordsSubmitted != 4 || res.DeliveredRows != 4 || res.UnexpectedRows != 1 || res.Telemetry.ReplayedRows != 1 {
			t.Fatalf("submitted=%d delivered=%d unexpected=%d replayed=%d, want 4/4/1/1",
				res.RecordsSubmitted, res.DeliveredRows, res.UnexpectedRows, res.Telemetry.ReplayedRows)
		}
	})
}

func TestStampTracesPreservesSpanDurationAndEventOffsets(t *testing.T) {
	// Safe in parallel: pure timestamp-stamping checks plus a ModeBQFake run
	// bounded by maxBatches=3 with generous Duration/timeout headroom.
	t.Parallel()
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	gen := NewGenerator(GeneratorConfig{
		WorkloadProfile: WorkloadProfileGenAIMixed,
		PayloadBytes:    256,
	})

	// 1. Generated 42ms spans preserve exact 42ms duration and signed event offsets across reuses.
	td := gen.TracesBatch(8)
	type spanBaseline struct {
		wantDur      time.Duration
		eventOffsets []int64
	}
	baselines := make(map[string]spanBaseline)
	for i := 0; i < td.ResourceSpans().Len(); i++ {
		sss := td.ResourceSpans().At(i).ScopeSpans()
		for j := 0; j < sss.Len(); j++ {
			spans := sss.At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				sp := spans.At(k)
				start := sp.StartTimestamp().AsTime()
				evBefore := sp.Events().AppendEmpty()
				evBefore.SetName("pre_start")
				evBefore.SetTimestamp(pcommon.NewTimestampFromTime(start.Add(-3 * time.Millisecond)))
				evAfter := sp.Events().AppendEmpty()
				evAfter.SetName("mid_span")
				evAfter.SetTimestamp(pcommon.NewTimestampFromTime(start.Add(11 * time.Millisecond)))

				offsets := make([]int64, sp.Events().Len())
				for eIdx := 0; eIdx < sp.Events().Len(); eIdx++ {
					offsets[eIdx] = int64(sp.Events().At(eIdx).Timestamp()) - int64(sp.StartTimestamp())
				}
				baselines[fmt.Sprintf("%d:%d:%d", i, j, k)] = spanBaseline{
					wantDur:      time.Duration(sp.EndTimestamp() - sp.StartTimestamp()),
					eventOffsets: offsets,
				}
			}
		}
	}

	assertDurationAndEvents := func(t *testing.T, batch ptrace.Traces, wantDur time.Duration) {
		t.Helper()
		rss := batch.ResourceSpans()
		for i := 0; i < rss.Len(); i++ {
			sss := rss.At(i).ScopeSpans()
			for j := 0; j < sss.Len(); j++ {
				spans := sss.At(j).Spans()
				for k := 0; k < spans.Len(); k++ {
					sp := spans.At(k)
					want := baselines[fmt.Sprintf("%d:%d:%d", i, j, k)]
					gotDur := time.Duration(sp.EndTimestamp() - sp.StartTimestamp())
					if gotDur != wantDur || gotDur != want.wantDur {
						t.Fatalf("span %q duration = %v, want %v", sp.Name(), gotDur, wantDur)
					}
					evs := sp.Events()
					if evs.Len() != len(want.eventOffsets) {
						t.Fatalf("span %q events len = %d, want %d", sp.Name(), evs.Len(), len(want.eventOffsets))
					}
					for eIdx, wantOff := range want.eventOffsets {
						gotOff := int64(evs.At(eIdx).Timestamp()) - int64(sp.StartTimestamp())
						if gotOff != wantOff {
							t.Fatalf("span %q event[%d] offset = %d ns, want %d ns", sp.Name(), eIdx, gotOff, wantOff)
						}
					}
				}
			}
		}
	}

	var fallbackSeq atomic.Uint64
	for _, delta := range []uint64{100, 200, 300} {
		stampTracesTreeEpoch(td, base, 7, delta, &fallbackSeq)
		assertDurationAndEvents(t, td, 42*time.Millisecond)
	}
	stampFreshTracesIdentity(td, base.Add(time.Hour), 50)
	assertDurationAndEvents(t, td, 42*time.Millisecond)

	// 2. Non-tree fallback spans and custom span durations (137ms, unset/pre-start events)
	// also shift cleanly without overwriting duration or underflowing timestamps.
	customTD := ptrace.NewTraces()
	customSp := customTD.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	customStart := time.Date(2026, 5, 1, 13, 0, 0, 0, time.UTC)
	customSp.SetName("custom_non_tree")
	customSp.SetStartTimestamp(pcommon.NewTimestampFromTime(customStart))
	customSp.SetEndTimestamp(pcommon.NewTimestampFromTime(customStart.Add(137 * time.Millisecond)))
	evPre := customSp.Events().AppendEmpty()
	evPre.SetTimestamp(pcommon.NewTimestampFromTime(customStart.Add(-7 * time.Millisecond)))
	evMid := customSp.Events().AppendEmpty()
	evMid.SetTimestamp(pcommon.NewTimestampFromTime(customStart.Add(55 * time.Millisecond)))
	evUnset := customSp.Events().AppendEmpty()
	evUnset.SetTimestamp(0)

	stampTracesTreeEpoch(customTD, base, 7, 10, &fallbackSeq)
	if gotDur := time.Duration(customSp.EndTimestamp() - customSp.StartTimestamp()); gotDur != 137*time.Millisecond {
		t.Fatalf("custom fallback span duration = %v, want 137ms", gotDur)
	}
	wantNewStart := customSp.StartTimestamp()
	if customSp.Events().At(0).Timestamp() != wantNewStart-pcommon.Timestamp((7*time.Millisecond).Nanoseconds()) {
		t.Fatalf("custom fallback pre-start event = %d, want start-7ms", customSp.Events().At(0).Timestamp())
	}
	if customSp.Events().At(1).Timestamp() != wantNewStart+pcommon.Timestamp((55*time.Millisecond).Nanoseconds()) {
		t.Fatalf("custom fallback mid event = %d, want start+55ms", customSp.Events().At(1).Timestamp())
	}
	if customSp.Events().At(2).Timestamp() != wantNewStart+pcommon.Timestamp((22*time.Millisecond).Nanoseconds()) {
		t.Fatalf("custom fallback unset event = %d, want start+22ms", customSp.Events().At(2).Timestamp())
	}

	// Guard uint64 underflow if newStart is smaller than the negative event offset.
	zeroTS := ptrace.NewTraces()
	zSp := zeroTS.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	zSp.SetStartTimestamp(pcommon.NewTimestampFromTime(time.Unix(10, 0).UTC()))
	zSp.SetEndTimestamp(pcommon.NewTimestampFromTime(time.Unix(10, 0).UTC().Add(50 * time.Millisecond)))
	zEv := zSp.Events().AppendEmpty()
	zEv.SetTimestamp(pcommon.NewTimestampFromTime(time.Unix(5, 0).UTC())) // offset = -5s
	shiftSpanTimestamps(zSp, time.Unix(2, 0).UTC())                       // newStart (2s) < offset (5s) -> clamps to 0
	if zSp.Events().At(0).Timestamp() != 0 {
		t.Fatalf("underflow-guarded event ts = %d, want 0", zSp.Events().At(0).Timestamp())
	}

	// 3. End-to-end reused prebuilt ModeBQFake spans retain exact 42_000_000 duration_nano in bqfake rows.
	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(false)
	cfg := RunnerConfig{
		Mode:           ModeBQFake,
		Signals:        []string{"traces"},
		Workers:        1,
		BatchSize:      4,
		maxBatches:     3,
		Duration:       15 * time.Second,
		UniquePayloads: false,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "traces", fakeSrv)
	if hardErr != nil || softErr != nil || res.DeliveredRows != 12 {
		t.Fatalf("runSingleSignalWithFake hard=%v soft=%v delivered=%d, want nil/nil/12", hardErr, softErr, res.DeliveredRows)
	}
	rows := fakeSrv.Rows("otel_spans")
	if len(rows) != 12 {
		t.Fatalf("len(otel_spans rows) = %d, want 12", len(rows))
	}
	for i, r := range rows {
		if durNano, ok := r["duration_nano"].(int64); !ok || durNano != (42*time.Millisecond).Nanoseconds() {
			t.Fatalf("row[%d] duration_nano = %v (%T), want 42000000", i, r["duration_nano"], r["duration_nano"])
		}
	}
}

func TestPrebuiltBatchBudgetUsesMeasuredRepresentativeBatch(t *testing.T) {
	// Access logs with workers=1, batch_size=100000, payload_bytes=128 serialize to ~58.6 MB/slot;
	// slot geometry must cap slots so totalSlots * measuredSlotBytes <= 256 MiB (not 8 slots / ~469 MB).
	singleWorkerAccessCfg := RunnerConfig{
		Mode:            ModeBQFake,
		WorkloadProfile: WorkloadProfileAccessLogs,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       100_000,
		PayloadBytes:    128,
		UniquePayloads:  false,
	}
	if err := singleWorkerAccessCfg.Normalize(); err != nil {
		t.Fatalf("Normalize(1x100k AccessLogs): %v", err)
	}
	slotBytes := estimatePrebuiltBatchBytes(singleWorkerAccessCfg, "logs")
	if slotBytes <= int64(singleWorkerAccessCfg.BatchSize)*int64(minPrebuiltRecordOverheadBytes) {
		t.Fatalf("estimatePrebuiltBatchBytes = %d, expected > naive floor %d",
			slotBytes, int64(singleWorkerAccessCfg.BatchSize)*int64(minPrebuiltRecordOverheadBytes))
	}
	geom := computeWorkerSlotGeometry(singleWorkerAccessCfg, "logs")
	if geom.totalSlots < 1 || geom.totalSlots >= 8 {
		t.Fatalf("single-worker 100k AccessLogs totalSlots = %d, want in [1, 7] (strictly < 8)", geom.totalSlots)
	}
	if int64(geom.totalSlots)*slotBytes > MaxBatchPayloadBudgetBytes {
		t.Fatalf("single-worker 100k AccessLogs total=%d (%d * %d) > %d",
			int64(geom.totalSlots)*slotBytes, geom.totalSlots, slotBytes, MaxBatchPayloadBudgetBytes)
	}

	// Verify measured estimate tracks real 100k batch marshaled size closely (< 5% drift) without building 100k rows.
	actualGen := NewGenerator(GeneratorConfig{
		PayloadBytes:    128,
		UniquePayloads:  false,
		WorkloadProfile: WorkloadProfileAccessLogs,
	})
	actual1k := actualGen.LogsBatch(1200)
	est1k := estimatePrebuiltBatchBytes(RunnerConfig{
		WorkloadProfile: WorkloadProfileAccessLogs,
		BatchSize:       1200,
		PayloadBytes:    128,
	}, "logs")
	actual1kSize := int64((&plog.ProtoMarshaler{}).LogsSize(actual1k))
	diff := est1k - actual1kSize
	if diff < 0 {
		diff = -diff
	}
	if diff*20 > actual1kSize {
		t.Fatalf("estimatePrebuiltBatchBytes(1200)=%d vs actual=%d (>5%% error)", est1k, actual1kSize)
	}

	// 8 workers x 100,000 AccessLogs @ 128B (~469 MB) must be rejected in BOTH ModeBQFake and ModeCollector.
	for _, tc := range []struct {
		name string
		cfg  RunnerConfig
	}{
		{
			name: "ModeBQFake_8x100k_AccessLogs",
			cfg: RunnerConfig{
				Mode:            ModeBQFake,
				WorkloadProfile: WorkloadProfileAccessLogs,
				Signals:         []string{"logs"},
				Workers:         8,
				BatchSize:       100_000,
				PayloadBytes:    128,
				UniquePayloads:  false,
			},
		},
		{
			name: "ModeCollector_8x100k_AccessLogs",
			cfg: RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    os.Args[0],
				CollectorConfig: "example/otel-collector-high-volume-logs.yaml",
				WorkloadProfile: WorkloadProfileAccessLogs,
				Signals:         []string{"logs"},
				Workers:         8,
				BatchSize:       100_000,
				PayloadBytes:    128,
				UniquePayloads:  false,
			},
		},
		{
			name: "MultiSignal_TracesPlusLogs_4x100k_GenAIMixed",
			cfg: RunnerConfig{
				Mode:            ModeBQFake,
				WorkloadProfile: WorkloadProfileGenAIMixed,
				Signals:         []string{"traces", "logs"},
				Workers:         4,
				BatchSize:       100_000,
				PayloadBytes:    512,
				UniquePayloads:  false,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Normalize()
			if err == nil || !strings.Contains(err.Error(), "prebuilt worker batch pool budget") || !strings.Contains(err.Error(), "exceeds maximum") {
				t.Fatalf("Normalize = %v, want prebuilt worker batch pool budget exceeds maximum error", err)
			}
		})
	}

	// Adversarial large PayloadBytes=16MiB with BatchSize=16 (256 MiB raw, >256 MiB serialized)
	// must fail fast without allocating 256+ MiB during sampling.
	hugePayloadCfg := RunnerConfig{
		Mode:           ModeBQFake,
		Signals:        []string{"traces"},
		Workers:        1,
		BatchSize:      16,
		PayloadBytes:   MaxBenchmarkPayloadBytes,
		UniquePayloads: false,
	}
	start := time.Now()
	hugeErr := hugePayloadCfg.Normalize()
	if hugeErr == nil || !strings.Contains(hugeErr.Error(), "exceeds maximum") {
		t.Fatalf("Normalize(16x16MiB) = %v, want budget exceeds maximum error", hugeErr)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Normalize(16x16MiB) took %s (>5s)", elapsed)
	}
}

func TestPrebuiltBatchBudgetRejectsOversizedPayloadWithoutLargeCorpusAlloc(t *testing.T) {
	// Sequential (no t.Parallel) so runtime.MemStats reflects only this test's allocations.
	measureAlloc := func(fn func()) uint64 {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		fn()
		runtime.ReadMemStats(&after)
		if after.TotalAlloc < before.TotalAlloc {
			return 0
		}
		return after.TotalAlloc - before.TotalAlloc
	}

	const maxExpectedAlloc = 4 * 1024 * 1024 // < 4 MiB (never 256 MiB generator corpus)
	for _, tc := range []struct {
		name      string
		workers   int
		batchSize int
	}{
		{name: "1x16x16MiB", workers: 1, batchSize: 16},
		{name: "4x4x16MiB", workers: 4, batchSize: 4},
		{name: "1x1x16MiB", workers: 1, batchSize: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := RunnerConfig{
				Mode:           ModeBQFake,
				Signals:        []string{"traces"},
				Workers:        tc.workers,
				BatchSize:      tc.batchSize,
				PayloadBytes:   MaxBenchmarkPayloadBytes,
				UniquePayloads: false,
			}
			var normErr error
			allocBytes := measureAlloc(func() {
				normErr = cfg.Normalize()
			})
			if normErr == nil || !strings.Contains(normErr.Error(), "prebuilt worker batch pool budget") || !strings.Contains(normErr.Error(), "exceeds maximum") {
				t.Fatalf("Normalize(%s) = %v, want prebuilt worker batch pool budget exceeds maximum error", tc.name, normErr)
			}
			if allocBytes >= maxExpectedAlloc {
				t.Fatalf("Normalize(%s) allocated %d bytes (>= %d); expected early rejection without building generator corpus", tc.name, allocBytes, maxExpectedAlloc)
			}
		})
	}

	// Direct estimatePrebuiltBatchBytes call at 16 MiB must also skip 16*16 MiB corpus allocation.
	directCfg := RunnerConfig{
		Mode:         ModeBQFake,
		BatchSize:    16,
		PayloadBytes: MaxBenchmarkPayloadBytes,
	}
	var gotEstimate int64
	directAlloc := measureAlloc(func() {
		gotEstimate = estimatePrebuiltBatchBytes(directCfg, "traces")
	})
	wantFloor := int64(directCfg.BatchSize) * int64(directCfg.PayloadBytes)
	if gotEstimate != wantFloor {
		t.Fatalf("estimatePrebuiltBatchBytes(16x16MiB) = %d, want floor %d", gotEstimate, wantFloor)
	}
	if directAlloc >= maxExpectedAlloc {
		t.Fatalf("estimatePrebuiltBatchBytes(16x16MiB) allocated %d bytes (>= %d)", directAlloc, maxExpectedAlloc)
	}
}

func TestRunRedactsAdminEndpointUserinfoAndURLOnErrorsAndCleanup(t *testing.T) {
	const (
		secretUser  = "secret_admin_user"
		secretPass  = "secret_pass_xyz"
		secretToken = "tok_secret_98765"
	)
	assertNoLeak := func(t *testing.T, label, text string, forbidden ...string) {
		t.Helper()
		for _, tok := range forbidden {
			if tok != "" && strings.Contains(text, tok) {
				t.Fatalf("%s leaked %q in %q", label, tok, text)
			}
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	// Keep a loopback TCP listener bound for the lifetime of the test, drain
	// each HTTP/1.1 request's headers under a 500ms read deadline so closing
	// sends a clean TCP FIN rather than an abortive RST, and write non-HTTP
	// bytes so requests fail immediately with a non-retryable *url.Error
	// without a listen-then-close port-reclaim TOCTOU race.
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("lc.Listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		const maxHeaderBytes = 16 << 10
		var chunk [1024]byte
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			var reqHdr []byte
			for len(reqHdr) < maxHeaderBytes {
				n, rErr := conn.Read(chunk[:min(len(chunk), maxHeaderBytes-len(reqHdr))])
				if n > 0 {
					reqHdr = append(reqHdr, chunk[:n]...)
					if bytes.Contains(reqHdr, []byte("\r\n\r\n")) {
						break
					}
				}
				if rErr != nil {
					break
				}
			}
			_, _ = conn.Write([]byte("not-http\r\n"))
			_ = conn.Close()
		}
	}()
	defer func() {
		_ = ln.Close()
		drainTestbenchSignal(t, acceptDone, 2*time.Second, "rejecting loopback listener accept loop")
	}()
	closedAdminURL := fmt.Sprintf("http://%s:%s@%s/bigquery/v2/?token=%s", secretUser, secretPass, closedAddr, secretToken)

	// Case 1: ModeCollector + Run with userinfo/query admin_url pointing at closed loopback port.
	cfgPath := filepath.Join(t.TempDir(), "collector-closed-admin.yaml")
	closedYAML := fmt.Sprintf(`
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
    project: test-proj
    dataset: unused_ds
    location: US
    endpoint:
      url: 127.0.0.1:44321
      admin_url: %q
      insecure: true
      without_authentication: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, closedAdminURL)
	if err := os.WriteFile(cfgPath, []byte(closedYAML), 0o600); err != nil {
		t.Fatalf("write closed collector YAML: %v", err)
	}
	helperBin := configureCollectorHelperEnv(t, "live_ok")

	closedCtx, cancelClosed := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancelClosed()
	_, closedRunErr := Run(closedCtx, RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		CollectorBin:       helperBin,
		CollectorConfig:    cfgPath,
		ProjectID:          "test-proj",
		Location:           "US",
		EphemeralDataset:   true,
		Signals:            []string{"logs"},
		Workers:            1,
		BatchSize:          2,
		Duration:           200 * time.Millisecond,
	})
	if closedRunErr == nil || !strings.Contains(closedRunErr.Error(), "checking whether dataset test-proj.") || errors.Is(closedRunErr, context.DeadlineExceeded) {
		t.Fatalf("Run(closed admin_url) error = %v, want immediate sanitized transport dataset check error", closedRunErr)
	}
	assertNoLeak(t, "Run(closed admin_url) err", closedRunErr.Error(),
		secretUser, secretPass, secretToken, closedAddr, closedAdminURL, "http://")

	// Direct DeleteDatasetWithContents against the rejecting userinfo URL must also redact URL/userinfo/port.
	delClosedCtx, cancelDelClosed := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancelDelClosed()
	delClosedErr := DeleteDatasetWithContents(delClosedCtx, "test-proj", "ephemeral_ds_closed",
		option.WithEndpoint(closedAdminURL), option.WithoutAuthentication())
	if delClosedErr == nil || !strings.Contains(delClosedErr.Error(), "deleting dataset test-proj.ephemeral_ds_closed") || errors.Is(delClosedErr, context.DeadlineExceeded) {
		t.Fatalf("DeleteDatasetWithContents(closed admin_url) = %v, want immediate sanitized transport deleting dataset error", delClosedErr)
	}
	assertNoLeak(t, "DeleteDatasetWithContents(closed admin_url) err", delClosedErr.Error(),
		secretUser, secretPass, secretToken, closedAddr, closedAdminURL, "http://")

	// Case 2: Loopback HTTP server where dataset CREATE succeeds and DELETE returns HTTP 500
	// echoing raw credentials/URL in body; capture both Run/RunStreamPoolSweep errors and os.Stderr.
	var deleteAttempts atomic.Int64
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/datasets"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"datasetReference":{"projectId":"test-proj","datasetId":"ds"}}`)
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/datasets/"):
			deleteAttempts.Add(1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, `{"error":{"code":403,"message":"cleanup error for %s"}}`, closedAdminURL)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSrv.Close()

	mockURLParsed, err := net.ResolveTCPAddr("tcp", strings.TrimPrefix(mockSrv.URL, "http://"))
	if err != nil {
		t.Fatalf("ResolveTCPAddr(%q): %v", mockSrv.URL, err)
	}
	mockAddr := mockURLParsed.String()
	userinfoMockURL := fmt.Sprintf("http://%s:%s@%s/bigquery/v2/?token=%s", secretUser, secretPass, mockAddr, secretToken)

	// Point exporter to missing ADC so Run fails deterministically after creating dataset,
	// triggering the deferred ephemeral cleanup warning to os.Stderr.
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing-adc.json"))

	captureStderr := func(fn func() error) (string, error) {
		origStderr := os.Stderr
		rPipe, wPipe, pErr := os.Pipe()
		if pErr != nil {
			t.Fatalf("os.Pipe: %v", pErr)
		}
		os.Stderr = wPipe
		var buf bytes.Buffer
		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			_, _ = io.Copy(&buf, rPipe)
		}()
		restoreWrite := sync.OnceFunc(func() {
			os.Stderr = origStderr
			_ = wPipe.Close()
		})
		closeRead := sync.OnceFunc(func() {
			_ = rPipe.Close()
		})
		defer func() {
			restoreWrite()
			closeRead()
			drainTestbenchSignal(t, doneCh, 2*time.Second, "stderr pipe capture cleanup")
		}()
		fnErr := fn()
		restoreWrite()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-doneCh:
		case <-timer.C:
			closeRead()
			drainTestbenchSignal(t, doneCh, 2*time.Second, "stderr pipe capture after read-end close")
			t.Fatalf("timed out after %s waiting for stderr pipe capture", 5*time.Second)
		}
		closeRead()
		return buf.String(), fnErr
	}

	stderrOut, runErr := captureStderr(func() error {
		_, rErr := Run(ctx, RunnerConfig{
			Mode:             ModeLive,
			ProjectID:        "test-proj",
			Location:         "US",
			EphemeralDataset: true,
			Duration:         10 * time.Millisecond,
			CallTimeout:      10 * time.Millisecond,
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(userinfoMockURL),
				option.WithoutAuthentication(),
			},
		})
		return rErr
	})
	if runErr == nil || !strings.Contains(runErr.Error(), "deleting dataset test-proj.") || !strings.Contains(runErr.Error(), "HTTP 403") {
		t.Fatalf("Run(create ok, delete 403) err = %v, want sanitized 'deleting dataset ... HTTP 403'", runErr)
	}
	if !strings.Contains(stderrOut, "failed to delete ephemeral dataset test-proj.") || !strings.Contains(stderrOut, "HTTP 403") {
		t.Fatalf("Run(create ok, delete 403) stderr = %q, want sanitized cleanup warning with HTTP 403", stderrOut)
	}
	assertNoLeak(t, "Run(create ok, delete 403) err", runErr.Error(),
		secretUser, secretPass, secretToken, mockAddr, userinfoMockURL, "http://")
	assertNoLeak(t, "Run(create ok, delete 403) stderr", stderrOut,
		secretUser, secretPass, secretToken, mockAddr, userinfoMockURL, "http://")

	sweepStderr, sweepErr := captureStderr(func() error {
		_, sErr := RunStreamPoolSweep(ctx, RunnerConfig{
			Mode:             ModeLive,
			ProjectID:        "test-proj",
			Location:         "US",
			EphemeralDataset: true,
			Duration:         10 * time.Millisecond,
			CallTimeout:      10 * time.Millisecond,
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(userinfoMockURL),
				option.WithoutAuthentication(),
			},
		}, []int{1})
		return sErr
	})
	if sweepErr == nil || !strings.Contains(sweepErr.Error(), "deleting dataset test-proj.") || !strings.Contains(sweepErr.Error(), "HTTP 403") {
		t.Fatalf("RunStreamPoolSweep(create ok, delete 403) err = %v, want sanitized 'deleting dataset ... HTTP 403'", sweepErr)
	}
	if !strings.Contains(sweepStderr, "failed to delete ephemeral dataset test-proj.") || !strings.Contains(sweepStderr, "HTTP 403") {
		t.Fatalf("RunStreamPoolSweep(create ok, delete 403) stderr = %q, want sanitized cleanup warning with HTTP 403", sweepStderr)
	}
	assertNoLeak(t, "RunStreamPoolSweep err", sweepErr.Error(),
		secretUser, secretPass, secretToken, mockAddr, userinfoMockURL, "http://")
	assertNoLeak(t, "RunStreamPoolSweep stderr", sweepStderr,
		secretUser, secretPass, secretToken, mockAddr, userinfoMockURL, "http://")
	if deleteAttempts.Load() < 2 {
		t.Fatalf("deleteAttempts = %d, want >= 2", deleteAttempts.Load())
	}

	// Case 3: context.Canceled / context.DeadlineExceeded preservation without wrapping *url.Error.
	hangCh := make(chan struct{})
	defer close(hangCh)
	hangSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-hangCh:
		}
	}))
	defer hangSrv.Close()
	hangAddr := strings.TrimPrefix(hangSrv.URL, "http://")
	hangURL := fmt.Sprintf("http://%s:%s@%s/bigquery/v2/?token=%s", secretUser, secretPass, hangAddr, secretToken)

	dlCtx, dlCancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer dlCancel()
	_, dlErr := datasetExists(dlCtx, "test-proj", "timeout_ds",
		option.WithEndpoint(hangURL), option.WithoutAuthentication())
	if !errors.Is(dlErr, context.DeadlineExceeded) {
		t.Fatalf("datasetExists(timeout) err = %v, want errors.Is(context.DeadlineExceeded)", dlErr)
	}
	assertNoLeak(t, "datasetExists(timeout) err", dlErr.Error(),
		secretUser, secretPass, secretToken, hangAddr, hangURL, "http://")

	t.Run("PreservesPrefixAndErrnoSentinelThroughEnsureSanitized", func(t *testing.T) {
		rawURL := fmt.Sprintf("http://%s:%s@127.0.0.1:9/?token=%s", secretUser, secretPass, secretToken)
		rawDialErr := &url.Error{
			Op:  "Get",
			URL: rawURL,
			Err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: syscall.ECONNREFUSED,
			},
		}
		sanErr := wrapBigQueryAdminError("checking whether dataset test-proj.ds exists", rawDialErr, "fallback")

		got := ensureSanitizedAdminError(sanErr, "fallback")
		if got == nil || !strings.Contains(got.Error(), "checking whether dataset test-proj.ds exists") {
			t.Fatalf("ensureSanitizedAdminError(sanitized errno) = %v, want preserved prefix", got)
		}
		if !errors.Is(got, syscall.ECONNREFUSED) {
			t.Fatalf("ensureSanitizedAdminError(sanitized errno) = %v, want errors.Is(syscall.ECONNREFUSED)", got)
		}
		assertNoLeak(t, "ensureSanitizedAdminError(sanitized errno)", got.Error(),
			secretUser, secretPass, secretToken, "127.0.0.1", "http://")

		gotSan := sanitizeBigQueryAdminError(sanErr, "fallback")
		if gotSan == nil || !strings.Contains(gotSan.Error(), "checking whether dataset test-proj.ds exists") {
			t.Fatalf("sanitizeBigQueryAdminError(sanitized errno) = %v, want preserved prefix", gotSan)
		}
		if !errors.Is(gotSan, syscall.ECONNREFUSED) {
			t.Fatalf("sanitizeBigQueryAdminError(sanitized errno) = %v, want errors.Is(syscall.ECONNREFUSED)", gotSan)
		}

		joined := errors.Join(sanErr, &url.Error{
			Op:  "Get",
			URL: rawURL,
			Err: errors.New("boom"),
		})
		gotJoined := ensureSanitizedAdminError(joined, "fallback")
		if gotJoined == nil {
			t.Fatal("ensureSanitizedAdminError(joined) = nil, want sanitized error")
		}
		assertNoLeak(t, "ensureSanitizedAdminError(joined)", gotJoined.Error(),
			secretUser, secretPass, secretToken, "127.0.0.1", "http://")

		gotSanJoined := sanitizeBigQueryAdminError(joined, "fallback")
		if gotSanJoined == nil {
			t.Fatal("sanitizeBigQueryAdminError(joined) = nil, want sanitized error")
		}
		assertNoLeak(t, "sanitizeBigQueryAdminError(joined)", gotSanJoined.Error(),
			secretUser, secretPass, secretToken, "127.0.0.1", "http://")

		urlWrappingMulti := &url.Error{
			Op:  "Get",
			URL: rawURL,
			Err: errors.Join(syscall.ECONNREFUSED, context.DeadlineExceeded),
		}
		if !containsUnsanitizedAdminError(urlWrappingMulti) {
			t.Fatal("containsUnsanitizedAdminError(url.Error wrapping errors.Join) = false, want true")
		}
		gotMulti := ensureSanitizedAdminError(urlWrappingMulti, "fallback")
		if gotMulti == nil {
			t.Fatal("ensureSanitizedAdminError(urlWrappingMulti) = nil, want sanitized error")
		}
		assertNoLeak(t, "ensureSanitizedAdminError(urlWrappingMulti)", gotMulti.Error(),
			secretUser, secretPass, secretToken, "127.0.0.1", "http://")

		spoofedNetErr := testSpoofingNetError{msg: "dial " + rawURL + " failed"}
		if !containsUnsanitizedAdminError(spoofedNetErr) {
			t.Fatal("containsUnsanitizedAdminError(spoofedNetErr) = false, want true")
		}
		gotSpoofed := ensureSanitizedAdminError(spoofedNetErr, "fallback")
		if gotSpoofed == nil {
			t.Fatal("ensureSanitizedAdminError(spoofedNetErr) = nil, want sanitized error")
		}
		assertNoLeak(t, "ensureSanitizedAdminError(spoofedNetErr)", gotSpoofed.Error(),
			secretUser, secretPass, secretToken, "127.0.0.1", "http://")
	})
}

type testSpoofingNetError struct {
	msg string
}

func (e testSpoofingNetError) Error() string   { return e.msg }
func (e testSpoofingNetError) Timeout() bool   { return false }
func (e testSpoofingNetError) Temporary() bool { return false }
func (e testSpoofingNetError) Is(target error) bool {
	return errors.Is(target, context.DeadlineExceeded) || errors.Is(target, syscall.ECONNREFUSED)
}

func TestRunWarmupFaultFreeDuplicateRejectedUnderThrottleFlag(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(true)

	var injected atomic.Bool
	fakeSrv.SetBeforeCommitHook(func(_ string, serialized [][]byte) [][]byte {
		if len(serialized) > 0 && !injected.Swap(true) {
			// Inject a silent duplicate during fault-free warmup before any throttle fires.
			return append(slices.Clone(serialized), slices.Clone(serialized[0]))
		}
		return serialized
	})

	cfg := RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"logs"},
		Workers:               1,
		BatchSize:             4,
		TargetRate:            8,
		WarmupDuration:        180 * time.Millisecond,
		Duration:              250 * time.Millisecond,
		SimulateThrottleEvery: 50, // high period -> 0 throttles during warmup
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	_, _, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr == nil || !strings.Contains(hardErr.Error(), "warmup failed gate") {
		t.Fatalf("runSingleSignalWithFake error = %v, want bqfake warmup failed gate even with SimulateThrottleEvery>0", hardErr)
	}
	if !injected.Load() {
		t.Fatal("expected warmup duplicate hook to fire")
	}
}

func TestRunLegitimateRetryPlusStrayDuplicateRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(true)
	fakeSrv.EnqueueFault(bqfake.Fault{
		Mode:  bqfake.FaultCommitThenStreamClosed,
		Table: "otel_logs",
	})

	var batchCommits atomic.Int32
	var strayInjected atomic.Bool
	fakeSrv.SetBeforeCommitHook(func(_ string, serialized [][]byte) [][]byte {
		// Batch 1 hits FaultCommitThenStreamClosed (commit 1) and retries (commit 2).
		// On clean batch 2 (commit 3), inject 1 stray duplicate row that has no uncertain credit.
		n := batchCommits.Add(1)
		if n == 3 && len(serialized) > 0 && !strayInjected.Swap(true) {
			return append(slices.Clone(serialized), slices.Clone(serialized[0]))
		}
		return serialized
	})

	cfg := RunnerConfig{
		Mode:             ModeBQFake,
		Signals:          []string{"logs"},
		Workers:          1,
		BatchSize:        2,
		maxBatches:       2,
		Duration:         5 * time.Second,
		WarmupDuration:   0,
		SimulateAckDelay: time.Millisecond,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil {
		t.Fatalf("unexpected hardErr: %v", hardErr)
	}
	if !strayInjected.Load() {
		t.Fatal("expected stray duplicate on batch 2 to fire")
	}
	if res.ObservedUncertainCommitFaults != 1 || res.ObservedUncertainCommitRows != 2 {
		t.Fatalf("ObservedUncertainCommit=(%d,%d), want (1,2)", res.ObservedUncertainCommitFaults, res.ObservedUncertainCommitRows)
	}
	if res.UnexplainedReplayRows != 1 || res.Telemetry.ReplayedRows != 3 {
		t.Fatalf("UnexplainedReplayRows=%d ReplayedRows=%d, want 1 / 3", res.UnexplainedReplayRows, res.Telemetry.ReplayedRows)
	}
	lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
	if lossErr == nil || !strings.Contains(lossErr.Error(), "unexplained_replays=1") {
		t.Fatalf("checkSignalResultLossless = %v, want failure citing unexplained_replays=1", lossErr)
	}
}

func TestLatencyHistogramZeroAllocsFixedSizeMergeAndAccuracy(t *testing.T) {
	if size := unsafe.Sizeof(latencyHistogram{}); size > 16*1024 {
		t.Fatalf("latencyHistogram size = %d bytes, want <= 16384 bytes", size)
	}
	var allocHist latencyHistogram
	if allocs := testing.AllocsPerRun(500, func() {
		allocHist.Record(12.345)
	}); allocs != 0 {
		t.Fatalf("latencyHistogram.Record allocations = %v, want 0", allocs)
	}

	var empty latencyHistogram
	if s := empty.Summary(); s != (LatencySummary{}) {
		t.Fatalf("empty.Summary() = %+v, want zero", s)
	}

	// Sub-millisecond exactness, negative clamping, NaN skip, overflow tracking, and worker Merge.
	const nSamples = 100_000
	samples := make([]float64, nSamples)
	var workers [4]latencyHistogram
	for i := range nSamples {
		// Deterministic bimodal + tail distribution from 0.02 ms to 450 ms.
		var ms float64
		switch {
		case i%100 == 99:
			ms = 120.0 + float64(i%330)
		case i%10 == 0:
			ms = 15.0 + float64(i%40)
		default:
			ms = 0.02 + float64(i%800)*0.005
		}
		samples[i] = ms
		workers[i%4].Record(ms)
	}
	workers[0].Record(math.NaN())
	var merged latencyHistogram
	for i := range workers {
		merged.Merge(&workers[i])
	}
	merged.Reset()
	for i := range workers {
		merged.Merge(&workers[i])
	}
	got := merged.Summary()
	exact := computeLatencySummary(samples)
	if got.Samples != exact.Samples || got.MinMs != exact.MinMs || got.MaxMs != exact.MaxMs || got.MeanMs != exact.MeanMs {
		t.Fatalf("exact fields mismatch got=%+v exact=%+v", got, exact)
	}
	checkWithinPct := func(label string, g, want float64) {
		t.Helper()
		diff := math.Abs(g - want)
		if diff > max(0.05, want*0.03) {
			t.Fatalf("%s = %v, exact = %v (diff=%v > tolerance)", label, g, want, diff)
		}
	}
	checkWithinPct("P50Ms", got.P50Ms, exact.P50Ms)
	checkWithinPct("P95Ms", got.P95Ms, exact.P95Ms)
	checkWithinPct("P99Ms", got.P99Ms, exact.P99Ms)

	// Overflow sample (> ~268.4s) retains exact Min/Max/Mean and maps quantile cleanly.
	var overHist latencyHistogram
	overHist.Record(-1.5) // clamped to 0
	overHist.Record(300_000.0)
	overSum := overHist.Summary()
	if overSum.Samples != 2 || overSum.MinMs != 0 || overSum.MaxMs != 300_000.0 || overSum.P99Ms != 300_000.0 {
		t.Fatalf("overflow summary = %+v, want Samples=2 Min=0 Max=300000 P99=300000", overSum)
	}
}

func TestEnsureEphemeralDedupViewFailsClosed(t *testing.T) {
	t.Parallel()
	specs := []ephemeralTableSpec{{
		signal: "logs",
		table:  "logs_tbl",
	}}
	const viewID = "logs_tbl_dedup"
	const fqView = "live-proj.ds." + viewID

	type mockViewState struct {
		mu             sync.Mutex
		getStatuses    []int
		getBodies      []map[string]any
		patchStatuses  []int
		getCalls       int
		patchCalls     int
		onFirstRequest func()
	}

	newServer := func(t *testing.T, st *mockViewState) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tables"):
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				ref, _ := body["tableReference"].(map[string]any)
				tid, _ := ref["tableId"].(string)
				if tid == viewID {
					w.WriteHeader(http.StatusConflict)
					_, _ = io.WriteString(w, `{"error":{"code":409,"message":"view already exists"}}`)
					return
				}
				_, _ = fmt.Fprintf(w, `{"tableReference":{"projectId":"live-proj","datasetId":"ds","tableId":%q},"type":"TABLE"}`, tid)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tables/"+viewID):
				st.mu.Lock()
				idx := st.getCalls
				st.getCalls++
				if st.onFirstRequest != nil && idx == 0 {
					st.onFirstRequest()
				}
				status := http.StatusOK
				if idx < len(st.getStatuses) {
					status = st.getStatuses[idx]
				} else if len(st.getStatuses) > 0 {
					status = st.getStatuses[len(st.getStatuses)-1]
				}
				var payload map[string]any
				if idx < len(st.getBodies) {
					payload = st.getBodies[idx]
				} else if len(st.getBodies) > 0 {
					payload = st.getBodies[len(st.getBodies)-1]
				}
				st.mu.Unlock()
				if status != http.StatusOK {
					w.WriteHeader(status)
					_, _ = fmt.Fprintf(w, `{"error":{"code":%d,"message":"secret-metadata-leak-https://user:pw@host.internal"}}`, status)
					return
				}
				_ = json.NewEncoder(w).Encode(payload)
			case (r.Method == http.MethodPatch || r.Method == http.MethodPut) && strings.Contains(r.URL.Path, "/tables/"+viewID):
				st.mu.Lock()
				idx := st.patchCalls
				st.patchCalls++
				status := http.StatusOK
				if idx < len(st.patchStatuses) {
					status = st.patchStatuses[idx]
				} else if len(st.patchStatuses) > 0 {
					status = st.patchStatuses[len(st.patchStatuses)-1]
				}
				st.mu.Unlock()
				if status != http.StatusOK {
					w.WriteHeader(status)
					_, _ = fmt.Fprintf(w, `{"error":{"code":%d,"message":"secret-update-leak-https://user:pw@host.internal"}}`, status)
					return
				}
				_, _ = fmt.Fprintf(w, `{"tableReference":{"projectId":"live-proj","datasetId":"ds","tableId":%q},"type":"VIEW"}`, viewID)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	staleViewBody := map[string]any{
		"tableReference": map[string]any{"projectId": "live-proj", "datasetId": "ds", "tableId": viewID},
		"type":           "VIEW",
		"etag":           "etag-1",
		"view": map[string]any{
			"query":        "SELECT 1",
			"useLegacySql": true,
		},
	}

	t.Run("MetadataReadFailureAfter409", func(t *testing.T) {
		st := &mockViewState{getStatuses: []int{http.StatusForbidden}}
		srv := newServer(t, st)
		err := ensureEphemeralDatasetTables(
			t.Context(), "live-proj", "ds", specs,
			option.WithEndpoint(srv.URL+"/bigquery/v2/"),
			option.WithoutAuthentication(),
		)
		if err == nil {
			t.Fatal("expected error when dedup view metadata read fails after 409 conflict")
		}
		for _, want := range []string{fqView, "HTTP 403"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want %q", err.Error(), want)
			}
		}
		if strings.Contains(err.Error(), "secret-metadata-leak") || strings.Contains(err.Error(), "user:pw") {
			t.Fatalf("error leaked unsanitized details: %q", err.Error())
		}
	})

	t.Run("ExistingNonViewObjectAfter409", func(t *testing.T) {
		st := &mockViewState{
			getStatuses: []int{http.StatusOK},
			getBodies: []map[string]any{{
				"tableReference": map[string]any{"projectId": "live-proj", "datasetId": "ds", "tableId": viewID},
				"type":           "TABLE",
				"etag":           "etag-tbl",
			}},
		}
		srv := newServer(t, st)
		err := ensureEphemeralDatasetTables(
			t.Context(), "live-proj", "ds", specs,
			option.WithEndpoint(srv.URL+"/bigquery/v2/"),
			option.WithoutAuthentication(),
		)
		if err == nil {
			t.Fatal("expected error when _dedup object is a regular TABLE instead of VIEW")
		}
		for _, want := range []string{fqView, "HTTP 409", "TABLE"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want %q", err.Error(), want)
			}
		}
		st.mu.Lock()
		patches := st.patchCalls
		st.mu.Unlock()
		if patches != 0 {
			t.Fatalf("patchCalls = %d, want 0 when existing _dedup object is TABLE", patches)
		}
	})

	t.Run("UnexpectedUnknownTableTypeRedacted", func(t *testing.T) {
		st := &mockViewState{
			getStatuses: []int{http.StatusOK},
			getBodies: []map[string]any{{
				"tableReference": map[string]any{"projectId": "live-proj", "datasetId": "ds", "tableId": viewID},
				"type":           "SECRET_CUSTOM_BACKEND_TYPE",
				"etag":           "etag-secret",
			}},
		}
		srv := newServer(t, st)
		err := ensureEphemeralDatasetTables(
			t.Context(), "live-proj", "ds", specs,
			option.WithEndpoint(srv.URL+"/bigquery/v2/"),
			option.WithoutAuthentication(),
		)
		if err == nil {
			t.Fatal("expected error when _dedup object reports non-allowlisted type")
		}
		for _, want := range []string{fqView, "HTTP 409", "unexpected"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want %q", err.Error(), want)
			}
		}
		if strings.Contains(err.Error(), "SECRET_CUSTOM_BACKEND_TYPE") {
			t.Fatalf("error leaked free-form TableType: %q", err.Error())
		}
	})

	t.Run("ExistingViewWithoutQueryAfter409", func(t *testing.T) {
		st := &mockViewState{
			getStatuses: []int{http.StatusOK},
			getBodies: []map[string]any{{
				"tableReference": map[string]any{"projectId": "live-proj", "datasetId": "ds", "tableId": viewID},
				"type":           "VIEW",
				"etag":           "etag-empty-view",
			}},
		}
		srv := newServer(t, st)
		err := ensureEphemeralDatasetTables(
			t.Context(), "live-proj", "ds", specs,
			option.WithEndpoint(srv.URL+"/bigquery/v2/"),
			option.WithoutAuthentication(),
		)
		if err == nil || !strings.Contains(err.Error(), fqView) {
			t.Fatalf("error = %v, want non-nil error naming %q", err, fqView)
		}
	})

	t.Run("FinalUpdateNonRetryableFailure", func(t *testing.T) {
		st := &mockViewState{
			getStatuses:   []int{http.StatusOK},
			getBodies:     []map[string]any{staleViewBody},
			patchStatuses: []int{http.StatusForbidden},
		}
		srv := newServer(t, st)
		err := ensureEphemeralDatasetTables(
			t.Context(), "live-proj", "ds", specs,
			option.WithEndpoint(srv.URL+"/bigquery/v2/"),
			option.WithoutAuthentication(),
		)
		if err == nil {
			t.Fatal("expected error when final dedup view update fails")
		}
		for _, want := range []string{fqView, "HTTP 403"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want %q", err.Error(), want)
			}
		}
		if strings.Contains(err.Error(), "secret-update-leak") || strings.Contains(err.Error(), "user:pw") {
			t.Fatalf("error leaked unsanitized details: %q", err.Error())
		}
	})

	t.Run("Exhausted412PreconditionRetriesFailsClosed", func(t *testing.T) {
		st := &mockViewState{
			getStatuses:   []int{http.StatusOK, http.StatusOK},
			getBodies:     []map[string]any{staleViewBody, staleViewBody},
			patchStatuses: []int{http.StatusPreconditionFailed, http.StatusPreconditionFailed},
		}
		srv := newServer(t, st)
		err := ensureEphemeralDatasetTables(
			t.Context(), "live-proj", "ds", specs,
			option.WithEndpoint(srv.URL+"/bigquery/v2/"),
			option.WithoutAuthentication(),
		)
		if err == nil {
			t.Fatal("expected error when 412 ETag retries exhaust")
		}
		for _, want := range []string{fqView, "HTTP 412"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want %q", err.Error(), want)
			}
		}
		st.mu.Lock()
		gets, patches := st.getCalls, st.patchCalls
		st.mu.Unlock()
		if gets != 2 || patches != 2 {
			t.Fatalf("gets=%d patches=%d, want 2/2 for bounded single 412 retry", gets, patches)
		}
	})

	t.Run("EmptyETagStaleViewFailsClosedWithoutPatch", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body map[string]any
		}{
			{
				name: "missing_etag",
				body: map[string]any{
					"tableReference": map[string]any{"projectId": "live-proj", "datasetId": "ds", "tableId": viewID},
					"type":           "VIEW",
					"view": map[string]any{
						"query":        "SELECT 1",
						"useLegacySql": false,
					},
				},
			},
			{
				name: "whitespace_etag",
				body: map[string]any{
					"tableReference": map[string]any{"projectId": "live-proj", "datasetId": "ds", "tableId": viewID},
					"type":           "VIEW",
					"etag":           "   ",
					"view": map[string]any{
						"query":        "SELECT 1",
						"useLegacySql": true,
					},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				st := &mockViewState{
					getStatuses: []int{http.StatusOK},
					getBodies:   []map[string]any{tc.body},
				}
				srv := newServer(t, st)
				err := ensureEphemeralDatasetTables(
					t.Context(), "live-proj", "ds", specs,
					option.WithEndpoint(srv.URL+"/bigquery/v2/"),
					option.WithoutAuthentication(),
				)
				if err == nil {
					t.Fatal("expected error when stale _dedup view is missing ETag")
				}
				for _, want := range []string{
					fmt.Sprintf("updating existing ephemeral deduplication view %s", fqView),
					"existing view metadata is missing an ETag; refusing unconditional update",
				} {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("error = %q, want %q", err.Error(), want)
					}
				}
				st.mu.Lock()
				gets, patches := st.getCalls, st.patchCalls
				st.mu.Unlock()
				if gets != 1 || patches != 0 {
					t.Fatalf("gets=%d patches=%d, want 1/0 (must refuse unconditional PATCH)", gets, patches)
				}
			})
		}
	})

	t.Run("Retry412ThenSucceed", func(t *testing.T) {
		st := &mockViewState{
			getStatuses:   []int{http.StatusOK, http.StatusOK},
			getBodies:     []map[string]any{staleViewBody, staleViewBody},
			patchStatuses: []int{http.StatusPreconditionFailed, http.StatusOK},
		}
		srv := newServer(t, st)
		if err := ensureEphemeralDatasetTables(
			t.Context(), "live-proj", "ds", specs,
			option.WithEndpoint(srv.URL+"/bigquery/v2/"),
			option.WithoutAuthentication(),
		); err != nil {
			t.Fatalf("ensureEphemeralDatasetTables unexpected error after 412 retry: %v", err)
		}
		st.mu.Lock()
		gets, patches := st.getCalls, st.patchCalls
		st.mu.Unlock()
		if gets != 2 || patches != 2 {
			t.Fatalf("gets=%d patches=%d, want 2/2", gets, patches)
		}
	})

	t.Run("ContextCanceledDuringMetadataPreserved", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		st := &mockViewState{
			getStatuses: []int{http.StatusInternalServerError},
			onFirstRequest: func() {
				cancel()
			},
		}
		srv := newServer(t, st)
		err := ensureEphemeralDatasetTables(
			ctx, "live-proj", "ds", specs,
			option.WithEndpoint(srv.URL+"/bigquery/v2/"),
			option.WithoutAuthentication(),
		)
		if err == nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}

func TestEnsureEphemeralDatasetTablesRejectsNonRegularTableConflict(t *testing.T) {
	t.Parallel()
	specs := []ephemeralTableSpec{{
		signal: "traces",
		table:  "shared_collision_tbl",
	}}
	const fqTable = "live-proj.ds.shared_collision_tbl"

	for _, tc := range []struct {
		name     string
		status   int
		body     string
		wantSubs []string
		forbid   []string
	}{
		{
			name:     "ExistingViewAtBaseTable409",
			status:   http.StatusOK,
			body:     `{"tableReference":{"projectId":"live-proj","datasetId":"ds","tableId":"shared_collision_tbl"},"type":"VIEW"}`,
			wantSubs: []string{"HTTP 409", "VIEW"},
		},
		{
			name:     "UnexpectedUnknownTableTypeRedacted",
			status:   http.StatusOK,
			body:     `{"tableReference":{"projectId":"live-proj","datasetId":"ds","tableId":"shared_collision_tbl"},"type":"SECRET_CUSTOM_BACKEND_TYPE"}`,
			wantSubs: []string{"HTTP 409", "unexpected"},
			forbid:   []string{"SECRET_CUSTOM_BACKEND_TYPE"},
		},
		{
			name:     "MetadataReadErrorAfterBaseTable409",
			status:   http.StatusForbidden,
			body:     `{"error":{"code":403,"message":"denied"}}`,
			wantSubs: []string{"HTTP 403"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tables"):
					w.WriteHeader(http.StatusConflict)
					_, _ = io.WriteString(w, `{"error":{"code":409,"message":"already exists"}}`)
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tables/shared_collision_tbl"):
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.body)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			err := ensureEphemeralDatasetTables(
				t.Context(), "live-proj", "ds", specs,
				option.WithEndpoint(srv.URL+"/bigquery/v2/"),
				option.WithoutAuthentication(),
			)
			if err == nil {
				t.Fatal("expected ensureEphemeralDatasetTables to fail closed")
			}
			for _, want := range append([]string{fqTable}, tc.wantSubs...) {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("err = %q, want %q", err.Error(), want)
				}
			}
			for _, bad := range tc.forbid {
				if strings.Contains(err.Error(), bad) {
					t.Fatalf("err leaked forbidden string %q: %q", bad, err.Error())
				}
			}
		})
	}
}

func TestAllowPartialFailuresRequiresMatchedRowsWhenReconciled(t *testing.T) {
	for _, mode := range []string{ModeBQFake, ModeCollector} {
		t.Run("UnitGate/"+mode, func(t *testing.T) {
			partialCfg := RunnerConfig{
				Mode:                 mode,
				Signals:              []string{"logs"},
				AllowPartialFailures: true,
			}
			zeroMatchedRes := SignalResult{
				Signal:           "logs",
				Mode:             mode,
				BatchesAttempted: 1,
				BatchesSucceeded: 1,
				RecordsSubmitted: 4,
				DeliveredRows:    3,
				MatchedRows:      0,
				MissingRows:      4,
				UnexpectedRows:   3,
				Reconciled:       true,
				Latency:          LatencySummary{Samples: 1},
				Telemetry:        TelemetrySnapshot{AcknowledgedRows: 4},
			}
			err := checkSignalResultLossless(partialCfg, "logs", zeroMatchedRes, nil)
			if err == nil || !strings.Contains(err.Error(), "matched 0 submitted rows") {
				t.Fatalf("checkSignalResultLossless(zero matched) = %v, want matched 0 submitted rows error", err)
			}

			someMatchedRes := zeroMatchedRes
			someMatchedRes.MatchedRows = 1
			someMatchedRes.MissingRows = 3
			someMatchedRes.UnexpectedRows = 2
			if err := checkSignalResultLossless(partialCfg, "logs", someMatchedRes, nil); err != nil {
				t.Fatalf("checkSignalResultLossless(MatchedRows=1) unexpected error: %v", err)
			}
		})
	}

	t.Run("EndToEndBQFakeAllSubmittedLostWithUnexpectedRowFails", func(t *testing.T) {
		enc, err := protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
		}
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)

		unrelatedTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
		var (
			nextID   atomic.Int64
			replaced atomic.Bool
		)
		fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table != "otel_logs" || len(serialized) == 0 {
				return serialized
			}
			replaced.Store(true)
			out := make([][]byte, 0, len(serialized))
			for range serialized {
				id := nextID.Add(1)
				raw, eErr := enc.Encode(transform.Row{
					"timestamp":               unrelatedTS.UnixMicro(),
					"timestamp_source":        "observed",
					"time_unix_nano":          unrelatedTS.UnixNano(),
					"observed_time_unix_nano": unrelatedTS.UnixNano(),
					"receive_time":            unrelatedTS.UnixMicro(),
					"receive_time_unix_nano":  unrelatedTS.UnixNano(),
					"log_name":                "projects/test-project/logs/unrelated",
					"insert_id":               fmt.Sprintf("unrelated-%d", id),
					"body":                    `"unrelated"`,
				})
				if eErr != nil {
					t.Errorf("Encode(unrelated-%d): %v", id, eErr)
					return serialized
				}
				out = append(out, raw)
			}
			return out
		})

		cfg := RunnerConfig{
			Mode:                 ModeBQFake,
			Signals:              []string{"logs"},
			WorkloadProfile:      WorkloadProfileAccessLogs,
			UpstreamInsertID:     true,
			Workers:              1,
			BatchSize:            2,
			maxBatches:           1,
			Duration:             5 * time.Second,
			WarmupDuration:       0,
			AllowPartialFailures: true,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("runSingleSignalWithFake hardErr = %v, want nil", hardErr)
		}
		if !replaced.Load() {
			t.Fatal("steady commit replacement hook never fired")
		}
		if !res.Reconciled || res.DeliveredRows != res.RecordsSubmitted || res.MatchedRows != 0 || res.UnexpectedRows != res.RecordsSubmitted || res.MissingRows != res.RecordsSubmitted {
			t.Fatalf("got (reconciled=%v, delivered=%d, matched=%d, unexpected=%d, missing=%d, submitted=%d), want (true, %d, 0, %d, %d, %d)",
				res.Reconciled, res.DeliveredRows, res.MatchedRows, res.UnexpectedRows, res.MissingRows, res.RecordsSubmitted,
				res.RecordsSubmitted, res.RecordsSubmitted, res.RecordsSubmitted, res.RecordsSubmitted)
		}
		lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
		if lossErr == nil || !strings.Contains(lossErr.Error(), "matched 0 submitted rows") {
			t.Fatalf("checkSignalResultLossless(AllowPartialFailures=true, MatchedRows=0) = %v, want matched 0 submitted rows error", lossErr)
		}
	})
}

func TestValidateRunConfigPreflightDedupAndTableOptionConflicts(t *testing.T) {
	writeTempCfg := func(t *testing.T, body string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "collector.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write temp config: %v", err)
		}
		return p
	}
	bin := os.Args[0]

	t.Run("DedupViewCollidesWithOtherSignalTableInBothOrdersWhenProvisioned", func(t *testing.T) {
		credsFile := filepath.Join(t.TempDir(), "creds.json")
		if err := os.WriteFile(credsFile, []byte(`{"type":"service_account"}`), 0o600); err != nil {
			t.Fatalf("write creds: %v", err)
		}
		noAuthYAML := `
receivers:
  otlp: {}
exporters:
  bigquery/logs:
    project: live-proj
    dataset: placeholder_ds
    location: US
    logs:
      table: events
    quarantine:
      table: quarantine_logs
    endpoint:
      url: 127.0.0.1:44321
      admin_url: http://127.0.0.1:44322/bigquery/v2/
      insecure: true
      without_authentication: true
  bigquery/traces:
    project: live-proj
    dataset: placeholder_ds
    location: US
    traces:
      table: events_dedup
    quarantine:
      table: quarantine_traces
    endpoint:
      url: 127.0.0.1:44321
      admin_url: http://127.0.0.1:44322/bigquery/v2/
      insecure: true
      without_authentication: true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
`
		autoCreateYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery/logs:
    project: live-proj
    dataset: placeholder_ds
    location: US
    credentials:
      file: %q
    logs:
      table: events
    quarantine:
      table: quarantine_logs
  bigquery/traces:
    project: live-proj
    dataset: placeholder_ds
    location: US
    credentials:
      file: %q
    traces:
      table: events_dedup
    quarantine:
      table: quarantine_traces
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
`, credsFile, credsFile)
		for _, modeTC := range []struct {
			name string
			yaml string
		}{
			{name: "ParentProvisionedNoAuth", yaml: noAuthYAML},
			{name: "ExporterAutoCreateTables", yaml: autoCreateYAML},
		} {
			t.Run(modeTC.name, func(t *testing.T) {
				cfgPath := writeTempCfg(t, modeTC.yaml)
				for _, order := range [][]string{{"logs", "traces"}, {"traces", "logs"}} {
					cfg := RunnerConfig{
						Mode:               ModeCollector,
						CollectorAllowLive: true,
						EphemeralDataset:   true,
						ProjectID:          "live-proj",
						Location:           "US",
						CollectorBin:       bin,
						CollectorConfig:    cfgPath,
						Signals:            order,
					}
					err := validateRunConfig(t.Context(), &cfg, nil)
					if err == nil {
						t.Fatalf("order=%v: expected preflight collision error between events_dedup view and table", order)
					}
					for _, want := range []string{"events_dedup", "bigquery/logs", "bigquery/traces"} {
						if !strings.Contains(err.Error(), want) {
							t.Fatalf("order=%v: err = %q, want %q", order, err.Error(), want)
						}
					}
				}
			})
		}
	})

	t.Run("ExistingDatasetWithoutViewProvisioningAllowsDedupNamedTable", func(t *testing.T) {
		rawYAML := `
receivers:
  otlp: {}
exporters:
  bigquery/logs:
    project: live-proj
    dataset: existing_ds
    location: US
    auto_create:
      tables: false
      companion_views: false
    logs:
      table: events
    endpoint:
      url: 127.0.0.1:44321
      admin_url: http://127.0.0.1:44322/bigquery/v2/
      insecure: true
      without_authentication: true
  bigquery/traces:
    project: live-proj
    dataset: existing_ds
    location: US
    auto_create:
      tables: false
      companion_views: false
    traces:
      table: events_dedup
    endpoint:
      url: 127.0.0.1:44321
      admin_url: http://127.0.0.1:44322/bigquery/v2/
      insecure: true
      without_authentication: true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
`
		cfgPath := writeTempCfg(t, rawYAML)
		for _, order := range [][]string{{"logs", "traces"}, {"traces", "logs"}} {
			cfg := RunnerConfig{
				Mode:               ModeCollector,
				CollectorAllowLive: true,
				EphemeralDataset:   false,
				ProjectID:          "live-proj",
				DatasetID:          "existing_ds",
				Location:           "US",
				CollectorBin:       bin,
				CollectorConfig:    cfgPath,
				Signals:            order,
			}
			if err := validateRunConfig(t.Context(), &cfg, nil); err != nil {
				t.Fatalf("order=%v: validateRunConfig on existing dataset without view provisioning returned unexpected error: %v", order, err)
			}
		}

		// Fake mode also does not provision BigQuery views and must not falsely reject.
		fakeCfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs", "traces"},
		}
		if err := validateRunConfig(t.Context(), &fakeCfg, nil); err != nil {
			t.Fatalf("validateRunConfig(fake mode without view provisioning) unexpected error: %v", err)
		}
	})

	t.Run("DedupViewCollidesWithQuarantineTableWhenProvisioned", func(t *testing.T) {
		rawYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: live-proj
    dataset: placeholder_ds
    location: US
    logs:
      table: events
    quarantine:
      enabled: true
      table: events_dedup
    endpoint:
      url: 127.0.0.1:44321
      admin_url: http://127.0.0.1:44322/bigquery/v2/
      insecure: true
      without_authentication: true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorAllowLive: true,
			EphemeralDataset:   true,
			ProjectID:          "live-proj",
			Location:           "US",
			CollectorBin:       bin,
			CollectorConfig:    writeTempCfg(t, rawYAML),
			Signals:            []string{"logs"},
		}
		err := validateRunConfig(t.Context(), &cfg, nil)
		if err == nil || !strings.Contains(err.Error(), "events_dedup") {
			t.Fatalf("err = %v, want preflight collision on events_dedup", err)
		}
	})

	t.Run("SharedQuarantineConflictingOptionsRejectedInBothOrders", func(t *testing.T) {
		cases := []struct {
			name    string
			qLogs   string
			qTraces string
			extraL  string
			extraT  string
			wantOpt string
		}{
			{
				name:    "PartitionExpirationDays",
				qLogs:   "partition_expiration_days: 7",
				qTraces: "partition_expiration_days: 30",
				wantOpt: "partition_expiration_days",
			},
			{
				name:    "KMSKeyName",
				qLogs:   "kms_key_name: projects/p/locations/us/keyRings/r/cryptoKeys/k1",
				qTraces: "kms_key_name: projects/p/locations/us/keyRings/r/cryptoKeys/k2",
				wantOpt: "kms_key_name",
			},
			{
				name:    "Labels",
				qLogs:   "labels:\n        team: logs",
				qTraces: "labels:\n        team: traces",
				wantOpt: "labels",
			},
			{
				name:    "RequirePartitionFilter",
				qLogs:   "require_partition_filter: true",
				qTraces: "require_partition_filter: false",
				wantOpt: "require_partition_filter",
			},
			{
				name:    "MaxStaleness",
				qLogs:   "max_staleness: 1h",
				qTraces: "max_staleness: 2h",
				wantOpt: "max_staleness",
			},
			{
				name:    "TopLevelKMSInheritedIntoQuarantine",
				extraL:  "\n    kms_key_name: projects/p/locations/us/keyRings/r/cryptoKeys/k1",
				extraT:  "\n    kms_key_name: projects/p/locations/us/keyRings/r/cryptoKeys/k2",
				wantOpt: "kms_key_name",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rawYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery/logs:
    project: p
    dataset: d%s
    logs:
      table: logs_tbl
    quarantine:
      enabled: true
      table: rejected_rows
      %s
  bigquery/traces:
    project: p
    dataset: d%s
    traces:
      table: traces_tbl
    quarantine:
      enabled: true
      table: rejected_rows
      %s
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
`, tc.extraL, tc.qLogs, tc.extraT, tc.qTraces)
				cfgPath := writeTempCfg(t, rawYAML)
				for _, order := range [][]string{{"logs", "traces"}, {"traces", "logs"}} {
					cfg := RunnerConfig{
						Mode:            ModeCollector,
						CollectorBin:    bin,
						CollectorConfig: cfgPath,
						Signals:         order,
					}
					err := validateRunConfig(t.Context(), &cfg, nil)
					if err == nil {
						t.Fatalf("order=%v: expected conflict on %s", order, tc.wantOpt)
					}
					for _, want := range []string{tc.wantOpt, "rejected_rows", "bigquery/logs", "bigquery/traces"} {
						if !strings.Contains(err.Error(), want) {
							t.Fatalf("order=%v: err = %q, want %q", order, err.Error(), want)
						}
					}
				}
			})
		}

		// Identical shared quarantine options across two exporters pass cleanly.
		sameYAML := `
receivers:
  otlp: {}
exporters:
  bigquery/logs:
    project: p
    dataset: d
    logs:
      table: logs_tbl
    quarantine:
      enabled: true
      table: rejected_rows
      partition_expiration_days: 14
      kms_key_name: projects/p/locations/us/keyRings/r/cryptoKeys/shared
      labels:
        env: bench
  bigquery/traces:
    project: p
    dataset: d
    traces:
      table: traces_tbl
    quarantine:
      enabled: true
      table: rejected_rows
      partition_expiration_days: 14
      kms_key_name: projects/p/locations/us/keyRings/r/cryptoKeys/shared
      labels:
        env: bench
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
`
		okCfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: writeTempCfg(t, sameYAML),
			Signals:         []string{"logs", "traces"},
		}
		if err := validateRunConfig(t.Context(), &okCfg, nil); err != nil {
			t.Fatalf("validateRunConfig(identical shared quarantine) unexpected error: %v", err)
		}
	})

	t.Run("ExistingDatasetAllowsPerExporterLabelsAndKMS", func(t *testing.T) {
		rawYAML := `
receivers:
  otlp: {}
exporters:
  bigquery/logs:
    project: live-proj
    dataset: existing_ds
    location: US
    kms_key_name: projects/live-proj/locations/us/keyRings/r/cryptoKeys/logs-key
    labels:
      component: logs
    logs:
      table: otel_logs
    quarantine:
      table: quarantine_logs
    endpoint:
      url: 127.0.0.1:44321
      admin_url: http://127.0.0.1:44322/bigquery/v2/
      insecure: true
      without_authentication: true
  bigquery/traces:
    project: live-proj
    dataset: existing_ds
    location: US
    kms_key_name: projects/live-proj/locations/us/keyRings/r/cryptoKeys/traces-key
    labels:
      component: traces
    traces:
      table: otel_spans
    quarantine:
      table: quarantine_traces
    endpoint:
      url: 127.0.0.1:44321
      admin_url: http://127.0.0.1:44322/bigquery/v2/
      insecure: true
      without_authentication: true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
`
		cfgPath := writeTempCfg(t, rawYAML)
		existingDSCfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorAllowLive: true,
			CollectorBin:       bin,
			CollectorConfig:    cfgPath,
			ProjectID:          "live-proj",
			DatasetID:          "existing_ds",
			Location:           "US",
			EphemeralDataset:   false,
			Signals:            []string{"logs", "traces"},
		}
		if err := validateRunConfig(t.Context(), &existingDSCfg, nil); err != nil {
			t.Fatalf("validateRunConfig(EphemeralDataset=false with distinct per-exporter labels/kms) unexpected error: %v", err)
		}
		if existingDSCfg.collectorDatasetKMSKey != "" || existingDSCfg.collectorDatasetLabels != nil {
			t.Fatalf("EphemeralDataset=false populated dataset governance fields kms=%q labels=%+v, want empty/nil",
				existingDSCfg.collectorDatasetKMSKey, existingDSCfg.collectorDatasetLabels)
		}

		ephCfg := existingDSCfg
		ephCfg.DatasetID = ""
		ephCfg.EphemeralDataset = true
		if err := validateRunConfig(t.Context(), &ephCfg, nil); err == nil || !strings.Contains(err.Error(), "conflicting collector kms_key_name") {
			t.Fatalf("validateRunConfig(EphemeralDataset=true) = %v, want conflicting collector kms_key_name", err)
		}
	})
}

func TestSignalResultJSONReconciledEmitsZeroMatchedRows(t *testing.T) {
	t.Parallel()
	t.Run("ReconciledZeroMatchedRowsEmittedAndRoundTrips", func(t *testing.T) {
		in := SignalResult{
			Signal:      "logs",
			Mode:        "collector",
			Reconciled:  true,
			MatchedRows: 0,
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("json.Marshal(SignalResult): %v", err)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("json.Unmarshal raw map: %v", err)
		}
		val, exists := obj["matched_rows"]
		if !exists || val != float64(0) {
			t.Fatalf("matched_rows in JSON = (%v, exists=%v), want (0, true); raw=%s", val, exists, raw)
		}

		report := BenchmarkReport{Results: []SignalResult{in}}
		reportRaw, err := json.Marshal(report)
		if err != nil {
			t.Fatalf("json.Marshal(BenchmarkReport): %v", err)
		}
		var outReport BenchmarkReport
		if err := json.Unmarshal(reportRaw, &outReport); err != nil {
			t.Fatalf("json.Unmarshal(BenchmarkReport): %v", err)
		}
		if len(outReport.Results) != 1 || !outReport.Results[0].Reconciled || outReport.Results[0].MatchedRows != 0 {
			t.Fatalf("round-trip result = %+v, want Reconciled=true MatchedRows=0", outReport.Results)
		}
	})

	t.Run("UnreconciledZeroMatchedRowsOmitted", func(t *testing.T) {
		in := SignalResult{
			Signal:      "logs",
			Mode:        "bqfake",
			Reconciled:  false,
			MatchedRows: 0,
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("json.Marshal(SignalResult): %v", err)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("json.Unmarshal raw map: %v", err)
		}
		if val, exists := obj["matched_rows"]; exists {
			t.Fatalf("matched_rows unexpectedly present in unreconciled zero JSON: %v (raw=%s)", val, raw)
		}
	})

	t.Run("NonZeroMatchedRowsEmittedAndRoundTrips", func(t *testing.T) {
		for _, reconciled := range []bool{false, true} {
			in := SignalResult{
				Signal:      "traces",
				Mode:        "collector",
				Reconciled:  reconciled,
				MatchedRows: 42,
			}
			raw, err := json.Marshal(in)
			if err != nil {
				t.Fatalf("json.Marshal(reconciled=%v): %v", reconciled, err)
			}
			var obj map[string]any
			if err := json.Unmarshal(raw, &obj); err != nil {
				t.Fatalf("json.Unmarshal raw map: %v", err)
			}
			if val, exists := obj["matched_rows"]; !exists || val != float64(42) {
				t.Fatalf("reconciled=%v matched_rows = (%v, exists=%v), want (42, true)", reconciled, val, exists)
			}
			var out SignalResult
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatalf("json.Unmarshal(SignalResult): %v", err)
			}
			if out.MatchedRows != 42 || out.Reconciled != reconciled {
				t.Fatalf("round-trip = %+v, want MatchedRows=42 Reconciled=%v", out, reconciled)
			}
		}
	})
}

func TestLiveRESTGDCHAndSTSAudience(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P256): %v", err)
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER}))

	const (
		sovereignUniverse = "apis-tpclp.goog"
		stsAudience       = "https://bigquery." + sovereignUniverse
		issuedToken       = "testbench-gdch-sts-token"
	)

	var (
		stsCalls    atomic.Int32
		stsMu       sync.Mutex
		gotAudience string
		gotJWT      string
	)
	stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if dErr := json.NewDecoder(r.Body).Decode(&body); dErr == nil {
			stsMu.Lock()
			gotAudience = body["audience"]
			gotJWT = body["subject_token"]
			stsMu.Unlock()
		}
		stsCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, issuedToken)
	}))
	t.Cleanup(stsSrv.Close)

	caCertPath := filepath.Join(t.TempDir(), "gdch-testbench-ca.pem")
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stsSrv.Certificate().Raw})
	if err := os.WriteFile(caCertPath, caCertPEM, 0o600); err != nil {
		t.Fatalf("write ca_cert_path: %v", err)
	}

	makeGDCHJSON := func(universe string) string {
		doc := map[string]any{
			"type":           "gdch_service_account",
			"format_version": "1",
			"project":        "gdch-test-proj",
			"name":           "otel-soak-sa",
			"private_key_id": "gdch-key-id-1",
			"private_key":    keyPEM,
			"token_uri":      stsSrv.URL + "/v1/token",
			"ca_cert_path":   caCertPath,
		}
		if universe != "" {
			doc["universe_domain"] = universe
		}
		raw, mErr := json.Marshal(doc)
		if mErr != nil {
			t.Fatalf("json.Marshal(GDCH): %v", mErr)
		}
		return string(raw)
	}

	t.Run("CredentialsEqualIncludesSTSAudience", func(t *testing.T) {
		a := bigqueryexporter.CredentialsConfig{
			File:        "/etc/gdch/key.json",
			STSAudience: "https://bigquery.first.example.invalid",
		}
		b := a
		if !credentialsEqual(a, b) {
			t.Fatal("credentialsEqual returned false for identical STSAudience configs")
		}
		b.STSAudience = "https://bigquery.second.example.invalid"
		if credentialsEqual(a, b) {
			t.Fatal("credentialsEqual returned true when STSAudience differed")
		}
	})

	t.Run("FileAndJSONExchangeSTSTokenAndPropagateEmbeddedUniverseDomain", func(t *testing.T) {
		var gotAdminAuth atomic.Value
		adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAdminAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"gdch-test-proj","datasetId":"otel_ds"},"location":"US"}`))
		}))
		t.Cleanup(adminSrv.Close)

		gdchPayload := makeGDCHJSON(sovereignUniverse)
		gdchFile := filepath.Join(t.TempDir(), "gdch-creds.json")
		if err := os.WriteFile(gdchFile, []byte(gdchPayload), 0o600); err != nil {
			t.Fatalf("write gdchFile: %v", err)
		}

		for _, tc := range []struct {
			name  string
			creds *bigqueryexporter.CredentialsConfig
		}{
			{
				name: "file",
				creds: &bigqueryexporter.CredentialsConfig{
					File:        gdchFile,
					STSAudience: stsAudience,
				},
			},
			{
				name: "json",
				creds: &bigqueryexporter.CredentialsConfig{
					JSON:        configopaque.String(gdchPayload),
					STSAudience: stsAudience,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stsCalls.Store(0)
				stsMu.Lock()
				gotAudience, gotJWT = "", ""
				stsMu.Unlock()
				gotAdminAuth.Store("")

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()

				opts, closeOpts, optErr := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, adminSrv.URL, tc.creds)
				if optErr != nil {
					t.Fatalf("buildLiveRESTClientOptions(%s): %v", tc.name, optErr)
				}
				defer closeOpts()

				if gotUD := extractUniverseDomain(ctx, opts); gotUD != sovereignUniverse {
					t.Fatalf("extractUniverseDomain(%s) = %q, want %q", tc.name, gotUD, sovereignUniverse)
				}

				exists, dsErr := datasetExists(ctx, "gdch-test-proj", "otel_ds", opts...)
				if dsErr != nil {
					t.Fatalf("datasetExists(%s) failed: %v", tc.name, dsErr)
				}
				if !exists {
					t.Fatalf("datasetExists(%s) = false, want true", tc.name)
				}
				if stsCalls.Load() == 0 {
					t.Fatalf("expected GDCH STS exchange for %s, got 0 calls", tc.name)
				}
				stsMu.Lock()
				aud, jwtTok := gotAudience, gotJWT
				stsMu.Unlock()
				if aud != stsAudience {
					t.Errorf("STS audience = %q, want %q", aud, stsAudience)
				}
				if len(strings.Split(jwtTok, ".")) != 3 {
					t.Errorf("STS subject_token = %q, want 3-part ES256 JWT", jwtTok)
				}
				if authHdr, _ := gotAdminAuth.Load().(string); authHdr != "Bearer "+issuedToken {
					t.Errorf("BigQuery REST Authorization = %q, want %q", authHdr, "Bearer "+issuedToken)
				}
			})
		}
	})

	t.Run("MissingOrInvalidSTSAudienceAndUniverseConflictsFailSanitized", func(t *testing.T) {
		gdchPayload := makeGDCHJSON(sovereignUniverse)
		gdchFile := filepath.Join(t.TempDir(), "gdch-secret-path.json")
		if err := os.WriteFile(gdchFile, []byte(gdchPayload), 0o600); err != nil {
			t.Fatalf("write gdchFile: %v", err)
		}

		p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey(P384): %v", err)
		}
		p384DER, err := x509.MarshalPKCS8PrivateKey(p384Key)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey(P384): %v", err)
		}
		p384PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384DER}))
		badCurveJSON, err := json.Marshal(map[string]any{
			"type":           "gdch_service_account",
			"format_version": "1",
			"project":        "gdch-test-proj",
			"name":           "otel-soak-sa",
			"private_key_id": "gdch-key-id-p384",
			"private_key":    p384PEM,
			"token_uri":      stsSrv.URL + "/v1/token",
			"ca_cert_path":   caCertPath,
		})
		if err != nil {
			t.Fatalf("json.Marshal(badCurveJSON): %v", err)
		}

		secrets := []string{keyPEM, p384PEM, gdchFile, "gdch-secret-path", caCertPath, stsSrv.URL, "SECRET_WHITESPACE_AUD"}
		ctx := context.Background()

		for _, tc := range []struct {
			name    string
			creds   *bigqueryexporter.CredentialsConfig
			wantSub string
		}{
			{
				name:    "file_missing_sts_audience",
				creds:   &bigqueryexporter.CredentialsConfig{File: gdchFile},
				wantSub: "credentials.sts_audience must be set",
			},
			{
				name:    "json_missing_sts_audience",
				creds:   &bigqueryexporter.CredentialsConfig{JSON: configopaque.String(gdchPayload)},
				wantSub: "credentials.sts_audience must be set",
			},
			{
				name:    "whitespace_sts_audience",
				creds:   &bigqueryexporter.CredentialsConfig{File: gdchFile, STSAudience: " https://SECRET_WHITESPACE_AUD "},
				wantSub: "invalid credentials.sts_audience",
			},
			{
				name:    "universe_conflict_file",
				creds:   &bigqueryexporter.CredentialsConfig{File: gdchFile, STSAudience: stsAudience, UniverseDomain: "other-universe.goog"},
				wantSub: "conflicts with embedded universe_domain",
			},
			{
				name:    "non_p256_gdch_key_rejected_early",
				creds:   &bigqueryexporter.CredentialsConfig{JSON: configopaque.String(badCurveJSON), STSAudience: stsAudience},
				wantSub: "invalid or rejected credentials",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, _, gotErr := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, "", tc.creds)
				if gotErr == nil || !strings.Contains(gotErr.Error(), tc.wantSub) {
					t.Fatalf("buildLiveRESTClientOptions error = %v, want substring %q", gotErr, tc.wantSub)
				}
				for _, sec := range secrets {
					if sec != "" && strings.Contains(gotErr.Error(), sec) {
						t.Fatalf("error %q leaked secret %q", gotErr.Error(), sec)
					}
				}
			})
		}
	})

	t.Run("AmbientADCAndImpersonationForwardSTSAudience", func(t *testing.T) {
		var gotAdminAuth atomic.Value
		adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAdminAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"gdch-test-proj","datasetId":"otel_ds"},"location":"US"}`))
		}))
		t.Cleanup(adminSrv.Close)

		gdchPayload := makeGDCHJSON(sovereignUniverse)
		gdchADCFile := filepath.Join(t.TempDir(), "gdch-ambient-adc.json")
		if err := os.WriteFile(gdchADCFile, []byte(gdchPayload), 0o600); err != nil {
			t.Fatalf("write gdchADCFile: %v", err)
		}

		t.Run("ambient_adc_forwards_sts_audience", func(t *testing.T) {
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", gdchADCFile)
			stsCalls.Store(0)
			stsMu.Lock()
			gotAudience, gotJWT = "", ""
			stsMu.Unlock()
			gotAdminAuth.Store("")

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			opts, closeOpts, optErr := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, adminSrv.URL, &bigqueryexporter.CredentialsConfig{
				UniverseDomain: sovereignUniverse,
				STSAudience:    stsAudience,
			})
			if optErr != nil {
				t.Fatalf("buildLiveRESTClientOptions(ambient): %v", optErr)
			}
			defer closeOpts()

			exists, dsErr := datasetExists(ctx, "gdch-test-proj", "otel_ds", opts...)
			if dsErr != nil {
				t.Fatalf("datasetExists(ambient) failed: %v", dsErr)
			}
			if !exists {
				t.Fatal("datasetExists(ambient) = false, want true")
			}
			if stsCalls.Load() == 0 {
				t.Fatal("expected GDCH STS exchange for ambient ADC, got 0 calls")
			}
			stsMu.Lock()
			aud := gotAudience
			stsMu.Unlock()
			if aud != stsAudience {
				t.Errorf("ambient ADC STS audience = %q, want %q", aud, stsAudience)
			}
			if authHdr, _ := gotAdminAuth.Load().(string); authHdr != "Bearer "+issuedToken {
				t.Errorf("ambient ADC BigQuery Authorization = %q, want %q", authHdr, "Bearer "+issuedToken)
			}

			// Without STSAudience, ambient GDCH ADC must fail closed when queried.
			optsNoAud, closeNoAud, noAudErr := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, adminSrv.URL, &bigqueryexporter.CredentialsConfig{
				UniverseDomain: sovereignUniverse,
			})
			if noAudErr != nil {
				t.Fatalf("buildLiveRESTClientOptions(ambient without audience): %v", noAudErr)
			}
			defer closeNoAud()
			if _, err := datasetExists(ctx, "gdch-test-proj", "otel_ds", optsNoAud...); err == nil {
				t.Fatal("expected datasetExists(ambient without STSAudience) to fail, got nil")
			}
		})

		t.Run("impersonation_source_forwards_sts_audience", func(t *testing.T) {
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", gdchADCFile)

			iamKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("ecdsa.GenerateKey: %v", err)
			}
			iamHost := "iamcredentials." + sovereignUniverse
			iamTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(19),
				Subject:      pkix.Name{CommonName: iamHost},
				DNSNames:     []string{iamHost},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				IsCA:         true,
			}
			iamCertDER, err := x509.CreateCertificate(rand.Reader, iamTmpl, iamTmpl, &iamKey.PublicKey, iamKey)
			if err != nil {
				t.Fatalf("CreateCertificate: %v", err)
			}
			iamCert, err := x509.ParseCertificate(iamCertDER)
			if err != nil {
				t.Fatalf("ParseCertificate: %v", err)
			}
			iamPool := x509.NewCertPool()
			iamPool.AddCert(iamCert)
			iamPool.AddCert(stsSrv.Certificate())

			var (
				gotIAMAuth atomic.Value
				gotIAMPath atomic.Value
				gotIAMBody atomic.Value
			)
			iamSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotIAMAuth.Store(r.Header.Get("Authorization"))
				gotIAMPath.Store(r.URL.Path)
				rawBody, _ := io.ReadAll(r.Body)
				gotIAMBody.Store(string(rawBody))
				w.Header().Set("Content-Type", "application/json")
				exp := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
				_, _ = fmt.Fprintf(w, `{"accessToken":"testbench-impersonated-bq-tok","expireTime":%q}`, exp)
			}))
			iamSrv.TLS = &tls.Config{
				Certificates: []tls.Certificate{{
					Certificate: [][]byte{iamCertDER},
					PrivateKey:  iamKey,
				}},
			}
			iamSrv.StartTLS()
			t.Cleanup(iamSrv.Close)

			origDefaultTransport := http.DefaultTransport
			clonedTransport := origDefaultTransport.(*http.Transport).Clone()
			clonedTransport.Proxy = nil
			clonedTransport.TLSClientConfig = &tls.Config{RootCAs: iamPool}
			baseDialer := &net.Dialer{Timeout: 5 * time.Second}
			clonedTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == iamHost+":443" {
					return baseDialer.DialContext(ctx, network, iamSrv.Listener.Addr().String())
				}
				host, _, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					return nil, fmt.Errorf("unexpected dial address %q: %w", addr, splitErr)
				}
				if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(host, "localhost") {
					return nil, fmt.Errorf("unexpected external dial to non-loopback host %s", addr)
				}
				return baseDialer.DialContext(ctx, network, addr)
			}
			http.DefaultTransport = clonedTransport
			t.Cleanup(func() {
				clonedTransport.CloseIdleConnections()
				http.DefaultTransport = origDefaultTransport
			})

			stsCalls.Store(0)
			stsMu.Lock()
			gotAudience, gotJWT = "", ""
			stsMu.Unlock()
			gotAdminAuth.Store("")

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			const targetSA = "target-sa@gdch-test-proj.iam.gserviceaccount.com"
			const delegateSA = "delegate-sa@gdch-test-proj.iam.gserviceaccount.com"
			opts, closeOpts, optErr := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, adminSrv.URL, &bigqueryexporter.CredentialsConfig{
				ImpersonateServiceAccount: targetSA,
				ImpersonateDelegates:      []string{delegateSA},
				UniverseDomain:            sovereignUniverse,
				STSAudience:               stsAudience,
			})
			if optErr != nil {
				t.Fatalf("buildLiveRESTClientOptions(impersonate): %v", optErr)
			}
			defer closeOpts()

			exists, dsErr := datasetExists(ctx, "gdch-test-proj", "otel_ds", opts...)
			if dsErr != nil {
				t.Fatalf("datasetExists(impersonate) failed: %v", dsErr)
			}
			if !exists {
				t.Fatal("datasetExists(impersonate) = false, want true")
			}
			if stsCalls.Load() == 0 {
				t.Fatal("expected GDCH source STS exchange for impersonation, got 0 calls")
			}
			stsMu.Lock()
			aud := gotAudience
			stsMu.Unlock()
			if aud != stsAudience {
				t.Errorf("impersonation source STS audience = %q, want %q", aud, stsAudience)
			}
			if iamHdr, _ := gotIAMAuth.Load().(string); iamHdr != "Bearer "+issuedToken {
				t.Errorf("IAM generateAccessToken Authorization = %q, want %q", iamHdr, "Bearer "+issuedToken)
			}
			if iamPath, _ := gotIAMPath.Load().(string); !strings.Contains(iamPath, targetSA+":generateAccessToken") {
				t.Errorf("IAM path = %q, expected %s:generateAccessToken", iamPath, targetSA)
			}
			if iamBody, _ := gotIAMBody.Load().(string); !strings.Contains(iamBody, delegateSA) {
				t.Errorf("IAM request body = %q, expected delegate %q", iamBody, delegateSA)
			}
			if authHdr, _ := gotAdminAuth.Load().(string); authHdr != "Bearer testbench-impersonated-bq-tok" {
				t.Errorf("BigQuery REST Authorization = %q, want %q", authHdr, "Bearer testbench-impersonated-bq-tok")
			}

			// Without STSAudience, GDCH source impersonation must fail closed during
			// source HTTP client creation (when lazyCredentials loads the GDCH key)
			// without leaking key material or file paths.
			_, closeNoAud, noAudErr := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, adminSrv.URL, &bigqueryexporter.CredentialsConfig{
				ImpersonateServiceAccount: targetSA,
				UniverseDomain:            sovereignUniverse,
			})
			if closeNoAud != nil {
				defer closeNoAud()
			}
			if noAudErr == nil {
				t.Fatal("expected buildLiveRESTClientOptions(impersonate without STSAudience) to fail, got nil")
			}
			if !strings.Contains(noAudErr.Error(), "loading credentials.impersonate_service_account:") {
				t.Errorf("impersonate without STSAudience error = %q, expected prefix %q", noAudErr.Error(), "loading credentials.impersonate_service_account:")
			}
			if strings.Contains(noAudErr.Error(), gdchADCFile) || strings.Contains(noAudErr.Error(), "BEGIN PRIVATE KEY") {
				t.Errorf("impersonate without STSAudience error leaked path or key: %q", noAudErr.Error())
			}
		})
	})

	// Keys read only when a client first loads credentials (ambient ADC under
	// any file name, the impersonation source, and sources nested in an
	// impersonated_service_account credential) get the explicit-key checks
	// before any token exchange.
	t.Run("LazilyLoadedGDCHKeysUseExplicitKeyPolicy", func(t *testing.T) {
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
		const targetSA = "target-sa@gdch-test-proj.iam.gserviceaccount.com"

		var (
			adminCalls atomic.Int32
			adminAuth  atomic.Value
		)
		adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			adminCalls.Add(1)
			adminAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"gdch-test-proj","datasetId":"otel_ds"},"location":"US"}`))
		}))
		t.Cleanup(adminSrv.Close)

		// A plain-HTTP token endpoint must never receive the signed assertion.
		var plainCalls atomic.Int32
		plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			plainCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, issuedToken)
		}))
		t.Cleanup(plainSrv.Close)

		// Keep the test hermetic: IAM impersonation requests fail immediately
		// instead of leaving the machine.
		origDefaultTransport := http.DefaultTransport
		loopbackOnly := origDefaultTransport.(*http.Transport).Clone()
		loopbackOnly.Proxy = nil
		loopbackDialer := &net.Dialer{Timeout: 5 * time.Second}
		loopbackOnly.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}
			if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
				return nil, fmt.Errorf("test blocks non-loopback dial to %s", addr)
			}
			return loopbackDialer.DialContext(ctx, network, addr)
		}
		http.DefaultTransport = loopbackOnly
		t.Cleanup(func() {
			loopbackOnly.CloseIdleConnections()
			http.DefaultTransport = origDefaultTransport
		})

		gdchKey := func(tokenURI, universe string) string {
			doc := map[string]any{
				"type":           "gdch_service_account",
				"format_version": "1",
				"project":        "gdch-test-proj",
				"name":           "otel-soak-sa",
				"private_key_id": "gdch-key-id-lazy",
				"private_key":    keyPEM,
				"token_uri":      tokenURI,
				"ca_cert_path":   caCertPath,
			}
			if universe != "" {
				doc["universe_domain"] = universe
			}
			raw, mErr := json.Marshal(doc)
			if mErr != nil {
				t.Fatalf("json.Marshal(GDCH): %v", mErr)
			}
			return string(raw)
		}
		impersonatedWithSource := func(source string) string {
			return `{"type":"impersonated_service_account",` +
				`"service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/` + targetSA + `:generateAccessToken",` +
				`"source_credentials":` + source + `}`
		}
		// writeKey stores a credential under a name without a .json suffix.
		writeKey := func(t *testing.T, contents string) string {
			t.Helper()
			path := filepath.Join(t.TempDir(), "application_default_credentials")
			if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
				t.Fatalf("write key: %v", err)
			}
			return path
		}
		resetCounters := func() {
			stsCalls.Store(0)
			plainCalls.Store(0)
			adminCalls.Store(0)
			adminAuth.Store("")
		}

		httpsOmitted := gdchKey(stsSrv.URL+"/v1/token", "")
		httpsSovereign := gdchKey(stsSrv.URL+"/v1/token", sovereignUniverse)
		plainSovereign := gdchKey(plainSrv.URL+"/v1/token", sovereignUniverse)

		const (
			viaADC  = "adc"
			viaFile = "file"
			viaJSON = "json"
		)
		for _, tc := range []struct {
			name        string
			key         string
			via         string
			impersonate bool
			yamlUD      string
			envUD       string
			stsAudience string
			// atBuild reports that creating the impersonation source client loads
			// the key, so buildLiveRESTClientOptions itself fails.
			atBuild bool
			wantErr string
		}{
			{
				name: "ambient_env_conflict_masked_by_matching_yaml", key: httpsOmitted, via: viaADC,
				yamlUD: "googleapis.com", envUD: sovereignUniverse, stsAudience: stsAudience,
				wantErr: "loading ambient credentials: universe_domain conflict",
			},
			{
				name: "ambient_embedded_universe_conflicts_with_env", key: httpsSovereign, via: viaADC,
				envUD: "other-universe.goog", stsAudience: stsAudience,
				wantErr: "loading ambient credentials: universe_domain conflict",
			},
			{
				name: "ambient_embedded_universe_conflicts_with_yaml", key: httpsSovereign, via: viaADC,
				yamlUD: "googleapis.com", stsAudience: stsAudience,
				wantErr: "loading ambient credentials: universe_domain conflict",
			},
			{
				name: "ambient_embedded_universe_without_configured_universe", key: httpsSovereign, via: viaADC,
				stsAudience: stsAudience,
				wantErr:     "loading ambient credentials: universe_domain conflict",
			},
			{
				name: "ambient_embedded_universe_case_mismatch", key: httpsSovereign, via: viaADC,
				yamlUD: strings.ToUpper(sovereignUniverse), stsAudience: stsAudience,
				wantErr: "loading ambient credentials: universe_domain conflict",
			},
			{
				name: "ambient_plain_http_token_uri", key: plainSovereign, via: viaADC,
				yamlUD: sovereignUniverse, stsAudience: stsAudience,
				wantErr: "loading ambient credentials: invalid or rejected credentials",
			},
			{
				name: "ambient_nested_impersonation_source", key: impersonatedWithSource(plainSovereign), via: viaADC,
				yamlUD: sovereignUniverse, stsAudience: stsAudience,
				wantErr: "loading ambient credentials: invalid or rejected credentials",
			},
			{
				name: "impersonation_source_env_conflict_masked_by_matching_yaml", key: httpsOmitted, via: viaADC,
				impersonate: true, yamlUD: "googleapis.com", envUD: sovereignUniverse, stsAudience: stsAudience, atBuild: true,
				wantErr: "loading credentials.impersonate_service_account: universe_domain conflict",
			},
			{
				name: "impersonation_source_plain_http_token_uri", key: plainSovereign, via: viaADC,
				impersonate: true, yamlUD: sovereignUniverse, stsAudience: stsAudience, atBuild: true,
				wantErr: "loading credentials.impersonate_service_account: invalid or rejected credentials",
			},
			{
				name: "impersonation_source_missing_sts_audience", key: httpsSovereign, via: viaADC,
				impersonate: true, yamlUD: sovereignUniverse, atBuild: true,
				wantErr: "loading credentials.impersonate_service_account: credentials.sts_audience must be set when using gdch_service_account credentials",
			},
			{
				name: "credentials_file_nested_impersonation_source", key: impersonatedWithSource(plainSovereign), via: viaFile,
				yamlUD: sovereignUniverse, stsAudience: stsAudience,
				wantErr: "loading credentials.file: invalid or rejected credentials",
			},
			{
				name: "credentials_json_nested_impersonation_source", key: impersonatedWithSource(plainSovereign), via: viaJSON,
				yamlUD: sovereignUniverse, stsAudience: stsAudience,
				wantErr: "loading credentials.json: invalid or rejected credentials",
			},
			{
				name: "credentials_file_nested_source_env_conflict", key: impersonatedWithSource(httpsOmitted), via: viaFile,
				yamlUD: "googleapis.com", envUD: sovereignUniverse, stsAudience: stsAudience,
				wantErr: "loading credentials.file: universe_domain conflict",
			},
		} {
			t.Run("rejects_before_token_exchange/"+tc.name, func(t *testing.T) {
				resetCounters()
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
				credsCfg := &bigqueryexporter.CredentialsConfig{
					UniverseDomain: tc.yamlUD,
					STSAudience:    tc.stsAudience,
				}
				var keyPath string
				switch tc.via {
				case viaADC:
					keyPath = writeKey(t, tc.key)
					t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", keyPath)
				case viaFile:
					keyPath = writeKey(t, tc.key)
					credsCfg.File = keyPath
					t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
				case viaJSON:
					credsCfg.JSON = configopaque.String(tc.key)
					t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
				}
				if tc.impersonate {
					credsCfg.ImpersonateServiceAccount = targetSA
				}

				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				opts, closeOpts, err := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, adminSrv.URL, credsCfg)
				if closeOpts != nil {
					defer closeOpts()
				}
				switch {
				case tc.atBuild && err == nil:
					t.Fatalf("buildLiveRESTClientOptions succeeded, want %q", tc.wantErr)
				case tc.atBuild:
					if err.Error() != tc.wantErr {
						t.Errorf("buildLiveRESTClientOptions error = %q, want %q", err, tc.wantErr)
					}
				case err != nil:
					t.Fatalf("buildLiveRESTClientOptions: %v", err)
				default:
					if _, err = datasetExists(ctx, "gdch-test-proj", "otel_ds", opts...); err == nil {
						t.Fatal("authenticated request succeeded, want the gdch_service_account policy to reject the key")
					}
					if !strings.Contains(err.Error(), tc.wantErr) {
						t.Errorf("datasetExists error = %q, want it to contain %q", err, tc.wantErr)
					}
				}
				leaks := []string{keyPEM, "BEGIN PRIVATE KEY", plainSrv.URL, stsSrv.URL, caCertPath}
				if keyPath != "" {
					leaks = append(leaks, keyPath)
				}
				for _, leak := range leaks {
					if strings.Contains(err.Error(), leak) {
						t.Errorf("error leaked credential material %q: %q", leak, err)
					}
				}
				if got := stsCalls.Load() + plainCalls.Load(); got != 0 {
					t.Errorf("token endpoints received %d requests, want 0 before the policy check", got)
				}
				if got := adminCalls.Load(); got != 0 {
					t.Errorf("BigQuery received %d requests, want 0", got)
				}
			})
		}

		for _, tc := range []struct {
			name   string
			key    string
			yamlUD string
			envUD  string
		}{
			{name: "matching_yaml_env_and_embedded_universe", key: httpsSovereign, yamlUD: sovereignUniverse, envUD: sovereignUniverse},
			{name: "matching_env_and_embedded_universe", key: httpsSovereign, envUD: sovereignUniverse},
			{name: "omitted_universe_defaults_to_googleapis", key: httpsOmitted},
			{name: "omitted_universe_matching_default_yaml_and_env", key: httpsOmitted, yamlUD: "googleapis.com", envUD: "googleapis.com"},
		} {
			t.Run("authenticates/"+tc.name, func(t *testing.T) {
				resetCounters()
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeKey(t, tc.key))

				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				opts, closeOpts, err := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, adminSrv.URL, &bigqueryexporter.CredentialsConfig{
					UniverseDomain: tc.yamlUD,
					STSAudience:    stsAudience,
				})
				if err != nil {
					t.Fatalf("buildLiveRESTClientOptions: %v", err)
				}
				defer closeOpts()
				exists, err := datasetExists(ctx, "gdch-test-proj", "otel_ds", opts...)
				if err != nil {
					t.Fatalf("datasetExists: %v", err)
				}
				if !exists {
					t.Fatal("datasetExists = false, want true")
				}
				if stsCalls.Load() == 0 {
					t.Error("GDCH STS exchange did not run")
				}
				if got, _ := adminAuth.Load().(string); got != "Bearer "+issuedToken {
					t.Errorf("BigQuery Authorization = %q, want %q", got, "Bearer "+issuedToken)
				}
			})
		}
	})

	t.Run("UniverseDomainResolutionNormalizationAndConflicts", func(t *testing.T) {
		var gotAdminAuth atomic.Value
		adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAdminAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"gdch-test-proj","datasetId":"otel_ds"},"location":"US"}`))
		}))
		t.Cleanup(adminSrv.Close)

		gdchOmittedUD := makeGDCHJSON("")
		gdchOmittedFile := filepath.Join(t.TempDir(), "gdch-omitted-ud.json")
		if err := os.WriteFile(gdchOmittedFile, []byte(gdchOmittedUD), 0o600); err != nil {
			t.Fatalf("write gdchOmittedFile: %v", err)
		}

		gdchSovereignUD := makeGDCHJSON(sovereignUniverse)
		gdchSovereignFile := filepath.Join(t.TempDir(), "gdch-sovereign-ud.json")
		if err := os.WriteFile(gdchSovereignFile, []byte(gdchSovereignUD), 0o600); err != nil {
			t.Fatalf("write gdchSovereignFile: %v", err)
		}

		makeCreds := func(source, filePath, jsonPayload, yamlUD string) *bigqueryexporter.CredentialsConfig {
			if source == "file" {
				return &bigqueryexporter.CredentialsConfig{
					File:           filePath,
					STSAudience:    stsAudience,
					UniverseDomain: yamlUD,
				}
			}
			return &bigqueryexporter.CredentialsConfig{
				JSON:           configopaque.String(jsonPayload),
				STSAudience:    stsAudience,
				UniverseDomain: yamlUD,
			}
		}

		// (a) Omitted-universe GDCH key must fail closed against sovereign YAML or env, never silently falling back to googleapis.com.
		t.Run("omitted_universe_sovereign_conflict_fails_closed", func(t *testing.T) {
			for _, source := range []string{"file", "json"} {
				for _, tc := range []struct {
					name   string
					yamlUD string
					envUD  string
				}{
					{name: "sovereign_yaml", yamlUD: sovereignUniverse, envUD: ""},
					{name: "sovereign_env", yamlUD: "", envUD: sovereignUniverse},
					{name: "matching_default_yaml_cannot_mask_sovereign_env", yamlUD: "googleapis.com", envUD: sovereignUniverse},
				} {
					t.Run(source+"_"+tc.name, func(t *testing.T) {
						t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
						stsCalls.Store(0)
						_, _, gotErr := buildLiveRESTClientOptions(
							context.Background(),
							RunnerConfig{Mode: ModeLive},
							adminSrv.URL,
							makeCreds(source, gdchOmittedFile, gdchOmittedUD, tc.yamlUD),
						)
						if gotErr == nil || !strings.Contains(gotErr.Error(), "universe_domain conflict") {
							t.Fatalf("buildLiveRESTClientOptions(%s/%s) error = %v, want 'universe_domain conflict'", source, tc.name, gotErr)
						}
						if stsCalls.Load() != 0 {
							t.Fatalf("expected 0 STS calls on universe conflict, got %d", stsCalls.Load())
						}
					})
				}
			}
		})

		// (b) Mixed-case normalization across GOOGLEAPIS.COM (env and YAML) and embedded sovereign universe_domain.
		t.Run("mixed_case_normalization", func(t *testing.T) {
			for _, source := range []string{"file", "json"} {
				for _, tc := range []struct {
					name        string
					filePath    string
					jsonPayload string
					yamlUD      string
					envUD       string
					wantUD      string
				}{
					{
						name:        "uppercase_env_googleapis",
						filePath:    gdchOmittedFile,
						jsonPayload: gdchOmittedUD,
						yamlUD:      "",
						envUD:       "GOOGLEAPIS.COM",
						wantUD:      "googleapis.com",
					},
					{
						name:        "uppercase_yaml_googleapis",
						filePath:    gdchOmittedFile,
						jsonPayload: gdchOmittedUD,
						yamlUD:      "GOOGLEAPIS.COM",
						envUD:       "",
						wantUD:      "googleapis.com",
					},
					{
						name:        "uppercase_yaml_matching_embedded_sovereign",
						filePath:    gdchSovereignFile,
						jsonPayload: gdchSovereignUD,
						yamlUD:      strings.ToUpper(sovereignUniverse),
						envUD:       "",
						wantUD:      sovereignUniverse,
					},
				} {
					t.Run(source+"_"+tc.name, func(t *testing.T) {
						t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
						gotAdminAuth.Store("")

						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()

						opts, closeOpts, optErr := buildLiveRESTClientOptions(
							ctx,
							RunnerConfig{Mode: ModeLive},
							adminSrv.URL,
							makeCreds(source, tc.filePath, tc.jsonPayload, tc.yamlUD),
						)
						if optErr != nil {
							t.Fatalf("buildLiveRESTClientOptions: %v", optErr)
						}
						defer closeOpts()

						if gotUD := extractUniverseDomain(ctx, opts); gotUD != tc.wantUD {
							t.Fatalf("extractUniverseDomain = %q, want %q", gotUD, tc.wantUD)
						}
						exists, dsErr := datasetExists(ctx, "gdch-test-proj", "otel_ds", opts...)
						if dsErr != nil || !exists {
							t.Fatalf("datasetExists = (%v, %v), want (true, nil)", exists, dsErr)
						}
						if authHdr, _ := gotAdminAuth.Load().(string); authHdr != "Bearer "+issuedToken {
							t.Errorf("BigQuery REST Authorization = %q, want %q", authHdr, "Bearer "+issuedToken)
						}
					})
				}
			}
		})

		// (b2) Non-GDCH mixed-case GOOGLEAPIS.COM normalization in resolveLiveRESTUniverseDomain
		// and end-to-end service_account live REST options (where GDCH credUD re-canonicalization
		// does not run and therefore cannot mask a resolver regression).
		t.Run("non_gdch_mixed_case_googleapis_normalization", func(t *testing.T) {
			t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
			for _, tc := range []struct {
				name       string
				cfgUD      string
				jsonUD     string
				envUD      string
				wantEff    string
				wantEnvOut string
			}{
				{name: "resolver_uppercase_yaml", cfgUD: "GOOGLEAPIS.COM", jsonUD: "", envUD: "", wantEff: "googleapis.com", wantEnvOut: ""},
				{name: "resolver_mixed_case_yaml", cfgUD: "GoogleApis.Com", jsonUD: "", envUD: "", wantEff: "googleapis.com", wantEnvOut: ""},
				{name: "resolver_uppercase_env", cfgUD: "", jsonUD: "", envUD: "GOOGLEAPIS.COM", wantEff: "googleapis.com", wantEnvOut: "GOOGLEAPIS.COM"},
				{name: "resolver_lowercase_env_stays_implicit", cfgUD: "", jsonUD: "", envUD: "googleapis.com", wantEff: "", wantEnvOut: "googleapis.com"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
					gotEff, gotEnv, rErr := resolveLiveRESTUniverseDomain(tc.cfgUD, tc.jsonUD)
					if rErr != nil {
						t.Fatalf("resolveLiveRESTUniverseDomain(%q, %q) unexpected error: %v", tc.cfgUD, tc.jsonUD, rErr)
					}
					if gotEff != tc.wantEff || gotEnv != tc.wantEnvOut {
						t.Fatalf("resolveLiveRESTUniverseDomain(%q, %q) = (%q, %q), want (%q, %q)",
							tc.cfgUD, tc.jsonUD, gotEff, gotEnv, tc.wantEff, tc.wantEnvOut)
					}
				})
			}

			rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatalf("rsa.GenerateKey: %v", err)
			}
			rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
			if err != nil {
				t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
			}
			saJSON, err := json.Marshal(map[string]any{
				"type":           "service_account",
				"project_id":     "gdch-test-proj",
				"private_key_id": "sa-key-id-1",
				"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER})),
				"client_email":   "soak-sa@gdch-test-proj.iam.gserviceaccount.com",
				"client_id":      "1234567890",
				"token_uri":      "https://oauth2.googleapis.com/token",
			})
			if err != nil {
				t.Fatalf("json.Marshal(service_account): %v", err)
			}
			saFile := filepath.Join(t.TempDir(), "non-gdch-sa.json")
			if err := os.WriteFile(saFile, saJSON, 0o600); err != nil {
				t.Fatalf("os.WriteFile(saFile): %v", err)
			}

			for _, source := range []string{"file", "json"} {
				for _, tc := range []struct {
					name   string
					yamlUD string
					envUD  string
				}{
					{name: "uppercase_env", yamlUD: "", envUD: "GOOGLEAPIS.COM"},
					{name: "uppercase_yaml", yamlUD: "GOOGLEAPIS.COM", envUD: ""},
				} {
					t.Run("service_account_"+source+"_"+tc.name, func(t *testing.T) {
						t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()

						var cfg bigqueryexporter.CredentialsConfig
						cfg.UniverseDomain = tc.yamlUD
						if source == "file" {
							cfg.File = saFile
						} else {
							cfg.JSON = configopaque.String(saJSON)
						}

						opts, closeOpts, optErr := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, adminSrv.URL, &cfg)
						if optErr != nil {
							t.Fatalf("buildLiveRESTClientOptions: %v", optErr)
						}
						defer closeOpts()

						if gotUD := extractUniverseDomain(ctx, opts); gotUD != "googleapis.com" {
							t.Errorf("extractUniverseDomain = %q, want canonical %q", gotUD, "googleapis.com")
						}
						exists, dsErr := datasetExists(ctx, "gdch-test-proj", "otel_ds", opts...)
						if dsErr != nil || !exists {
							t.Errorf("datasetExists (first RPC) = (%v, %v), want (true, nil)", exists, dsErr)
						}
					})
				}
			}
		})

		// (c) GOOGLE_CLOUD_UNIVERSE_DOMAIN vs embedded universe_domain conflict fails closed even when YAML matches embedded.
		t.Run("env_vs_embedded_universe_conflict", func(t *testing.T) {
			for _, source := range []string{"file", "json"} {
				for _, yamlUD := range []string{"", sovereignUniverse} {
					label := "empty_yaml"
					if yamlUD != "" {
						label = "matching_yaml"
					}
					t.Run(source+"_"+label, func(t *testing.T) {
						t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "other-sovereign.goog")
						stsCalls.Store(0)
						_, _, gotErr := buildLiveRESTClientOptions(
							context.Background(),
							RunnerConfig{Mode: ModeLive},
							adminSrv.URL,
							makeCreds(source, gdchSovereignFile, gdchSovereignUD, yamlUD),
						)
						if gotErr == nil || !strings.Contains(gotErr.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN conflicts with embedded universe_domain") {
							t.Fatalf("error = %v, want 'GOOGLE_CLOUD_UNIVERSE_DOMAIN conflicts with embedded universe_domain'", gotErr)
						}
						if stsCalls.Load() != 0 {
							t.Fatalf("expected 0 STS calls on env conflict, got %d", stsCalls.Load())
						}
					})
				}
			}
		})

		// (d) Invalid universe_domain values across YAML, environment, and embedded credential JSON are rejected without leaking values.
		t.Run("invalid_universe_domain_values_rejected", func(t *testing.T) {
			badEmbeddedJSON := makeGDCHJSON("https://SECRET_EMBEDDED_UNIVERSE.invalid/path")
			badEmbeddedFile := filepath.Join(t.TempDir(), "gdch-bad-embedded.json")
			if err := os.WriteFile(badEmbeddedFile, []byte(badEmbeddedJSON), 0o600); err != nil {
				t.Fatalf("write badEmbeddedFile: %v", err)
			}

			for _, badYAML := range []string{
				"https://SECRET_YAML_UNIVERSE.invalid",
				".SECRET_YAML_UNIVERSE.invalid",
				"SECRET_YAML_UNIVERSE.invalid.",
				"SECRET_YAML_UNIVERSE..invalid",
				" SECRET_YAML_UNIVERSE.invalid ",
				"SECRET_YAML_UNIVERSE.invalid:443",
			} {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
				_, _, gotErr := buildLiveRESTClientOptions(
					context.Background(),
					RunnerConfig{Mode: ModeLive},
					"",
					&bigqueryexporter.CredentialsConfig{UniverseDomain: badYAML},
				)
				if gotErr == nil || !strings.Contains(gotErr.Error(), "invalid credentials.universe_domain") {
					t.Fatalf("badYAML %q: error = %v, want 'invalid credentials.universe_domain'", badYAML, gotErr)
				}
				if strings.Contains(gotErr.Error(), "SECRET_YAML_UNIVERSE") {
					t.Fatalf("error %q leaked invalid YAML universe value", gotErr.Error())
				}
			}

			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "https://SECRET_ENV_UNIVERSE.invalid")
			_, _, envErr := buildLiveRESTClientOptions(
				context.Background(),
				RunnerConfig{Mode: ModeLive},
				"",
				&bigqueryexporter.CredentialsConfig{},
			)
			if envErr == nil || !strings.Contains(envErr.Error(), "invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN") {
				t.Fatalf("envErr = %v, want 'invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN'", envErr)
			}
			if strings.Contains(envErr.Error(), "SECRET_ENV_UNIVERSE") {
				t.Fatalf("error %q leaked invalid env universe value", envErr.Error())
			}

			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
			for _, src := range []struct {
				name  string
				creds *bigqueryexporter.CredentialsConfig
			}{
				{
					name:  "file",
					creds: &bigqueryexporter.CredentialsConfig{File: badEmbeddedFile, STSAudience: stsAudience},
				},
				{
					name:  "json",
					creds: &bigqueryexporter.CredentialsConfig{JSON: configopaque.String(badEmbeddedJSON), STSAudience: stsAudience},
				},
			} {
				_, _, embErr := buildLiveRESTClientOptions(context.Background(), RunnerConfig{Mode: ModeLive}, "", src.creds)
				if embErr == nil || !strings.Contains(embErr.Error(), "invalid embedded universe_domain") {
					t.Fatalf("%s embErr = %v, want 'invalid embedded universe_domain'", src.name, embErr)
				}
				if strings.Contains(embErr.Error(), "SECRET_EMBEDDED_UNIVERSE") || strings.Contains(embErr.Error(), badEmbeddedFile) {
					t.Fatalf("%s error %q leaked embedded secret or path", src.name, embErr.Error())
				}
			}
		})
	})

	t.Run("NonRegularAndOversizedCACertAndCredentialsFilesRejectedCleanly", func(t *testing.T) {
		hugeCAPath := filepath.Join(t.TempDir(), "secret-huge-ca.pem")
		// Valid PEM certificate followed by >1 MiB of non-PEM trailer that an unbounded reader would accept.
		hugeCABytes := append(slices.Clone(caCertPEM), bytes.Repeat([]byte("#"), maxLiveRESTCredentialFileBytes)...)
		if err := os.WriteFile(hugeCAPath, hugeCABytes, 0o600); err != nil {
			t.Fatalf("write hugeCAPath: %v", err)
		}
		hugeCAJSON, err := json.Marshal(map[string]any{
			"type":           "gdch_service_account",
			"format_version": "1",
			"project":        "gdch-test-proj",
			"name":           "otel-soak-sa",
			"private_key_id": "gdch-key-id-huge-ca",
			"private_key":    keyPEM,
			"token_uri":      stsSrv.URL + "/v1/token",
			"ca_cert_path":   hugeCAPath,
		})
		if err != nil {
			t.Fatalf("json.Marshal(hugeCAJSON): %v", err)
		}
		_, _, gotErr := buildLiveRESTClientOptions(context.Background(), RunnerConfig{Mode: ModeLive}, "", &bigqueryexporter.CredentialsConfig{
			JSON:        configopaque.String(hugeCAJSON),
			STSAudience: stsAudience,
		})
		if gotErr == nil || !strings.Contains(gotErr.Error(), "invalid or rejected credentials") {
			t.Fatalf("oversized ca_cert_path error = %v, want 'invalid or rejected credentials'", gotErr)
		}
		if strings.Contains(gotErr.Error(), "secret-huge-ca") {
			t.Fatalf("oversized ca_cert_path error %q leaked file path", gotErr.Error())
		}

		hugeCredPath := filepath.Join(t.TempDir(), "secret-huge-cred.json")
		if err := os.WriteFile(hugeCredPath, bytes.Repeat([]byte("B"), maxLiveRESTCredentialFileBytes+1), 0o600); err != nil {
			t.Fatalf("write hugeCredPath: %v", err)
		}
		_, _, gotCredErr := buildLiveRESTClientOptions(context.Background(), RunnerConfig{Mode: ModeLive}, "", &bigqueryexporter.CredentialsConfig{
			File: hugeCredPath,
		})
		if gotCredErr == nil || !strings.Contains(gotCredErr.Error(), "reading credentials.file: file exceeds maximum size") {
			t.Fatalf("oversized credentials.file error = %v, want 'reading credentials.file: file exceeds maximum size'", gotCredErr)
		}
		if strings.Contains(gotCredErr.Error(), "secret-huge-cred") {
			t.Fatalf("oversized credentials.file error %q leaked file path", gotCredErr.Error())
		}

		t.Run("fifo_does_not_block", func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("POSIX FIFOs are unsupported on Windows")
			}
			mkfifoBin, lookErr := exec.LookPath("mkfifo")
			if lookErr != nil {
				t.Skipf("mkfifo unavailable: %v", lookErr)
			}
			fifoCAPath := filepath.Join(t.TempDir(), "secret-fifo-ca.pem")
			mkfifoCtx, mkfifoCancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer mkfifoCancel()
			if err := exec.CommandContext(mkfifoCtx, mkfifoBin, fifoCAPath).Run(); err != nil {
				t.Fatalf("mkfifo(%s): %v", fifoCAPath, err)
			}
			fifoCAJSON, err := json.Marshal(map[string]any{
				"type":           "gdch_service_account",
				"format_version": "1",
				"project":        "gdch-test-proj",
				"name":           "otel-soak-sa",
				"private_key_id": "gdch-key-id-fifo-ca",
				"private_key":    keyPEM,
				"token_uri":      stsSrv.URL + "/v1/token",
				"ca_cert_path":   fifoCAPath,
			})
			if err != nil {
				t.Fatalf("json.Marshal(fifoCAJSON): %v", err)
			}

			done := make(chan error, 2)
			go func() {
				_, _, e1 := buildLiveRESTClientOptions(t.Context(), RunnerConfig{Mode: ModeLive}, "", &bigqueryexporter.CredentialsConfig{
					JSON:        configopaque.String(fifoCAJSON),
					STSAudience: stsAudience,
				})
				done <- e1
				_, _, e2 := buildLiveRESTClientOptions(t.Context(), RunnerConfig{Mode: ModeLive}, "", &bigqueryexporter.CredentialsConfig{
					File: fifoCAPath,
				})
				done <- e2
			}()

			for idx, wantSub := range []string{"invalid or rejected credentials", "reading credentials.file: not a regular file"} {
				fErr := awaitTestbenchValue(t, done, 3*time.Second, fmt.Sprintf("buildLiveRESTClientOptions on named pipe (case %d)", idx))
				if fErr == nil || !strings.Contains(fErr.Error(), wantSub) {
					t.Fatalf("FIFO case %d error = %v, want %q", idx, fErr, wantSub)
				}
				if strings.Contains(fErr.Error(), "secret-fifo-ca") {
					t.Fatalf("FIFO case %d error %q leaked path", idx, fErr.Error())
				}
			}
		})

		t.Run("read_stays_bounded_when_stat_underreports_size", func(t *testing.T) {
			// procfs reports a size of zero for files generated on read, so only a
			// bounded read can enforce the limit.
			const procPath = "/proc/kallsyms"
			if runtime.GOOS != "linux" {
				t.Skip("procfs is Linux-only")
			}
			info, statErr := os.Stat(procPath)
			if statErr != nil || !info.Mode().IsRegular() || info.Size() > maxLiveRESTCredentialFileBytes {
				t.Skipf("%s is unavailable or does not under-report its size", procPath)
			}
			f, openErr := os.Open(procPath)
			if openErr != nil {
				t.Skipf("open %s: %v", procPath, openErr)
			}
			n, _ := io.Copy(io.Discard, io.LimitReader(f, maxLiveRESTCredentialFileBytes+1))
			_ = f.Close()
			if n <= maxLiveRESTCredentialFileBytes {
				t.Skipf("%s yields only %d bytes", procPath, n)
			}
			_, _, gotErr := buildLiveRESTClientOptions(context.Background(), RunnerConfig{Mode: ModeLive}, "", &bigqueryexporter.CredentialsConfig{
				File: procPath,
			})
			const want = "reading credentials.file: file exceeds maximum size"
			if gotErr == nil || gotErr.Error() != want {
				t.Fatalf("credentials.file error = %v, want %q", gotErr, want)
			}
		})

		t.Run("directory_is_not_a_regular_file", func(t *testing.T) {
			dirPath := filepath.Join(t.TempDir(), "secret-cred-dir")
			if err := os.Mkdir(dirPath, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			_, _, gotErr := buildLiveRESTClientOptions(context.Background(), RunnerConfig{Mode: ModeLive}, "", &bigqueryexporter.CredentialsConfig{
				File: dirPath,
			})
			const want = "reading credentials.file: not a regular file"
			if gotErr == nil || gotErr.Error() != want {
				t.Fatalf("credentials.file error = %v, want %q", gotErr, want)
			}
		})
	})
}
