// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configtls"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"google.golang.org/api/option"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

func errorTreeContainsSubstring(err error, wantLower string) bool {
	if err == nil {
		return false
	}
	if strings.Contains(strings.ToLower(err.Error()), wantLower) {
		return true
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, child := range multi.Unwrap() {
			if errorTreeContainsSubstring(child, wantLower) {
				return true
			}
		}
		return false
	}
	return errorTreeContainsSubstring(errors.Unwrap(err), wantLower)
}

func assertTLSFloorFailure(t *testing.T, contextLabel string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s unexpectedly succeeded", contextLabel)
	}
	if errorTreeContainsSubstring(err, "no supported versions satisfy minversion and maxversion") {
		return
	}
	assertTLSFailure(t, contextLabel, err)
}

func TestCloneTLSConfigWithFloor(t *testing.T) {
	if got := googlehttp.CloneTLSConfigWithFloor(nil); got == nil || got.MinVersion != tls.VersionTLS12 || got.MaxVersion != 0 {
		t.Fatalf("CloneTLSConfigWithFloor(nil) = %#v, want non-nil MinVersion=TLS1.2 MaxVersion=0", got)
	}

	cases := []struct {
		name           string
		inMin          uint16
		inMax          uint16
		inCipherSuites []uint16
		wantMin        uint16
		wantMax        uint16
		wantServerName string
	}{
		{
			name:    "zero_min_floored_to_tls12",
			inMin:   0,
			wantMin: tls.VersionTLS12,
		},
		{
			name:    "tls10_floored_to_tls12",
			inMin:   tls.VersionTLS10,
			wantMin: tls.VersionTLS12,
		},
		{
			name:    "tls11_floored_to_tls12",
			inMin:   tls.VersionTLS11,
			wantMin: tls.VersionTLS12,
		},
		{
			name:  "tls12_preserved",
			inMin: tls.VersionTLS12,
			inCipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			},
			wantMin: tls.VersionTLS12,
		},
		{
			name:           "tls13_preserved",
			inMin:          tls.VersionTLS13,
			wantMin:        tls.VersionTLS13,
			wantServerName: "custom.internal",
		},
		{
			name:    "max_below_tls12_preserved_to_fail_closed",
			inMin:   tls.VersionTLS10,
			inMax:   tls.VersionTLS11,
			wantMin: tls.VersionTLS12,
			wantMax: tls.VersionTLS11,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inSuites := slices.Clone(tc.inCipherSuites)
			cfg := &tls.Config{
				MinVersion:   tc.inMin,
				MaxVersion:   tc.inMax,
				ServerName:   tc.wantServerName,
				CipherSuites: inSuites,
			}
			got := googlehttp.CloneTLSConfigWithFloor(cfg)
			if got == nil {
				t.Fatal("CloneTLSConfigWithFloor() = nil, want non-nil")
			}
			if got == cfg {
				t.Fatal("CloneTLSConfigWithFloor() aliased caller *tls.Config")
			}
			if got.MinVersion != tc.wantMin {
				t.Fatalf("MinVersion = %#x, want %#x", got.MinVersion, tc.wantMin)
			}
			if got.MaxVersion != tc.wantMax {
				t.Fatalf("MaxVersion = %#x, want %#x", got.MaxVersion, tc.wantMax)
			}
			if got.ServerName != tc.wantServerName {
				t.Fatalf("ServerName = %q, want %q", got.ServerName, tc.wantServerName)
			}
			if !slices.Equal(got.CipherSuites, tc.inCipherSuites) {
				t.Fatalf("CipherSuites = %v, want %v", got.CipherSuites, tc.inCipherSuites)
			}
			if len(got.CipherSuites) > 0 {
				got.CipherSuites[0] = 0
				if !slices.Equal(cfg.CipherSuites, tc.inCipherSuites) {
					t.Fatalf("mutating cloned CipherSuites mutated caller slice: got %v, want %v",
						cfg.CipherSuites, tc.inCipherSuites)
				}
			}
			if cfg.MinVersion != tc.inMin || cfg.MaxVersion != tc.inMax {
				t.Fatalf("caller *tls.Config mutated to MinVersion=%#x MaxVersion=%#x, want %#x/%#x",
					cfg.MinVersion, cfg.MaxVersion, tc.inMin, tc.inMax)
			}
		})
	}
}

func TestEndpointTLSConfig_EnforcesTLS12Floor(t *testing.T) {
	pki := newEndpointTLSPKI(t)

	cases := []struct {
		name       string
		minVersion string
		maxVersion string
		wantMin    uint16
		wantMax    uint16
	}{
		{
			name:    "unset_min_version_sets_explicit_tls12",
			wantMin: tls.VersionTLS12,
		},
		{
			name:       "min_version_1_0_clamped_to_tls12",
			minVersion: "1.0",
			wantMin:    tls.VersionTLS12,
		},
		{
			name:       "min_version_1_1_clamped_to_tls12",
			minVersion: "1.1",
			wantMin:    tls.VersionTLS12,
		},
		{
			name:       "min_version_1_2_preserved",
			minVersion: "1.2",
			wantMin:    tls.VersionTLS12,
		},
		{
			name:       "min_version_1_3_preserved",
			minVersion: "1.3",
			wantMin:    tls.VersionTLS13,
		},
		{
			name:       "min_1_0_max_1_2_clamped_min_and_preserves_max",
			minVersion: "1.0",
			maxVersion: "1.2",
			wantMin:    tls.VersionTLS12,
			wantMax:    tls.VersionTLS12,
		},
		{
			name:       "min_1_2_max_1_3_preserved",
			minVersion: "1.2",
			maxVersion: "1.3",
			wantMin:    tls.VersionTLS12,
			wantMax:    tls.VersionTLS13,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Endpoint.URL = "127.0.0.1:443"
			cfg.Endpoint.WithoutAuthentication = true
			cfg.Endpoint.TLS = configtls.ClientConfig{
				Config: configtls.Config{
					CAFile:     pki.caFile,
					MinVersion: tc.minVersion,
					MaxVersion: tc.maxVersion,
				},
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("cfg.Validate() error = %v", err)
			}

			exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
			got, err := exp.endpointTLSConfig(context.Background())
			if err != nil {
				t.Fatalf("endpointTLSConfig() error = %v", err)
			}
			if got == nil {
				t.Fatal("endpointTLSConfig() returned nil")
			}
			if got.MinVersion != tc.wantMin {
				t.Fatalf("endpointTLSConfig().MinVersion = %#x, want %#x", got.MinVersion, tc.wantMin)
			}
			if got.MaxVersion != tc.wantMax {
				t.Fatalf("endpointTLSConfig().MaxVersion = %#x, want %#x", got.MaxVersion, tc.wantMax)
			}
			if got.RootCAs == nil {
				t.Fatal("endpointTLSConfig().RootCAs = nil, want non-nil CA pool")
			}
		})
	}

	t.Run("rejects_max_version_below_tls12_at_startup", func(t *testing.T) {
		rejectCases := []struct {
			name       string
			minVersion string
			maxVersion string
		}{
			{name: "unset_min_max_1_0", minVersion: "", maxVersion: "1.0"},
			{name: "min_1_0_max_1_0", minVersion: "1.0", maxVersion: "1.0"},
			{name: "min_1_1_max_1_0", minVersion: "1.1", maxVersion: "1.0"},
			{name: "unset_min_max_1_1", minVersion: "", maxVersion: "1.1"},
			{name: "min_1_0_max_1_1", minVersion: "1.0", maxVersion: "1.1"},
			{name: "min_1_1_max_1_1", minVersion: "1.1", maxVersion: "1.1"},
		}

		for _, tc := range rejectCases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := validConfig()
				cfg.Endpoint.URL = "127.0.0.1:443"
				cfg.Endpoint.WithoutAuthentication = true
				cfg.Endpoint.TLS = configtls.ClientConfig{
					Config: configtls.Config{
						CAFile:     pki.caFile,
						MinVersion: tc.minVersion,
						MaxVersion: tc.maxVersion,
					},
				}
				valErr := cfg.Validate()
				if valErr == nil {
					t.Fatalf("cfg.Validate() unexpectedly succeeded for min=%q max=%q", tc.minVersion, tc.maxVersion)
				}
				if !strings.Contains(valErr.Error(), "endpoint.tls.max_version") || !strings.Contains(valErr.Error(), "1.2") {
					t.Fatalf("cfg.Validate() error = %v, want endpoint.tls.max_version < 1.2 error", valErr)
				}

				// Programmatic callers bypassing Validate() must also fail closed at startup.
				exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				if tlsCfg, err := exp.endpointTLSConfig(context.Background()); err == nil || tlsCfg != nil {
					t.Fatalf("endpointTLSConfig() = (%v, %v), want startup rejection error", tlsCfg, err)
				} else if !strings.Contains(err.Error(), "endpoint.tls.max_version") {
					t.Fatalf("endpointTLSConfig() error = %v, want endpoint.tls.max_version error", err)
				}

				startExp, err := newTracesExporter(
					component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
					cfg,
				)
				if err != nil {
					t.Fatal(err)
				}
				startErr := startExp.start(context.Background(), nil)
				if startErr == nil {
					tlsTestShutdownChecked(t, startExp, false)
					t.Fatalf("start() unexpectedly succeeded for min=%q max=%q", tc.minVersion, tc.maxVersion)
				}
				if !strings.Contains(startErr.Error(), "endpoint.tls.max_version") {
					t.Fatalf("start() error = %v, want endpoint.tls.max_version error", startErr)
				}
			})
		}
	})
}

func TestEndpointTLS_LiveTLS12FloorEnforcement(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	pki := newEndpointTLSPKI(t)

	// Explicit TLS 1.1-capable cipher suite so grpccreds.NewTLS does not strip
	// CBC suites from the test server or client; without the TLS 1.2 floor,
	// a client with min_version 1.0/1.1 negotiates TLS 1.1 against this server.
	tls11CipherSuites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}
	clientCipherSuiteNames := []string{
		"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	}

	tls11Addr, tls11Rec := startTLSWriteGRPCServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: tls11CipherSuites,
	})
	tls12Addr, tls12Rec := startTLSWriteGRPCServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})

	var tls11RESTHits atomic.Int32
	tls11RESTSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tls11RESTHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`)
	}))
	tls11RESTSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: tls11CipherSuites,
	}
	tls11RESTSrv.StartTLS()
	t.Cleanup(tls11RESTSrv.Close)

	var (
		tls12RESTMu       sync.Mutex
		tls12RESTHits     atomic.Int32
		tls12RESTVersions []uint16
	)
	tls12RESTSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tls12RESTHits.Add(1)
		if r.TLS != nil {
			tls12RESTMu.Lock()
			tls12RESTVersions = append(tls12RESTVersions, r.TLS.Version)
			tls12RESTMu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`)
	}))
	tls12RESTSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}
	tls12RESTSrv.StartTLS()
	t.Cleanup(tls12RESTSrv.Close)

	for _, minVer := range []string{"1.0", "1.1"} {
		t.Run("min_version_"+strings.ReplaceAll(minVer, ".", "_")+"_rejects_tls11_and_accepts_tls12", func(t *testing.T) {
			tls11RESTHits.Store(0)
			tls11Rec.handshakeErrs.Store(0)
			tls11Rec.mu.Lock()
			tls11Rec.appendCount = 0
			tls11Rec.mu.Unlock()

			badCfg := validConfig()
			badCfg.Endpoint.URL = tls11Addr
			badCfg.Endpoint.AdminURL = tls11RESTSrv.URL
			badCfg.Endpoint.WithoutAuthentication = true
			badCfg.Write.ConnectionPoolSize = 1
			badCfg.Write.EnableMultiplexing = false
			badCfg.Endpoint.TLS = configtls.ClientConfig{
				Config: configtls.Config{
					CAFile:       pki.caFile,
					MinVersion:   minVer,
					CipherSuites: clientCipherSuiteNames,
				},
			}
			if err := badCfg.Validate(); err != nil {
				t.Fatalf("badCfg.Validate() error = %v", err)
			}

			// REST metadata plane must also reject TLS 1.1.
			metaExp := newTestSignalExporter(badCfg, badCfg.Traces.Table, schema.SpansTableSchema())
			metaOpts, err := metaExp.metadataClientOptions(context.Background())
			if err != nil {
				t.Fatalf("metadataClientOptions() error = %v", err)
			}
			admin, err := newDestinationAdmin(context.Background(), badCfg.Project, badCfg.Dataset, metaOpts...)
			if err != nil {
				t.Fatalf("newDestinationAdmin() error = %v", err)
			}
			metaCtx, metaCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, restErr := admin.DatasetMetadata(metaCtx)
			metaCancel()
			_ = admin.Close()
			assertTLSFloorFailure(t, "DatasetMetadata() against TLS 1.1 server with min_version "+minVer, restErr)
			if hits := tls11RESTHits.Load(); hits != 0 {
				t.Fatalf("TLS 1.1 REST hits = %d, want 0", hits)
			}

			// Storage Write gRPC plane must reject TLS 1.1.
			badExp, err := newTracesExporter(
				component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
				badCfg,
			)
			if err != nil {
				t.Fatal(err)
			}
			if err := badExp.start(context.Background(), nil); err != nil {
				t.Fatalf("start(TLS 1.1 server) error = %v", err)
			}
			badCtx, badCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			badErr := badExp.pushTraceData(badCtx, newTestTraces(1))
			badCancel()
			tlsTestShutdownChecked(t, badExp, false)
			if badErr == nil {
				t.Fatalf("pushTraceData() against TLS 1.1 server with min_version %s unexpectedly succeeded", minVer)
			}
			if !errors.Is(badErr, context.DeadlineExceeded) || !waitForHandshakeErr(tls11Rec, 250*time.Millisecond) {
				assertTLSFloorFailure(t, "pushTraceData() against TLS 1.1 server with min_version "+minVer, badErr)
			}
			tls11Rec.mu.Lock()
			tls11Count := tls11Rec.appendCount
			tls11Rec.mu.Unlock()
			if tls11Count != 0 {
				t.Fatalf("TLS 1.1 AppendRows count = %d, want 0", tls11Count)
			}

			// The same clamped config must still succeed against TLS 1.2 REST and gRPC servers.
			tls12RESTHits.Store(0)
			tls12RESTMu.Lock()
			tls12RESTVersions = nil
			tls12RESTMu.Unlock()
			tls12Rec.mu.Lock()
			tls12Rec.appendCount = 0
			tls12Rec.tlsVersions = nil
			tls12Rec.mu.Unlock()

			okCfg := validConfig()
			okCfg.Endpoint.URL = tls12Addr
			okCfg.Endpoint.AdminURL = tls12RESTSrv.URL
			okCfg.Endpoint.WithoutAuthentication = true
			okCfg.Write.ConnectionPoolSize = 1
			okCfg.Write.EnableMultiplexing = false
			okCfg.Endpoint.TLS = configtls.ClientConfig{
				Config: configtls.Config{
					CAFile:       pki.caFile,
					MinVersion:   minVer,
					CipherSuites: clientCipherSuiteNames,
				},
			}
			if err := okCfg.Validate(); err != nil {
				t.Fatalf("okCfg.Validate() error = %v", err)
			}
			okMetaExp := newTestSignalExporter(okCfg, okCfg.Traces.Table, schema.SpansTableSchema())
			okMetaOpts, err := okMetaExp.metadataClientOptions(context.Background())
			if err != nil {
				t.Fatalf("metadataClientOptions(TLS 1.2) error = %v", err)
			}
			okAdmin, err := newDestinationAdmin(context.Background(), okCfg.Project, okCfg.Dataset, okMetaOpts...)
			if err != nil {
				t.Fatalf("newDestinationAdmin(TLS 1.2) error = %v", err)
			}
			okMetaCtx, okMetaCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, okRESTErr := okAdmin.DatasetMetadata(okMetaCtx)
			okMetaCancel()
			_ = okAdmin.Close()
			if okRESTErr != nil {
				t.Fatalf("DatasetMetadata() against TLS 1.2 server with min_version %s error = %v", minVer, okRESTErr)
			}
			if hits := tls12RESTHits.Load(); hits != 1 {
				t.Fatalf("TLS 1.2 REST hits = %d, want 1", hits)
			}
			tls12RESTMu.Lock()
			gotRESTVersions := append([]uint16(nil), tls12RESTVersions...)
			tls12RESTMu.Unlock()
			if len(gotRESTVersions) != 1 || gotRESTVersions[0] != tls.VersionTLS12 {
				t.Fatalf("REST negotiated TLS versions = %v, want [%#x]", gotRESTVersions, tls.VersionTLS12)
			}

			okExp, err := newTracesExporter(
				component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
				okCfg,
			)
			if err != nil {
				t.Fatal(err)
			}
			if err := okExp.start(context.Background(), nil); err != nil {
				t.Fatalf("start(TLS 1.2 server) error = %v", err)
			}
			defer func() { tlsTestShutdownChecked(t, okExp, false) }()

			okCtx, okCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer okCancel()
			if err := okExp.pushTraceData(okCtx, newTestTraces(1)); err != nil {
				t.Fatalf("pushTraceData() against TLS 1.2 server with min_version %s error = %v", minVer, err)
			}
			tls12Rec.mu.Lock()
			gotCount := tls12Rec.appendCount
			gotVersions := append([]uint16(nil), tls12Rec.tlsVersions...)
			tls12Rec.mu.Unlock()
			if gotCount != 1 {
				t.Fatalf("TLS 1.2 AppendRows count = %d, want 1", gotCount)
			}
			if len(gotVersions) != 1 || gotVersions[0] != tls.VersionTLS12 {
				t.Fatalf("negotiated TLS versions = %v, want [%#x]", gotVersions, tls.VersionTLS12)
			}
		})
	}

	t.Run("max_version_below_1_2_rejected_at_startup_before_dialing", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			minVer string
			maxVer string
		}{
			{name: "min_1_0_max_1_0", minVer: "1.0", maxVer: "1.0"},
			{name: "min_1_0_max_1_1", minVer: "1.0", maxVer: "1.1"},
			{name: "min_1_1_max_1_1", minVer: "1.1", maxVer: "1.1"},
			{name: "unset_min_max_1_1", minVer: "", maxVer: "1.1"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tls11RESTHits.Store(0)
				tls11Rec.mu.Lock()
				tls11Rec.appendCount = 0
				tls11Rec.mu.Unlock()

				cfg := validConfig()
				cfg.Endpoint.URL = tls11Addr
				cfg.Endpoint.AdminURL = tls11RESTSrv.URL
				cfg.Endpoint.WithoutAuthentication = true
				cfg.Write.ConnectionPoolSize = 1
				cfg.Write.EnableMultiplexing = false
				cfg.Endpoint.TLS = configtls.ClientConfig{
					Config: configtls.Config{
						CAFile:       pki.caFile,
						MinVersion:   tc.minVer,
						MaxVersion:   tc.maxVer,
						CipherSuites: clientCipherSuiteNames,
					},
				}
				if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "endpoint.tls.max_version") {
					t.Fatalf("cfg.Validate() = %v, want endpoint.tls.max_version rejection", err)
				}

				metaExp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				if _, err := metaExp.metadataClientOptions(context.Background()); err == nil || !strings.Contains(err.Error(), "endpoint.tls.max_version") {
					t.Fatalf("metadataClientOptions() = %v, want endpoint.tls.max_version rejection", err)
				}

				exp, err := newTracesExporter(
					component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
					cfg,
				)
				if err != nil {
					t.Fatal(err)
				}
				if err := exp.start(context.Background(), nil); err == nil {
					tlsTestShutdownChecked(t, exp, false)
					t.Fatalf("start() unexpectedly succeeded for max_version=%q", tc.maxVer)
				} else if !strings.Contains(err.Error(), "endpoint.tls.max_version") {
					t.Fatalf("start() error = %v, want endpoint.tls.max_version rejection", err)
				}
				if hits := tls11RESTHits.Load(); hits != 0 {
					t.Fatalf("TLS 1.1 REST hits = %d, want 0", hits)
				}
				tls11Rec.mu.Lock()
				gotCount := tls11Rec.appendCount
				tls11Rec.mu.Unlock()
				if gotCount != 0 {
					t.Fatalf("TLS 1.1 AppendRows count = %d, want 0", gotCount)
				}
			})
		}
	})
}

func TestWriterOptions_DirectInjectedTLSConfigEnforcesTLS12FloorWithoutMutatingCached(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	pki := newEndpointTLSPKI(t)

	tls11CipherSuites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}
	clientCipherSuites := []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	}

	tls11Addr, tls11Rec := startTLSWriteGRPCServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: tls11CipherSuites,
	})
	tls12Addr, tls12Rec := startTLSWriteGRPCServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
	sniTLS12Addr, sniTLS12Rec := startTLSWriteGRPCServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.sniServerCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
	sniTLS13Addr, sniTLS13Rec := startTLSWriteGRPCServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.sniServerCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
	})

	t.Run("clamps_injected_tls10_without_mutating_cached_config", func(t *testing.T) {
		tls11Rec.handshakeErrs.Store(0)
		tls11Rec.mu.Lock()
		tls11Rec.appendCount = 0
		tls11Rec.mu.Unlock()

		cfg := validConfig()
		cfg.Endpoint.URL = tls11Addr
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Write.ConnectionPoolSize = 1
		cfg.Write.EnableMultiplexing = false
		cfg.Endpoint.TLS = configtls.ClientConfig{
			Config: configtls.Config{
				CAFile: pki.caFile,
			},
		}

		exp, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		injected := &tls.Config{
			RootCAs:      pki.caPool,
			MinVersion:   tls.VersionTLS10,
			CipherSuites: clientCipherSuites,
		}
		exp.tlsConfig = injected
		if err := exp.start(context.Background(), nil); err != nil {
			t.Fatalf("start() error = %v", err)
		}
		shutDown := false
		defer func() {
			if !shutDown {
				tlsTestShutdownChecked(t, exp, false)
			}
		}()
		minAfterStart := injected.MinVersion

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		pushErr := exp.pushTraceData(ctx, newTestTraces(1))
		cancel()
		minAfterPush := injected.MinVersion
		tlsTestShutdownChecked(t, exp, false)
		shutDown = true

		if minAfterStart != tls.VersionTLS10 {
			t.Fatalf("injected e.tlsConfig.MinVersion mutated to %#x, want %#x", minAfterStart, tls.VersionTLS10)
		}
		if minAfterPush != tls.VersionTLS10 {
			t.Fatalf("injected e.tlsConfig.MinVersion mutated after push to %#x, want %#x", minAfterPush, tls.VersionTLS10)
		}

		if pushErr == nil {
			t.Fatal("pushTraceData() against TLS 1.1 server with directly injected MinVersion=TLS1.0 unexpectedly succeeded")
		}
		if !errors.Is(pushErr, context.DeadlineExceeded) || !waitForHandshakeErr(tls11Rec, 250*time.Millisecond) {
			assertTLSFloorFailure(t, "pushTraceData() with injected MinVersion=TLS1.0", pushErr)
		}
		tls11Rec.mu.Lock()
		gotCount := tls11Rec.appendCount
		tls11Rec.mu.Unlock()
		if gotCount != 0 {
			t.Fatalf("TLS 1.1 AppendRows count = %d, want 0", gotCount)
		}

		// The same injected config must still succeed against a TLS 1.2 server.
		tls12Rec.mu.Lock()
		tls12Rec.appendCount = 0
		tls12Rec.tlsVersions = nil
		tls12Rec.mu.Unlock()

		okCfg := validConfig()
		okCfg.Endpoint.URL = tls12Addr
		okCfg.Endpoint.WithoutAuthentication = true
		okCfg.Write.ConnectionPoolSize = 1
		okCfg.Write.EnableMultiplexing = false
		okCfg.Endpoint.TLS = configtls.ClientConfig{
			Config: configtls.Config{
				CAFile: pki.caFile,
			},
		}
		okExp, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			okCfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		okInjected := &tls.Config{
			RootCAs:      pki.caPool,
			MinVersion:   tls.VersionTLS10,
			CipherSuites: clientCipherSuites,
		}
		okExp.tlsConfig = okInjected
		if err := okExp.start(context.Background(), nil); err != nil {
			t.Fatalf("start(TLS 1.2 server) error = %v", err)
		}
		defer func() { tlsTestShutdownChecked(t, okExp, false) }()

		okCtx, okCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer okCancel()
		if err := okExp.pushTraceData(okCtx, newTestTraces(1)); err != nil {
			t.Fatalf("pushTraceData() against TLS 1.2 server with injected MinVersion=TLS1.0 error = %v", err)
		}
		if okInjected.MinVersion != tls.VersionTLS10 {
			t.Fatalf("okInjected.MinVersion mutated to %#x, want %#x", okInjected.MinVersion, tls.VersionTLS10)
		}
		tls12Rec.mu.Lock()
		okCount := tls12Rec.appendCount
		okVersions := append([]uint16(nil), tls12Rec.tlsVersions...)
		tls12Rec.mu.Unlock()
		if okCount != 1 {
			t.Fatalf("TLS 1.2 AppendRows count = %d, want 1", okCount)
		}
		if len(okVersions) != 1 || okVersions[0] != tls.VersionTLS12 {
			t.Fatalf("negotiated TLS versions = %v, want [%#x]", okVersions, tls.VersionTLS12)
		}
	})

	t.Run("clamps_injected_zero_min_with_tls11_max_fails_closed", func(t *testing.T) {
		tls11Rec.handshakeErrs.Store(0)
		tls11Rec.mu.Lock()
		tls11Rec.appendCount = 0
		tls11Rec.mu.Unlock()

		cfg := validConfig()
		cfg.Endpoint.URL = tls11Addr
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Write.ConnectionPoolSize = 1
		cfg.Write.EnableMultiplexing = false
		cfg.Endpoint.TLS = configtls.ClientConfig{
			Config: configtls.Config{
				CAFile: pki.caFile,
			},
		}

		exp, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		injected := &tls.Config{
			RootCAs:      pki.caPool,
			MinVersion:   0,
			MaxVersion:   tls.VersionTLS11,
			CipherSuites: clientCipherSuites,
		}
		exp.tlsConfig = injected
		if err := exp.start(context.Background(), nil); err != nil {
			t.Fatalf("start() error = %v", err)
		}
		shutDown := false
		defer func() {
			if !shutDown {
				tlsTestShutdownChecked(t, exp, false)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		pushErr := exp.pushTraceData(ctx, newTestTraces(1))
		cancel()
		gotMin, gotMax := injected.MinVersion, injected.MaxVersion
		tlsTestShutdownChecked(t, exp, false)
		shutDown = true
		if gotMin != 0 || gotMax != tls.VersionTLS11 {
			t.Fatalf("injected config mutated to MinVersion=%#x MaxVersion=%#x, want 0/%#x",
				gotMin, gotMax, tls.VersionTLS11)
		}

		if pushErr == nil {
			t.Fatal("pushTraceData() against TLS 1.1 server with MinVersion=0 MaxVersion=TLS1.1 unexpectedly succeeded")
		}
		if !errors.Is(pushErr, context.DeadlineExceeded) || !waitForHandshakeErr(tls11Rec, 250*time.Millisecond) {
			assertTLSFloorFailure(t, "pushTraceData() with MinVersion=0 MaxVersion=TLS1.1", pushErr)
		}
		tls11Rec.mu.Lock()
		gotCount := tls11Rec.appendCount
		tls11Rec.mu.Unlock()
		if gotCount != 0 {
			t.Fatalf("TLS 1.1 AppendRows count = %d, want 0", gotCount)
		}
	})

	t.Run("preserves_tls13_rootcas_servername_and_client_cert", func(t *testing.T) {
		// 1. Must reject a TLS 1.2-only server (proves TLS 1.3 was not downgraded to TLS 1.2).
		sniTLS12Rec.handshakeErrs.Store(0)
		sniTLS12Rec.mu.Lock()
		sniTLS12Rec.appendCount = 0
		sniTLS12Rec.mu.Unlock()

		badCfg := validConfig()
		badCfg.Endpoint.URL = sniTLS12Addr
		badCfg.Endpoint.WithoutAuthentication = true
		badCfg.Write.ConnectionPoolSize = 1
		badCfg.Write.EnableMultiplexing = false
		badCfg.Endpoint.TLS = configtls.ClientConfig{
			Config: configtls.Config{
				CAFile: pki.caFile,
			},
		}
		badExp, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			badCfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		badExp.tlsConfig = &tls.Config{
			RootCAs:    pki.caPool,
			ServerName: pki.sniHost,
			MinVersion: tls.VersionTLS13,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &pki.clientCert, nil
			},
		}
		if err := badExp.start(context.Background(), nil); err != nil {
			t.Fatalf("start(SNI TLS 1.2 server) error = %v", err)
		}
		badCtx, badCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		badErr := badExp.pushTraceData(badCtx, newTestTraces(1))
		badCancel()
		tlsTestShutdownChecked(t, badExp, false)
		if badErr == nil {
			t.Fatal("pushTraceData() against TLS 1.2-only server with injected MinVersion=TLS1.3 unexpectedly succeeded")
		}
		if !errors.Is(badErr, context.DeadlineExceeded) || !waitForHandshakeErr(sniTLS12Rec, 250*time.Millisecond) {
			assertTLSFloorFailure(t, "pushTraceData() against TLS 1.2-only server with MinVersion=TLS1.3", badErr)
		}
		sniTLS12Rec.mu.Lock()
		tls12Count := sniTLS12Rec.appendCount
		sniTLS12Rec.mu.Unlock()
		if tls12Count != 0 {
			t.Fatalf("SNI TLS 1.2 AppendRows count = %d, want 0", tls12Count)
		}

		// 2. Must succeed against the mTLS SNI TLS 1.3 server with expected CN and TLS 1.3.
		sniTLS13Rec.mu.Lock()
		sniTLS13Rec.appendCount = 0
		sniTLS13Rec.peerCNs = nil
		sniTLS13Rec.tlsVersions = nil
		sniTLS13Rec.mu.Unlock()

		okCfg := validConfig()
		okCfg.Endpoint.URL = sniTLS13Addr
		okCfg.Endpoint.WithoutAuthentication = true
		okCfg.Write.ConnectionPoolSize = 1
		okCfg.Write.EnableMultiplexing = false
		okCfg.Endpoint.TLS = configtls.ClientConfig{
			Config: configtls.Config{
				CAFile: pki.caFile,
			},
		}
		okExp, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			okCfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		okExp.tlsConfig = &tls.Config{
			RootCAs:    pki.caPool,
			ServerName: pki.sniHost,
			MinVersion: tls.VersionTLS13,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &pki.clientCert, nil
			},
		}
		if err := okExp.start(context.Background(), nil); err != nil {
			t.Fatalf("start(SNI TLS 1.3 server) error = %v", err)
		}
		defer func() { tlsTestShutdownChecked(t, okExp, false) }()

		okCtx, okCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer okCancel()
		if err := okExp.pushTraceData(okCtx, newTestTraces(1)); err != nil {
			t.Fatalf("pushTraceData() against mTLS SNI TLS 1.3 server error = %v", err)
		}
		sniTLS13Rec.mu.Lock()
		gotCount := sniTLS13Rec.appendCount
		gotCNs := append([]string(nil), sniTLS13Rec.peerCNs...)
		gotVersions := append([]uint16(nil), sniTLS13Rec.tlsVersions...)
		sniTLS13Rec.mu.Unlock()
		if gotCount != 1 {
			t.Fatalf("SNI TLS 1.3 AppendRows count = %d, want 1", gotCount)
		}
		if len(gotCNs) != 1 || gotCNs[0] != pki.clientCN {
			t.Fatalf("SNI TLS 1.3 peer CNs = %v, want [%q]", gotCNs, pki.clientCN)
		}
		if len(gotVersions) != 1 || gotVersions[0] != tls.VersionTLS13 {
			t.Fatalf("SNI TLS 1.3 negotiated versions = %v, want [%#x]", gotVersions, tls.VersionTLS13)
		}
	})
}

func TestEndpointTLS_OffloadLiveTLS12FloorEnforcement(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	pki := newEndpointTLSPKI(t)

	// Explicit TLS 1.1-capable CBC suite so the TLS 1.1 server and client
	// share a valid TLS 1.1 cipher suite; without the TLS 1.2 floor on the
	// offload plane, min_version "1.0"/"1.1" would negotiate TLS 1.1.
	tls11CipherSuites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}
	clientCipherSuiteNames := []string{
		"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	}

	var tls11Hits atomic.Int32
	tls11GCSSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tls11Hits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"generation":"11","updated":"2026-12-26T00:00:00Z"}`)
	}))
	tls11GCSSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: tls11CipherSuites,
	}
	tls11GCSSrv.StartTLS()
	t.Cleanup(tls11GCSSrv.Close)

	var (
		tls12Mu       sync.Mutex
		tls12Hits     atomic.Int32
		tls12Versions []uint16
	)
	tls12GCSSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/upload/storage/v1/b/tls-offload-bucket/o" {
			http.NotFound(w, r)
			return
		}
		tls12Hits.Add(1)
		if r.TLS != nil {
			tls12Mu.Lock()
			tls12Versions = append(tls12Versions, r.TLS.Version)
			tls12Mu.Unlock()
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"generation":"12","updated":"2026-12-26T00:00:00Z"}`)
	}))
	tls12GCSSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}
	tls12GCSSrv.StartTLS()
	t.Cleanup(tls12GCSSrv.Close)

	origWriter := newManagedWriterClient
	t.Cleanup(func() { newManagedWriterClient = origWriter })
	newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
		return &managedwriter.Client{}, nil
	}

	newOffloadCfg := func(storageURL, minVer, maxVer string) *Config {
		cfg := validConfig()
		cfg.Endpoint.URL = "127.0.0.1:19050"
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Endpoint.StorageURL = storageURL
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "tls-offload-bucket"
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxObjectBytes = 1024 * 1024
		cfg.Endpoint.TLS = configtls.ClientConfig{
			Config: configtls.Config{
				CAFile:       pki.caFile,
				MinVersion:   minVer,
				MaxVersion:   maxVer,
				CipherSuites: clientCipherSuiteNames,
			},
		}
		return cfg
	}

	for _, minVer := range []string{"1.0", "1.1"} {
		t.Run("min_version_"+strings.ReplaceAll(minVer, ".", "_")+"_rejects_tls11_and_accepts_tls12", func(t *testing.T) {
			tls11Hits.Store(0)

			badCfg := newOffloadCfg(tls11GCSSrv.URL, minVer, "")
			if err := badCfg.Validate(); err != nil {
				t.Fatalf("badCfg.Validate() error = %v", err)
			}
			badExp, err := newTracesExporter(
				component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
				badCfg,
			)
			if err != nil {
				t.Fatal(err)
			}
			startCtx, startCancel := context.WithTimeout(context.Background(), 5*time.Second)
			err = badExp.start(startCtx, nil)
			startCancel()
			if err != nil {
				t.Fatalf("start(TLS 1.1 offload server) error = %v", err)
			}
			badExp.client = nil
			badExp.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
			badShutDown := false
			defer func() {
				if !badShutDown {
					tlsTestShutdownChecked(t, badExp, false)
				}
			}()

			badTrace := newTestTraces(1)
			badTrace.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("x", 256))
			pushCtx, pushCancel := context.WithTimeout(context.Background(), 2*time.Second)
			pushErr := badExp.pushTraceData(pushCtx, badTrace)
			pushCancel()
			tlsTestShutdownChecked(t, badExp, false)
			badShutDown = true

			assertTLSFloorFailure(t, "HTTPS GCS offload pushTraceData() against TLS 1.1 server with min_version "+minVer, pushErr)
			if hits := tls11Hits.Load(); hits != 0 {
				t.Fatalf("TLS 1.1 GCS offload server hits = %d, want 0", hits)
			}

			// Control: the same clamped config succeeds against a TLS 1.2 GCS server.
			tls12Hits.Store(0)
			tls12Mu.Lock()
			tls12Versions = nil
			tls12Mu.Unlock()

			okCfg := newOffloadCfg(tls12GCSSrv.URL, minVer, "")
			if err := okCfg.Validate(); err != nil {
				t.Fatalf("okCfg.Validate() error = %v", err)
			}
			okExp, err := newTracesExporter(
				component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
				okCfg,
			)
			if err != nil {
				t.Fatal(err)
			}
			okStartCtx, okStartCancel := context.WithTimeout(context.Background(), 5*time.Second)
			err = okExp.start(okStartCtx, nil)
			okStartCancel()
			if err != nil {
				t.Fatalf("start(TLS 1.2 offload server) error = %v", err)
			}
			okExp.client = nil
			okExp.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
			defer func() { tlsTestShutdownChecked(t, okExp, false) }()

			okTrace := newTestTraces(1)
			okTrace.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("y", 256))
			okCtx, okCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer okCancel()
			if err := okExp.pushTraceData(okCtx, okTrace); err != nil {
				t.Fatalf("HTTPS GCS offload pushTraceData() against TLS 1.2 server with min_version %s error = %v", minVer, err)
			}
			if hits := tls12Hits.Load(); hits != 1 {
				t.Fatalf("TLS 1.2 GCS offload server hits = %d, want 1", hits)
			}
			tls12Mu.Lock()
			gotVersions := append([]uint16(nil), tls12Versions...)
			tls12Mu.Unlock()
			if len(gotVersions) != 1 || gotVersions[0] != tls.VersionTLS12 {
				t.Fatalf("GCS offload negotiated TLS versions = %v, want [%#x]", gotVersions, tls.VersionTLS12)
			}
		})
	}

	t.Run("max_version_below_1_2_rejected_at_startup_on_offload", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			minVer string
			maxVer string
		}{
			{name: "min_1_0_max_1_0", minVer: "1.0", maxVer: "1.0"},
			{name: "min_1_0_max_1_1", minVer: "1.0", maxVer: "1.1"},
			{name: "min_1_1_max_1_1", minVer: "1.1", maxVer: "1.1"},
			{name: "unset_min_max_1_1", minVer: "", maxVer: "1.1"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tls11Hits.Store(0)
				cfg := newOffloadCfg(tls11GCSSrv.URL, tc.minVer, tc.maxVer)
				if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "endpoint.tls.max_version") {
					t.Fatalf("cfg.Validate() = %v, want endpoint.tls.max_version rejection", err)
				}
				exp, err := newTracesExporter(
					component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
					cfg,
				)
				if err != nil {
					t.Fatal(err)
				}
				startCtx, startCancel := context.WithTimeout(context.Background(), 5*time.Second)
				err = exp.start(startCtx, nil)
				startCancel()
				if err == nil {
					exp.client = nil
					tlsTestShutdownChecked(t, exp, false)
					t.Fatalf("start() unexpectedly succeeded for offload max_version=%q", tc.maxVer)
				}
				if !strings.Contains(err.Error(), "endpoint.tls.max_version") {
					t.Fatalf("start() error = %v, want endpoint.tls.max_version rejection", err)
				}
				if hits := tls11Hits.Load(); hits != 0 {
					t.Fatalf("TLS 1.1 GCS offload hits = %d, want 0", hits)
				}
			})
		}
	})
}
