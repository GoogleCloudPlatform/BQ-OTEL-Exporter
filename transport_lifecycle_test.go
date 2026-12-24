// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.uber.org/goleak"
	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/quarantinereplay"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func TestDestinationAdminCloseReleasesHTTPTransport(t *testing.T) {
	connections := make(chan net.Conn, 1)
	var handlerWG sync.WaitGroup
	// Registered before handlerWG.Wait so LIFO teardown waits for any detached
	// hijacked ServeHTTP goroutine to finish before draining remaining
	// connections (preventing a late hijack send on a failing request from
	// leaving an open socket behind).
	t.Cleanup(func() {
		for {
			select {
			case conn, ok := <-connections:
				if !ok {
					return
				}
				if conn != nil {
					_ = conn.Close()
				}
			default:
				return
			}
		}
	})
	// Registered before server.Close so LIFO teardown closes the listener and
	// drains non-hijacked connections before waiting for detached hijacked
	// ServeHTTP goroutines to exit (preventing post-test t.Errorf races).
	t.Cleanup(func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			handlerWG.Wait()
		}()
		exporterTestWaitClosedNonFatal(t, done, exporterTestWaitTimeout, "hijacked HTTP handler goroutines")
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		handlerWG.Add(1)
		defer handlerWG.Done()
		// Keep the peer open without a server goroutine: only the owned
		// client's readLoop/writeLoop can remain after admin.Close.
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		select {
		case connections <- conn:
		default:
			t.Errorf("unexpected extra hijacked connection")
			_ = conn.Close()
			return
		}
		_, _ = fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
		_ = rw.Flush()
	}))
	t.Cleanup(server.Close)
	// Only goroutines already running before the client exists (including
	// the test listener) are excluded from this local check.
	opts := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	admin, err := newDestinationAdmin(ctx, "test-project", "test-dataset",
		option.WithoutAuthentication(), option.WithEndpoint(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	// Fallback cleanup runs after the assertion, so a failing test does not
	// leave either end of the connection for VerifyTestMain.
	adminClosed := false
	t.Cleanup(func() {
		if !adminClosed {
			_ = admin.Close()
			return
		}
		admin.(*bigQueryDestinationAdmin).httpBase.CloseIdleConnections()
	})
	if _, err := admin.DatasetMetadata(ctx); err != nil {
		t.Fatal(err)
	}
	conn := waitTestValue(t, connections, exporterTestWaitTimeout, "hijacked server connection")
	t.Cleanup(func() { _ = conn.Close() })
	adminClosed = true
	if err := admin.Close(); err != nil {
		t.Fatal(err)
	}
	goleak.VerifyNone(t, opts...)
}

func TestSignalExporterClosesAuthTransports(t *testing.T) {
	for _, protocol := range []string{"http1", "http2"} {
		for _, source := range []string{"json", "file", "adc"} {
			for _, failStart := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/failStart=%t", protocol, source, failStart), func(t *testing.T) {
					server, closed := newTransportLifecycleServer(t, protocol, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						_, _ = fmt.Fprint(w, `{"access_token":"test-token","token_type":"Bearer","expires_in":3600}`)
					}))
					subject := filepath.Join(t.TempDir(), "subject-token")
					if err := os.WriteFile(subject, []byte("test-subject"), 0o600); err != nil {
						t.Fatal(err)
					}
					data := fmt.Sprintf(`{"type":"external_account","audience":"test-audience","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`, server.URL, subject)
					cfg := validConfig()
					switch source {
					case "json":
						cfg.Credentials.JSON = configopaque.String(data)
					case "file":
						cfg.Credentials.File = writeCredentialsFile(t, data)
					case "adc":
						t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeCredentialsFile(t, data))
					}
					originalAdmin, originalWriter := newDestinationAdmin, newManagedWriterClient
					t.Cleanup(func() {
						newDestinationAdmin, newManagedWriterClient = originalAdmin, originalWriter
					})
					newDestinationAdmin = func(context.Context, string, string, ...option.ClientOption) (destinationAdmin, error) {
						return &fakeDestinationAdmin{tableMetadata: &bq.TableMetadata{Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema())}}, nil
					}
					startErr := errors.New("writer construction failed after token fetch")
					newManagedWriterClient = func(ctx context.Context, _ string, opts ...option.ClientOption) (*managedwriter.Client, error) {
						creds, err := internaloption.AuthCreds(ctx, opts)
						if err != nil {
							return nil, err
						}
						if _, err := creds.Token(ctx); err != nil {
							return nil, err
						}
						if failStart {
							return nil, startErr
						}
						return &managedwriter.Client{}, nil
					}
					e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
					err := e.start(context.Background(), nil)
					// The constructor double has no gRPC resources to close.
					e.client = nil
					t.Cleanup(func() { authTestShutdownExporterStatus(t, e, false, false) })
					if failStart {
						if !errors.Is(err, startErr) {
							t.Fatalf("start = %v, want %v", err, startErr)
						}
					} else {
						if err != nil {
							t.Fatal(err)
						}
						shutCtx, shutCancel := context.WithTimeout(context.Background(), authTestWaitTimeout)
						shutErr := e.shutdownStatus(shutCtx, false)
						if shutErr == nil && shutCtx.Err() != nil {
							shutErr = shutCtx.Err()
						}
						shutCancel()
						if shutErr != nil {
							t.Fatal(shutErr)
						}
					}
					exporterTestWaitClosed(t, closed, 3*time.Second, "token connection to close after exporter cleanup")
				})
			}
		}
	}
}

func TestGCSClientsCloseOwnedTransports(t *testing.T) {
	for _, protocol := range []string{"http1", "http2"} {
		for _, client := range []string{"offload", "replay"} {
			t.Run(protocol+"/"+client, func(t *testing.T) {
				server, closed := newTransportLifecycleServer(t, protocol, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					_, _ = fmt.Fprint(w, `{"generation":"1"}`)
				}))
				ctx := context.Background()
				opts := []option.ClientOption{option.WithEndpoint(server.URL), option.WithoutAuthentication()}
				if client == "offload" {
					store, err := offload.NewGCSBlobStore(ctx, opts...)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = store.Close() })
					if _, err := store.WriteObject(ctx, "bucket", "object", "text/plain", []byte("payload")); err != nil {
						t.Fatal(err)
					}
					if err := store.Close(); err != nil {
						t.Fatal(err)
					}
				} else {
					fetch, cleanup, err := quarantinereplay.NewGCSObjectFetcher(ctx, opts...)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(cleanup)
					if _, err := fetch(ctx, "gs://bucket/object"); err != nil {
						t.Fatal(err)
					}
					cleanup()
				}
				exporterTestWaitClosed(t, closed, 3*time.Second, "GCS connection to close after cleanup")
			})
		}
	}
}

func newTransportLifecycleServer(t *testing.T, protocol string, handler http.Handler) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	closed := make(chan struct{})
	var once sync.Once
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.ProtoMajor == 2) != (protocol == "http2") {
			t.Errorf("request protocol = %s", r.Proto)
		}
		handler.ServeHTTP(w, r)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			once.Do(func() { close(closed) })
		}
	}
	if protocol == "http2" {
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)
		original := http.DefaultTransport
		cloned := server.Client().Transport.(*http.Transport).Clone()
		http.DefaultTransport = cloned
		t.Cleanup(func() {
			cloned.CloseIdleConnections()
			http.DefaultTransport = original
		})
	} else {
		server.Start()
		t.Cleanup(server.Close)
	}
	return server, closed
}

func TestGCSClientsCloseADCTokenTransportsWithEndpoint(t *testing.T) {
	for _, protocol := range []string{"http1", "http2"} {
		for _, operation := range []string{"offload", "replay"} {
			t.Run(protocol+"/"+operation, func(t *testing.T) {
				tokenServer, tokenClosed := newTransportLifecycleServer(t, protocol, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprint(w, `{"access_token":"adc-token","token_type":"Bearer","expires_in":3600}`)
				}))
				apiServer, apiClosed := newTransportLifecycleServer(t, protocol, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if got := r.Header.Get("Authorization"); got != "Bearer adc-token" {
						t.Errorf("Authorization=%q", got)
					}
					_, _ = io.Copy(io.Discard, r.Body)
					_, _ = fmt.Fprint(w, `{"generation":"1"}`)
				}))
				subject := filepath.Join(t.TempDir(), "subject-token")
				writePrivateFile(t, subject, []byte("subject"))
				data := fmt.Sprintf(`{"type":"external_account","audience":"test-audience","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`, tokenServer.URL, subject)
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeCredentialsFile(t, data))
				t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
				baseline := goleak.IgnoreCurrent()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				opts := []option.ClientOption{option.WithEndpoint(apiServer.URL)}
				if operation == "offload" {
					store, err := offload.NewGCSBlobStore(ctx, opts...)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = store.Close() }()
					if _, err := store.WriteObject(ctx, "bucket", "object", "text/plain", []byte("payload")); err != nil {
						t.Fatal(err)
					}
					if err := store.Close(); err != nil {
						t.Fatal(err)
					}
				} else {
					fetch, cleanup, err := quarantinereplay.NewGCSObjectFetcher(ctx, opts...)
					if err != nil {
						t.Fatal(err)
					}
					defer cleanup()
					if _, err := fetch(ctx, "gs://bucket/object"); err != nil {
						t.Fatal(err)
					}
					cleanup()
				}
				exporterTestWaitClosed(t, tokenClosed, 3*time.Second, "ADC token connection to close after cleanup")
				exporterTestWaitClosed(t, apiClosed, 3*time.Second, "GCS API connection to close after cleanup")
				goleak.VerifyNone(t, baseline)
			})
		}
	}
}
