// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.uber.org/zap"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// authorizedUserFile is a syntactically valid credentials file that carries
// no real secret and is never exchanged for a token by these tests.
const authorizedUserFile = `{
  "type": "authorized_user",
  "client_id": "example-client-id",
  "client_secret": "example-client-secret",
  "refresh_token": "example-refresh-token"
}`

// serviceAccountFile is a syntactically valid service account key without
// key material. Token sources are built lazily, so loading it never signs
// anything.
const serviceAccountFile = `{
  "type": "service_account",
  "client_email": "writer@example-project.iam.gserviceaccount.com",
  "private_key_id": "example-key-id",
  "token_uri": "https://oauth2.googleapis.com/token"
}`

const externalAccountFile = `{
  "type": "external_account",
  "audience": "//iam.googleapis.com/projects/_/locations/global/workloadIdentityPools/test/providers/test",
  "subject_token_type": "urn:ietf:params:aws:token-type:1",
  "token_url": "https://sts.googleapis.com/v1/token",
  "credential_source": {
    "environment_id": "aws1",
    "region_url": "https://example.com/region",
    "url": "https://example.com/creds",
    "regional_cred_verification_url": "https://sts.{region}.example.com/v1/token"
  }
}`

// gdchServiceAccountFile is a syntactically valid GDCH service account key
// without live key material; token sources are built lazily so loading it
// never signs or dials anything.
const gdchServiceAccountFile = `{
  "type": "gdch_service_account",
  "format_version": "1",
  "project": "example-gdch-project",
  "private_key_id": "example-gdch-key-id",
  "name": "writer-sa",
  "token_uri": "https://identity.gdch.example.invalid/token"
}`

// writeCredentialsFile stores contents in a temporary credentials file and
// returns its path.
func writeCredentialsFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCredentialsFileOptionLoadsSupportedTypes(t *testing.T) {
	scopes := []string{"https://www.googleapis.com/auth/bigquery.insertdata"}
	for name, contents := range map[string]string{
		"service account":      serviceAccountFile,
		"authorized user":      authorizedUserFile,
		"external account":     externalAccountFile,
		"gdch service account": gdchServiceAccountFile,
	} {
		t.Run(name, func(t *testing.T) {
			path := writeCredentialsFile(t, contents)

			opt, err := credentialsFileOption(context.Background(), path, scopes)
			if err != nil {
				t.Fatalf("credentialsFileOption() error = %v", err)
			}
			if opt == nil {
				t.Fatal("credentialsFileOption() returned nil option")
			}
		})
	}
}

func TestCredentialsFileOptionRejectsUnsupportedTypes(t *testing.T) {
	const sentinel = "sentinel-must-not-leak"
	for name, contents := range map[string]string{
		"unknown type": `{"type":"something_else","private_key":"` + sentinel + `"}`,
		"missing type": `{"private_key":"` + sentinel + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := writeCredentialsFile(t, contents)

			_, err := credentialsFileOption(context.Background(), path, nil)
			if err == nil {
				t.Fatal("credentialsFileOption() error = nil, want an unsupported type error")
			}
			if !strings.Contains(err.Error(), "unsupported type") ||
				!strings.Contains(err.Error(), "service_account") ||
				!strings.Contains(err.Error(), "gdch_service_account") {
				t.Errorf("error %q must report the unsupported type and list the supported ones", err)
			}
			if strings.Contains(err.Error(), sentinel) {
				t.Errorf("error %q must not echo credentials file contents", err)
			}
		})
	}
}

func TestCredentialsFileOptionRejectsMalformedFile(t *testing.T) {
	path := writeCredentialsFile(t, "this is not json")

	_, err := credentialsFileOption(context.Background(), path, nil)
	if err == nil || !strings.Contains(err.Error(), "parsing credentials file") {
		t.Fatalf("error = %v, want a parse error", err)
	}
}

func TestCredentialsFileOptionReportsMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.json")

	_, err := credentialsFileOption(context.Background(), path, nil)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("error = %v, want one wrapping fs.ErrNotExist", err)
	}
}

// A bad credentials file must fail while the exporter starts, before any
// BigQuery client is built, rather than on the first export.
func TestAuthenticationOptionsRejectUnusableCredentialsFile(t *testing.T) {
	cfg := validConfig()
	cfg.Credentials.File = filepath.Join(t.TempDir(), "absent.json")
	e := newTestSignalExporter(cfg, cfg.Traces.Table, nil)

	if _, err := e.metadataClientOptions(context.Background()); err == nil {
		t.Error("metadataClientOptions() error = nil, want the credentials file error")
	}
	if _, err := e.writerClientOptions(context.Background()); err == nil {
		t.Error("writerClientOptions() error = nil, want the credentials file error")
	}
}

// Exercise the startup errors checked by the collector's owner-only ADC smoke
// check without a container runtime or a live destination.
func TestSignalExporterADCStartupErrors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		contents string
		mode     fs.FileMode
		want     string
	}{
		{"owner reads placeholder", "{}\n", 0o600, "missing 'type' field in credentials"},
		{"malformed JSON", "not a credential", 0o600, "parsing credentials JSON"},
		{"unsupported type", `{"type":"unsupported"}`, 0o600, `unsupported credentials type "unsupported"`},
		{"permission denied", "{}\n", 0, "permission denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mode == 0 && os.Geteuid() == 0 {
				t.Skip("root can read files regardless of mode bits")
			}
			path := writeCredentialsFile(t, tc.contents)
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)
			cfg := validConfig()
			e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
			t.Cleanup(func() { _ = e.shutdownStatus(context.Background(), false) })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := e.start(ctx, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("start = %v, want %q", err, tc.want)
			}
			if !strings.Contains(err.Error(), "creating BigQuery metadata client:") || ctx.Err() != nil {
				t.Fatalf("expected prompt metadata credential failure, got %v (context: %v)", err, ctx.Err())
			}
			if tc.mode == 0 {
				if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), "open "+path+": permission denied") {
					t.Fatalf("start = %v, want the denied file-open error", err)
				}
			}
			t.Logf("startup error: %v", err)
		})
	}
}

func TestSignalExporterWithoutAuthenticationDoesNotReadADC(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeCredentialsFile(t, "{}\n"))
	cfg := validConfig()
	cfg.Endpoint.URL = "127.0.0.1:1"
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
	t.Cleanup(func() { _ = e.shutdownStatus(context.Background(), false) })
	if err := e.start(context.Background(), nil); err != nil {
		t.Fatalf("credential-free loopback startup read ADC: %v", err)
	}
}

func TestCredentialsFileOptionReturnsAuthCredentialsJSON(t *testing.T) {
	scopes := []string{"https://www.googleapis.com/auth/bigquery.insertdata"}
	for _, tc := range []struct {
		name string
		file string
	}{
		{"service account", serviceAccountFile},
		{"authorized user", authorizedUserFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeCredentialsFile(t, tc.file)
			opt, err := credentialsFileOption(context.Background(), path, scopes)
			if err != nil {
				t.Fatalf("credentialsFileOption() error = %v", err)
			}
			if opt == nil {
				t.Fatal("credentialsFileOption() returned nil option")
			}
			typeName := reflect.TypeOf(opt).String()
			if !strings.Contains(typeName, "withAuthCredentialsJSON") {
				t.Errorf("option type = %s, want withAuthCredentialsJSON to preserve per-call cancellation and mTLS", typeName)
			}
		})
	}
}

// TestCredentialsFileOptionUsesAuthCredentialsJSONPath verifies that
// credentialsFileOption returns an option whose concrete type is
// withAuthCredentialsJSON (from google.golang.org/api/option), NOT
// withCredentials or withCredFile. This is the regression guard for both
// the P1 (stalled-refresh shutdown) and P2 (mTLS transport bypass) findings:
// withAuthCredentialsJSON goes through GetOAuth2Configuration (preserving
// mTLS) and cloud.google.com/go/auth (preserving per-call context
// cancellation), whereas withCredentials sets DialSettings.Credentials and
// bypasses both.
func TestCredentialsFileOptionUsesAuthCredentialsJSONPath(t *testing.T) {
	scopes := []string{"https://www.googleapis.com/auth/bigquery.insertdata"}

	for name, contents := range map[string]string{
		"service account":      serviceAccountFile,
		"authorized user":      authorizedUserFile,
		"external account":     externalAccountFile,
		"gdch service account": gdchServiceAccountFile,
	} {
		t.Run(name, func(t *testing.T) {
			path := writeCredentialsFile(t, contents)

			opt, err := credentialsFileOption(context.Background(), path, scopes)
			if err != nil {
				t.Fatalf("credentialsFileOption() error = %v", err)
			}
			if opt == nil {
				t.Fatal("credentialsFileOption() returned nil")
			}

			// The concrete type must be option.withAuthCredentialsJSON, not
			// option.withCredentials or option.withCredFile. The unexported
			// type name is accessible via reflect.TypeOf.
			typeName := reflect.TypeOf(opt).String()
			if !strings.Contains(typeName, "withAuthCredentialsJSON") {
				t.Errorf("option type = %s, want a withAuthCredentialsJSON variant", typeName)
			}
			// The old withCredentials path set DialSettings.Credentials,
			// bypassing GetOAuth2Configuration and mTLS. Assert it is not used.
			if strings.Contains(typeName, "withCredentials") &&
				!strings.Contains(typeName, "withAuthCredentials") {
				t.Errorf("option type = %s, must not use the deprecated WithCredentials path", typeName)
			}
		})
	}
}

// TestCredentialsFileOptionServiceAccountLocalJWTSigning verifies that a
// service_account credential file produces an option that enables local JWT
// signing (0 token_uri calls). The option.WithAuthCredentialsJSON path
// passes the validated bytes through cloud.google.com/go/auth, which signs
// JWTs locally for service_account keys instead of exchanging a refresh
// token over the network.
func TestCredentialsFileOptionServiceAccountLocalJWTSigning(t *testing.T) {
	scopes := []string{"https://www.googleapis.com/auth/bigquery.insertdata"}
	path := writeCredentialsFile(t, serviceAccountFile)

	opt, err := credentialsFileOption(context.Background(), path, scopes)
	if err != nil {
		t.Fatalf("credentialsFileOption() error = %v", err)
	}
	if opt == nil {
		t.Fatal("credentialsFileOption() returned nil")
	}

	// The returned option must be the WithAuthCredentialsJSON variant, which
	// enables local JWT signing for service_account keys.
	typeName := reflect.TypeOf(opt).String()
	if !strings.Contains(typeName, "withAuthCredentialsJSON") {
		t.Fatalf("option type = %s, want withAuthCredentialsJSON for local JWT signing", typeName)
	}
}

// TestSignalExporterShutdownWithExternalAccountStalledTokenEndpoint verifies
// that shutdown completes promptly when a credentials.file points to an
// external_account file whose token endpoint stalls. With
// option.WithAuthCredentialsJSON, cloud.google.com/go/auth's
// Credentials.Token(ctx) honors the per-RPC stream context that
// Writer.Close() cancels, so shutdown does not hang on the stalled token
// refresh.
func TestSignalExporterShutdownWithExternalAccountStalledTokenEndpoint(t *testing.T) {
	originalAdmin := newDestinationAdmin
	originalWriter := newManagedWriterClient
	t.Cleanup(func() {
		newDestinationAdmin = originalAdmin
		newManagedWriterClient = originalWriter
	})

	// A stalling token server: accepts connections but never responds until
	// the request context is canceled or the server closes.
	stallServer := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(stallServer.Close)

	// external_account credentials pointing at the stalling token endpoint.
	extAccountFile := fmt.Sprintf(`{
  "type": "external_account",
  "audience": "//iam.googleapis.com/projects/_/locations/global/workloadIdentityPools/test/providers/test",
  "subject_token_type": "urn:ietf:params:aws:token-type:1",
  "token_url": "%s/token",
  "credential_source": {
    "environment_id": "aws1",
    "region_url": "%s/region",
    "url": "%s/creds",
    "regional_cred_verification_url": "https://sts.{region}.example.com/v1/token"
  }
}`, stallServer.URL, stallServer.URL, stallServer.URL)
	path := writeCredentialsFile(t, extAccountFile)

	newDestinationAdmin = func(
		context.Context, string, string, ...option.ClientOption,
	) (destinationAdmin, error) {
		return &fakeDestinationAdmin{
			datasetMetadata: &bq.DatasetMetadata{},
			tableMetadata: &bq.TableMetadata{
				Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()),
			},
		}, nil
	}
	newManagedWriterClient = func(
		context.Context, string, ...option.ClientOption,
	) (*managedwriter.Client, error) {
		return &managedwriter.Client{}, nil
	}

	cfg := validConfig()
	cfg.Credentials.File = path
	e := newSignalExporter(
		component.TelemetrySettings{Logger: zap.NewNop()},
		cfg, cfg.Traces.Table, schema.SpansTableSchema(),
	)

	if err := e.start(context.Background(), nil); err != nil {
		t.Fatalf("start error = %v", err)
	}

	// The zero-value managedwriter.Client is a constructor test double.
	// Release the remaining owned resources without calling Close (which
	// would fail on the zero-value client).
	e.client = nil

	// Shutdown must complete promptly even though the token endpoint stalls.
	// WithAuthCredentialsJSON uses cloud.google.com/go/auth whose Token(ctx)
	// honors the per-RPC context, so Writer.Close() (which cancels its child
	// context) unblocks immediately without waiting for lifetimeCtx to cancel.
	done := make(chan error, 1)
	go func() {
		done <- e.shutdown(context.Background())
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown error = %v", err)
		}
	case <-time.After(3 * time.Second):
		// Stop the stall server so the goroutine can complete.
		stallServer.Close()
		t.Fatal("shutdown hung waiting for stalled token refresh; " +
			"WithAuthCredentialsJSON should allow per-call cancellation")
	}
}

func findUniverseDomainOption(opts []option.ClientOption) (string, bool) {
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if rt := reflect.TypeOf(opt); rt != nil && rt.Name() == "withUniverseDomain" {
			return reflect.ValueOf(opt).String(), true
		}
	}
	return "", false
}

func findAuthCredentialsOption(opts []option.ClientOption) *auth.Credentials {
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		rt := reflect.TypeOf(opt)
		if rt == nil || rt.Name() != "withAuthCredentials" {
			continue
		}
		apply := reflect.ValueOf(opt).MethodByName("Apply")
		if !apply.IsValid() || apply.Type().NumIn() != 1 {
			continue
		}
		settings := reflect.New(apply.Type().In(0).Elem())
		apply.Call([]reflect.Value{settings})
		if f := settings.Elem().FieldByName("AuthCredentials"); f.IsValid() && !f.IsNil() {
			if creds, ok := f.Interface().(*auth.Credentials); ok {
				return creds
			}
		}
	}
	return nil
}

func hasAuthCredentialsJSONOption(opts []option.ClientOption) bool {
	return slices.ContainsFunc(opts, func(opt option.ClientOption) bool {
		if opt == nil {
			return false
		}
		rt := reflect.TypeOf(opt)
		return rt != nil && strings.Contains(rt.String(), "withAuthCredentialsJSON")
	})
}

func TestCredentialsGDCHFileAndJSONParity(t *testing.T) {
	for _, source := range []string{"file", "json"} {
		t.Run(source, func(t *testing.T) {
			cfg := validConfig()
			if source == "file" {
				cfg.Credentials.File = writeCredentialsFile(t, gdchServiceAccountFile)
			} else {
				cfg.Credentials.JSON = configopaque.String(gdchServiceAccountFile)
			}
			e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

			for _, item := range []struct {
				name string
				fn   func(context.Context) ([]option.ClientOption, error)
			}{
				{"metadata", e.metadataClientOptions},
				{"writer", e.writerClientOptions},
				{"offload", e.offloadClientOptions},
			} {
				opts, err := item.fn(context.Background())
				if err != nil {
					t.Fatalf("%sClientOptions() error = %v", item.name, err)
				}
				if !hasAuthCredentialsJSONOption(opts) {
					t.Errorf("%sClientOptions() missing withAuthCredentialsJSON option", item.name)
				}
				if got, ok := findUniverseDomainOption(opts); ok {
					t.Errorf("%sClientOptions() unexpectedly set universe domain %q", item.name, got)
				}
			}
		})
	}
}

func TestCredentialsEmbeddedUniverseDomainPropagationAndConflict(t *testing.T) {
	const (
		embeddedUniverse = "apis-tpclp.goog"
		secretSentinel   = "sentinel-private-key-material-must-not-leak"
	)

	credTemplates := map[string]string{
		"service_account": `{
			"type": "service_account",
			"client_email": "writer@example-project.iam.gserviceaccount.com",
			"private_key_id": "example-key-id",
			"private_key": "` + secretSentinel + `",
			"token_uri": "https://oauth2.apis-tpclp.goog/token",
			"universe_domain": "` + embeddedUniverse + `"
		}`,
		"external_account": `{
			"type": "external_account",
			"audience": "//iam.apis-tpclp.goog/projects/_/locations/global/workloadIdentityPools/test/providers/test",
			"subject_token_type": "urn:ietf:params:aws:token-type:1",
			"token_url": "https://sts.apis-tpclp.goog/v1/token",
			"credential_source": {
				"file": "/var/run/secrets/token"
			},
			"universe_domain": "` + embeddedUniverse + `"
		}`,
		"gdch_service_account": `{
			"type": "gdch_service_account",
			"format_version": "1",
			"project": "example-gdch-project",
			"private_key_id": "example-gdch-key-id",
			"private_key": "` + secretSentinel + `",
			"name": "writer-sa",
			"token_uri": "https://identity.apis-tpclp.goog/token",
			"universe_domain": "` + embeddedUniverse + `"
		}`,
	}

	configureCred := func(t *testing.T, cfg *Config, source, raw string) {
		t.Helper()
		if source == "file" {
			cfg.Credentials.File = writeCredentialsFile(t, raw)
		} else {
			cfg.Credentials.JSON = configopaque.String(raw)
		}
	}

	t.Run("propagates embedded universe_domain when YAML is unset", func(t *testing.T) {
		for _, source := range []string{"file", "json"} {
			for credKind, raw := range credTemplates {
				t.Run(source+"/"+credKind, func(t *testing.T) {
					cfg := validConfig()
					configureCred(t, cfg, source, raw)
					e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

					for _, item := range []struct {
						name string
						fn   func(context.Context) ([]option.ClientOption, error)
					}{
						{"metadata", e.metadataClientOptions},
						{"writer", e.writerClientOptions},
						{"offload", e.offloadClientOptions},
					} {
						opts, err := item.fn(context.Background())
						if err != nil {
							t.Fatalf("%sClientOptions() error = %v", item.name, err)
						}
						got, ok := findUniverseDomainOption(opts)
						if !ok || got != embeddedUniverse {
							t.Errorf("%sClientOptions() universe_domain = (%q, %v), want (%q, true)",
								item.name, got, ok, embeddedUniverse)
						}
					}
				})
			}
		}
	})

	t.Run("start propagates embedded universe_domain to admin, writer, and offload clients", func(t *testing.T) {
		for _, source := range []string{"file", "json"} {
			t.Run(source, func(t *testing.T) {
				origAdmin := newDestinationAdmin
				origWriter := newManagedWriterClient
				origBlob := newBlobStore
				t.Cleanup(func() {
					newDestinationAdmin = origAdmin
					newManagedWriterClient = origWriter
					newBlobStore = origBlob
				})

				var adminUniverse, writerUniverse, offloadUniverse string
				newDestinationAdmin = func(
					_ context.Context, _, _ string, opts ...option.ClientOption,
				) (destinationAdmin, error) {
					adminUniverse, _ = findUniverseDomainOption(opts)
					return &fakeDestinationAdmin{
						datasetMetadata: &bq.DatasetMetadata{},
						tableMetadata: &bq.TableMetadata{
							Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()),
						},
					}, nil
				}
				newManagedWriterClient = func(
					_ context.Context, _ string, opts ...option.ClientOption,
				) (*managedwriter.Client, error) {
					writerUniverse, _ = findUniverseDomainOption(opts)
					return &managedwriter.Client{}, nil
				}
				newBlobStore = func(
					_ context.Context, opts ...option.ClientOption,
				) (offload.BlobStore, error) {
					offloadUniverse, _ = findUniverseDomainOption(opts)
					return offload.NewMemoryBlobStore(), nil
				}

				cfg := validConfig()
				cfg.Offload.Enabled = true
				cfg.Offload.Bucket = "sovereign-offload-bucket"
				configureCred(t, cfg, source, credTemplates["service_account"])
				e := newSignalExporter(
					component.TelemetrySettings{Logger: zap.NewNop()},
					cfg, cfg.Traces.Table, schema.SpansTableSchema(),
				)
				if err := e.start(context.Background(), nil); err != nil {
					t.Fatalf("start() error = %v", err)
				}
				e.client = nil
				t.Cleanup(func() { _ = e.shutdown(context.Background()) })

				if adminUniverse != embeddedUniverse {
					t.Errorf("admin client universe_domain = %q, want %q", adminUniverse, embeddedUniverse)
				}
				if writerUniverse != embeddedUniverse {
					t.Errorf("writer client universe_domain = %q, want %q", writerUniverse, embeddedUniverse)
				}
				if offloadUniverse != embeddedUniverse {
					t.Errorf("offload client universe_domain = %q, want %q", offloadUniverse, embeddedUniverse)
				}
			})
		}
	})

	t.Run("embedded universe_domain routes destination admin REST calls", func(t *testing.T) {
		var gotHost string
		origHTTP := newBigQueryHTTPClient
		t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*http.Client, *http.Transport, error) {
			client := &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					gotHost = req.URL.Host
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{}`)),
					}, nil
				}),
			}
			return client, &http.Transport{}, nil
		}

		cfg := validConfig()
		cfg.Credentials.File = writeCredentialsFile(t, credTemplates["service_account"])
		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		metaOpts, err := e.metadataClientOptions(context.Background())
		if err != nil {
			t.Fatalf("metadataClientOptions() error = %v", err)
		}
		admin, err := newDestinationAdmin(context.Background(), cfg.Project, cfg.Dataset, metaOpts...)
		if err != nil {
			t.Fatalf("newDestinationAdmin() error = %v", err)
		}
		defer func() { _ = admin.Close() }()

		if _, err := admin.DatasetMetadata(context.Background()); err != nil {
			t.Fatalf("DatasetMetadata() error = %v", err)
		}
		if want := "bigquery." + embeddedUniverse; gotHost != want {
			t.Fatalf("DatasetMetadata host = %q, want %q", gotHost, want)
		}
	})

	t.Run("matching YAML and embedded universe_domain succeeds and preserves exact JSON casing", func(t *testing.T) {
		for _, source := range []string{"file", "json"} {
			for _, yamlDomain := range []string{embeddedUniverse, strings.ToUpper(embeddedUniverse)} {
				t.Run(source+"/"+yamlDomain, func(t *testing.T) {
					cfg := validConfig()
					cfg.Credentials.UniverseDomain = yamlDomain
					configureCred(t, cfg, source, credTemplates["gdch_service_account"])
					e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

					opts, err := e.writerClientOptions(context.Background())
					if err != nil {
						t.Fatalf("writerClientOptions() error = %v", err)
					}
					got, ok := findUniverseDomainOption(opts)
					if !ok || got != embeddedUniverse {
						t.Errorf("writerClientOptions() universe_domain = (%q, %v), want exact JSON casing %q", got, ok, embeddedUniverse)
					}
				})
			}
		}
	})

	t.Run("start exercises gdch_service_account and verifies live auth.Credentials.UniverseDomain exact casing", func(t *testing.T) {
		authorizedUserWithUniverse := `{
			"type": "authorized_user",
			"client_id": "example-client-id",
			"client_secret": "example-client-secret",
			"refresh_token": "example-refresh-token",
			"universe_domain": "` + embeddedUniverse + `"
		}`
		for _, tc := range []struct {
			name         string
			payload      string
			checkLiveUD  bool
			yamlUniverse string
		}{
			{
				name:         "gdch_service_account mixed-case YAML",
				payload:      credTemplates["gdch_service_account"],
				yamlUniverse: strings.ToUpper(embeddedUniverse),
			},
			{
				name:         "authorized_user mixed-case YAML live creds UniverseDomain",
				payload:      authorizedUserWithUniverse,
				checkLiveUD:  true,
				yamlUniverse: strings.ToUpper(embeddedUniverse),
			},
		} {
			for _, source := range []string{"file", "json"} {
				t.Run(tc.name+"/"+source, func(t *testing.T) {
					origAdmin := newDestinationAdmin
					origWriter := newManagedWriterClient
					origBlob := newBlobStore
					t.Cleanup(func() {
						newDestinationAdmin = origAdmin
						newManagedWriterClient = origWriter
						newBlobStore = origBlob
					})

					var (
						adminUniverse, writerUniverse, offloadUniverse string
						adminCreds, writerCreds, offloadCreds          *auth.Credentials
					)
					newDestinationAdmin = func(
						_ context.Context, _, _ string, opts ...option.ClientOption,
					) (destinationAdmin, error) {
						adminUniverse, _ = findUniverseDomainOption(opts)
						adminCreds = findAuthCredentialsOption(opts)
						return &fakeDestinationAdmin{
							datasetMetadata: &bq.DatasetMetadata{},
							tableMetadata: &bq.TableMetadata{
								Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()),
							},
						}, nil
					}
					newManagedWriterClient = func(
						_ context.Context, _ string, opts ...option.ClientOption,
					) (*managedwriter.Client, error) {
						writerUniverse, _ = findUniverseDomainOption(opts)
						writerCreds = findAuthCredentialsOption(opts)
						return &managedwriter.Client{}, nil
					}
					newBlobStore = func(
						_ context.Context, opts ...option.ClientOption,
					) (offload.BlobStore, error) {
						offloadUniverse, _ = findUniverseDomainOption(opts)
						offloadCreds = findAuthCredentialsOption(opts)
						return offload.NewMemoryBlobStore(), nil
					}

					cfg := validConfig()
					cfg.Credentials.UniverseDomain = tc.yamlUniverse
					cfg.Offload.Enabled = true
					cfg.Offload.Bucket = "sovereign-offload-bucket"
					configureCred(t, cfg, source, tc.payload)
					e := newSignalExporter(
						component.TelemetrySettings{Logger: zap.NewNop()},
						cfg, cfg.Traces.Table, schema.SpansTableSchema(),
					)
					if err := e.start(context.Background(), nil); err != nil {
						t.Fatalf("start() error = %v", err)
					}
					e.client = nil
					t.Cleanup(func() { _ = e.shutdown(context.Background()) })

					if adminUniverse != embeddedUniverse || writerUniverse != embeddedUniverse || offloadUniverse != embeddedUniverse {
						t.Fatalf("client universe domains = (admin=%q, writer=%q, offload=%q), want exact %q",
							adminUniverse, writerUniverse, offloadUniverse, embeddedUniverse)
					}
					if tc.checkLiveUD {
						for name, creds := range map[string]*auth.Credentials{
							"admin":   adminCreds,
							"writer":  writerCreds,
							"offload": offloadCreds,
						} {
							if creds == nil {
								t.Fatalf("%s client missing *auth.Credentials option", name)
							}
							gotUD, err := creds.UniverseDomain(context.Background())
							if err != nil {
								t.Fatalf("%s creds.UniverseDomain() error = %v", name, err)
							}
							if gotUD != embeddedUniverse {
								t.Errorf("%s creds.UniverseDomain() = %q, want exact %q (case-sensitive ValidateUniverseDomain parity)",
									name, gotUD, embeddedUniverse)
							}
						}
					}
				})
			}
		}
	})

	t.Run("rejects malformed universe_domain with URL injection or whitespace characters", func(t *testing.T) {
		badDomains := []string{
			"https://apis-tpclp.goog",
			"evil.example/foo?",
			"user@evil.example",
			"evil.example#frag",
			"apis-tpclp.goog:443",
			"evil.example\nX-Injected: 1",
			"   ",
		}
		for _, bad := range badDomains {
			t.Run("yaml/"+bad, func(t *testing.T) {
				cfg := validConfig()
				cfg.Credentials.UniverseDomain = bad
				if err := cfg.Validate(); err == nil {
					t.Fatalf("Config.Validate() accepted malformed credentials.universe_domain %q", bad)
				}
				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				if _, err := e.writerClientOptions(context.Background()); err == nil {
					t.Fatalf("writerClientOptions() accepted malformed credentials.universe_domain %q", bad)
				}
			})
			for _, source := range []string{"file", "json"} {
				t.Run("embedded/"+source+"/"+bad, func(t *testing.T) {
					cfg := validConfig()
					raw := fmt.Sprintf(`{
						"type": "service_account",
						"client_email": "writer@example-project.iam.gserviceaccount.com",
						"private_key_id": "example-key-id",
						"private_key": %q,
						"universe_domain": %q
					}`, secretSentinel, bad)
					configureCred(t, cfg, source, raw)
					e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
					_, err := e.writerClientOptions(context.Background())
					if err == nil {
						t.Fatalf("writerClientOptions() accepted malformed embedded universe_domain %q", bad)
					}
					if strings.Contains(err.Error(), secretSentinel) {
						t.Errorf("error %q leaked private key material", err)
					}
				})
			}
		}
	})

	t.Run("conflicting YAML and embedded universe_domain fails closed without leaking secrets", func(t *testing.T) {
		conflictCases := []struct {
			name         string
			yamlUniverse string
			jsonPayload  string
		}{
			{
				name:         "different custom domains",
				yamlUniverse: "other-universe.goog",
				jsonPayload:  credTemplates["service_account"],
			},
			{
				name:         "custom YAML vs public googleapis.com embedded",
				yamlUniverse: embeddedUniverse,
				jsonPayload: `{
					"type": "service_account",
					"client_email": "writer@example-project.iam.gserviceaccount.com",
					"private_key_id": "example-key-id",
					"private_key": "` + secretSentinel + `",
					"universe_domain": "googleapis.com"
				}`,
			},
		}

		for _, source := range []string{"file", "json"} {
			for _, tc := range conflictCases {
				t.Run(source+"/"+tc.name, func(t *testing.T) {
					cfg := validConfig()
					cfg.Credentials.UniverseDomain = tc.yamlUniverse
					configureCred(t, cfg, source, tc.jsonPayload)
					e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

					for _, item := range []struct {
						name string
						fn   func(context.Context) ([]option.ClientOption, error)
					}{
						{"metadata", e.metadataClientOptions},
						{"writer", e.writerClientOptions},
						{"offload", e.offloadClientOptions},
					} {
						_, err := item.fn(context.Background())
						if err == nil {
							t.Fatalf("%sClientOptions() error = nil, want universe_domain conflict error", item.name)
						}
						if !strings.Contains(err.Error(), "conflicts with embedded universe_domain") {
							t.Errorf("%sClientOptions() error = %q, want conflict explanation", item.name, err)
						}
						if strings.Contains(err.Error(), secretSentinel) {
							t.Errorf("%sClientOptions() error leaked private key material: %q", item.name, err)
						}
					}

					if err := e.start(context.Background(), nil); err == nil {
						t.Fatal("start() error = nil, want universe_domain conflict error")
					} else if !strings.Contains(err.Error(), "conflicts with embedded universe_domain") {
						t.Errorf("start() error = %q, want conflict explanation", err)
					} else if strings.Contains(err.Error(), secretSentinel) {
						t.Errorf("start() error leaked private key material: %q", err)
					}
				})
			}
		}
	})
}
