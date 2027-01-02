// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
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
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/config/configtls"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/goleak"
	"go.uber.org/zap"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// waitTestValue receives a single value from ch within timeout, failing the
// test immediately if ch closes without delivering a value or if the timer
// expires.
func waitTestValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, desc string) T {
	t.Helper()
	v, ok, closed := tryWaitTestValue(ch, timeout)
	if closed {
		t.Fatalf("%s channel closed without delivering a value", desc)
	}
	if !ok {
		t.Fatalf("timed out after %v waiting for %s", timeout, desc)
	}
	return v
}

// tryWaitTestValue waits up to timeout for a single value from ch using an
// explicit stopped timer. It distinguishes value receipt (ok=true), a closed
// empty channel (closed=true), and timeout (ok=false, closed=false).
func tryWaitTestValue[T any](ch <-chan T, timeout time.Duration) (v T, ok, closed bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok = <-ch:
		if !ok {
			var zero T
			return zero, false, true
		}
		return v, true, false
	case <-timer.C:
		var zero T
		return zero, false, false
	}
}

// drainTestValue non-fatally waits up to timeout for a background goroutine to
// deliver its result during cleanup, checking closed-empty vs. timeout without
// calling t.Fatal inside t.Cleanup.
func drainTestValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, desc string) {
	t.Helper()
	_, ok, closed := tryWaitTestValue(ch, timeout)
	if closed {
		t.Errorf("%s channel closed without delivering a value", desc)
		return
	}
	if !ok {
		t.Errorf("timed out after %v waiting for %s", timeout, desc)
	}
}

// authTestShutdownWithTimeout invokes fn synchronously with a context bounded
// by exporterTestWaitTimeout. Bounding relies on fn honoring ctx cancellation;
// if shutCtx expires, a nil return is normalized to shutCtx.Err() and a
// non-timeout error wraps shutCtx.Err() so deadline expiration is never masked.
func authTestShutdownWithTimeout(fn func(context.Context) error) error {
	return rootTestShutdownWithTimeout(fn, exporterTestWaitTimeout)
}

func TestAuthTestShutdownWithTimeoutPreservesBothErrors(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("shutdown cleanup failed")

	t.Run("expired_deadline_with_sentinel_error_preserves_both", func(t *testing.T) {
		t.Parallel()

		err := rootTestShutdownWithTimeout(func(ctx context.Context) error {
			<-ctx.Done()
			return sentinel
		}, 15*time.Millisecond)
		if !errors.Is(err, sentinel) {
			t.Fatalf("err = %v, want errors.Is(err, sentinel)", err)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want errors.Is(err, context.DeadlineExceeded)", err)
		}
	})

	t.Run("expired_deadline_with_nil_returns_deadline_exceeded", func(t *testing.T) {
		t.Parallel()

		err := rootTestShutdownWithTimeout(func(ctx context.Context) error {
			<-ctx.Done()
			return nil
		}, 15*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("expired_deadline_already_wrapped_not_double_wrapped", func(t *testing.T) {
		t.Parallel()

		err := rootTestShutdownWithTimeout(func(ctx context.Context) error {
			<-ctx.Done()
			return fmt.Errorf("wrapped: %w", ctx.Err())
		}, 15*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if got, want := err.Error(), "wrapped: context deadline exceeded"; got != want {
			t.Fatalf("err.Error() = %q, want %q", got, want)
		}
	})

	t.Run("fast_return_passes_through_without_deadline_exceeded", func(t *testing.T) {
		t.Parallel()

		if err := rootTestShutdownWithTimeout(func(context.Context) error {
			return nil
		}, time.Second); err != nil {
			t.Fatalf("nil return produced %v, want nil", err)
		}
		err := rootTestShutdownWithTimeout(func(context.Context) error {
			return sentinel
		}, time.Second)
		if !errors.Is(err, sentinel) {
			t.Fatalf("err = %v, want sentinel", err)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, did not expect context.DeadlineExceeded", err)
		}
	})

	t.Run("auth_wrapper_passes_through_before_deadline", func(t *testing.T) {
		t.Parallel()

		var (
			hasDeadline bool
			remaining   time.Duration
		)
		if err := authTestShutdownWithTimeout(func(ctx context.Context) error {
			dl, ok := ctx.Deadline()
			hasDeadline = ok
			if ok {
				remaining = time.Until(dl)
			}
			return nil
		}); err != nil {
			t.Fatalf("nil return produced %v, want nil", err)
		}
		if !hasDeadline {
			t.Fatal("authTestShutdownWithTimeout passed context without deadline")
		}
		minRemaining := exporterTestWaitTimeout / 2
		if remaining <= minRemaining || remaining > exporterTestWaitTimeout {
			t.Fatalf(
				"authTestShutdownWithTimeout remaining deadline = %v, want in (%v, %v]",
				remaining, minRemaining, exporterTestWaitTimeout,
			)
		}
		err := authTestShutdownWithTimeout(func(context.Context) error {
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("err = %v, want sentinel", err)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, did not expect context.DeadlineExceeded", err)
		}
	})
}

// authTestShutdownExporter invokes e.shutdown synchronously with a context
// bounded by exporterTestWaitTimeout (relying on shutdown to honor ctx). When
// requireNoErr is true, any shutdown error is reported via t.Errorf; when
// requireNoErr is false, expected non-timeout errors are ignored while a
// timeout still fails the test via t.Errorf.
func authTestShutdownExporter(
	t *testing.T,
	e interface{ shutdown(context.Context) error },
	requireNoErr bool,
) {
	t.Helper()
	authTestRunBoundedShutdown(t, e.shutdown, requireNoErr)
}

// authTestShutdownExporterStatus invokes e.shutdownStatus synchronously with a
// bounded context using the same timeout-enforcement contract as
// authTestShutdownExporter.
func authTestShutdownExporterStatus(
	t *testing.T,
	e interface {
		shutdownStatus(context.Context, bool) error
	},
	report bool,
	requireNoErr bool,
) {
	t.Helper()
	authTestRunBoundedShutdown(t, func(ctx context.Context) error {
		return e.shutdownStatus(ctx, report)
	}, requireNoErr)
}

// authTestRunBoundedShutdown runs fn synchronously via
// authTestShutdownWithTimeout and reports errors according to requireNoErr.
func authTestRunBoundedShutdown(
	t *testing.T,
	fn func(context.Context) error,
	requireNoErr bool,
) {
	t.Helper()
	err := authTestShutdownWithTimeout(fn)
	if requireNoErr {
		if err != nil {
			t.Errorf("exporter shutdown error = %v", err)
		}
		return
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("exporter shutdown timed out after %v: %v", exporterTestWaitTimeout, err)
	}
}

// authTestUnblockAndDrainFIFOReader wakes a goroutine parked in
// open(fifoPath, O_RDONLY) by briefly retrying an O_RDWR open/close until
// done delivers a value or timeout expires. Checking done first avoids
// unnecessary FIFO opens when the goroutine already finished, and retrying
// handles platforms (such as macOS) where a single immediate open/close can
// miss a reader that parks just after cleanup starts.
func authTestUnblockAndDrainFIFOReader(
	t *testing.T,
	fifoPath string,
	done <-chan error,
	timeout time.Duration,
	desc string,
) {
	t.Helper()
	select {
	case _, ok := <-done:
		if !ok {
			t.Errorf("%s channel closed without delivering a value", desc)
		}
		return
	default:
	}

	openClose := func() {
		f, err := os.OpenFile(fifoPath, os.O_RDWR, 0)
		if err == nil {
			_ = f.Close()
		}
	}

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	openClose()
	for {
		select {
		case _, ok := <-done:
			if !ok {
				t.Errorf("%s channel closed without delivering a value", desc)
			}
			return
		case <-deadline.C:
			select {
			case _, ok := <-done:
				if !ok {
					t.Errorf("%s channel closed without delivering a value", desc)
				}
				return
			default:
			}
			t.Errorf("timed out after %v waiting for %s", timeout, desc)
			return
		case <-ticker.C:
			openClose()
		}
	}
}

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

// makeTestGDCHCredentials builds a structurally and cryptographically valid
// gdch_service_account JSON payload backed by an ephemeral ECDSA P-256 key and
// a readable ca_cert_path in t.TempDir() so cloud.google.com/go/auth validates
// and signs ES256 STS assertions without external files or hardcoded keys.
func makeTestGDCHCredentials(t *testing.T, tokenURI, caCertPath, universeDomain string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ephemeral ECDSA key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshaling PKCS8 key: %v", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	if caCertPath == "" {
		caCertPath = filepath.Join(t.TempDir(), "gdch-ca.pem")
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "gdch-test-ca"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			IsCA:         true,
			KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		}
		certDER, certErr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if certErr != nil {
			t.Fatalf("creating self-signed test CA cert: %v", certErr)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
		if writeErr := os.WriteFile(caCertPath, certPEM, 0o600); writeErr != nil {
			t.Fatalf("writing test CA cert: %v", writeErr)
		}
	}
	if tokenURI == "" {
		tokenURI = "https://identity.gdch.example.invalid/token"
	}
	doc := map[string]string{
		"type":           "gdch_service_account",
		"format_version": "1",
		"project":        "example-gdch-project",
		"private_key_id": "example-gdch-key-id",
		"private_key":    keyPEM,
		"name":           "writer-sa",
		"ca_cert_path":   caCertPath,
		"token_uri":      tokenURI,
	}
	if universeDomain != "" {
		doc["universe_domain"] = universeDomain
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshaling GDCH credentials JSON: %v", err)
	}
	return string(raw), keyPEM
}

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
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	scopes := []string{"https://www.googleapis.com/auth/bigquery.insertdata"}
	for name, contents := range map[string]string{
		"service account":  serviceAccountFile,
		"authorized user":  authorizedUserFile,
		"external account": externalAccountFile,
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
	t.Run("gdch service account with sts_audience", func(t *testing.T) {
		gdchJSON, _ := makeTestGDCHCredentials(t, "", "", "")
		path := writeCredentialsFile(t, gdchJSON)

		opt, data, _, err := credentialsFileOptionAndData(
			context.Background(), path, scopes, "", "https://bigquery.gdch.example.invalid",
		)
		if err != nil {
			t.Fatalf("credentialsFileOptionAndData() error = %v", err)
		}
		if opt == nil || len(data) == 0 {
			t.Fatalf("credentialsFileOptionAndData() returned opt=%v len(data)=%d", opt, len(data))
		}
	})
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
			t.Cleanup(func() { authTestShutdownExporterStatus(t, e, false, false) })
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
	t.Cleanup(func() { authTestShutdownExporterStatus(t, e, false, false) })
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
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	scopes := []string{"https://www.googleapis.com/auth/bigquery.insertdata"}

	for name, contents := range map[string]string{
		"service account":  serviceAccountFile,
		"authorized user":  authorizedUserFile,
		"external account": externalAccountFile,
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

	t.Run("gdch service account uses WithAuthCredentials carrying STSAudience", func(t *testing.T) {
		gdchJSON, _ := makeTestGDCHCredentials(t, "", "", "")
		path := writeCredentialsFile(t, gdchJSON)
		opt, _, _, err := credentialsFileOptionAndData(
			context.Background(), path, scopes, "", "https://bigquery.gdch.example.invalid",
		)
		if err != nil {
			t.Fatalf("credentialsFileOptionAndData() error = %v", err)
		}
		typeName := reflect.TypeOf(opt).String()
		if !strings.Contains(typeName, "withAuthCredentials") || strings.Contains(typeName, "withAuthCredentialsJSON") {
			t.Errorf("GDCH option type = %s, want withAuthCredentials (carrying STSAudience)", typeName)
		}
	})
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
// that shutdown completes promptly and cancels an in-flight token request when
// credentials.file points to an external_account file whose token endpoint
// stalls. Using the real managedwriter client over a local TLS gRPC server
// exercises cloud.google.com/go/auth's Credentials.Token(ctx) on the per-RPC
// stream context that Writer.CloseContext cancels during shutdown.
func TestSignalExporterShutdownWithExternalAccountStalledTokenEndpoint(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	originalAdmin := newDestinationAdmin
	t.Cleanup(func() {
		newDestinationAdmin = originalAdmin
	})

	// A stalling token server: records when a token exchange begins, then
	// blocks until the request context is canceled or the server closes.
	tokenStarted := make(chan struct{})
	tokenCanceled := make(chan struct{})
	releaseStall := make(chan struct{})
	var (
		startOnce  sync.Once
		cancelOnce sync.Once
	)
	stallServer := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// Drain the POST body so Go's HTTP/1.1 server starts its background
		// read loop and cancels r.Context() as soon as the client aborts.
		_, _ = io.Copy(io.Discard, r.Body)
		startOnce.Do(func() { close(tokenStarted) })
		select {
		case <-r.Context().Done():
			cancelOnce.Do(func() { close(tokenCanceled) })
		case <-releaseStall:
		}
	}))
	closeStallServer := sync.OnceFunc(func() {
		close(releaseStall)
		stallServer.CloseClientConnections()
		stallServer.Close()
	})
	t.Cleanup(closeStallServer)

	subjectPath := filepath.Join(t.TempDir(), "subject-token")
	if err := os.WriteFile(subjectPath, []byte("test-subject-token"), 0o600); err != nil {
		t.Fatalf("writing subject token: %v", err)
	}
	extAccountFile := fmt.Sprintf(`{
  "type": "external_account",
  "audience": "//iam.googleapis.com/projects/_/locations/global/workloadIdentityPools/test/providers/test",
  "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
  "token_url": %q,
  "credential_source": {
    "file": %q
  }
}`, stallServer.URL+"/token", subjectPath)
	path := writeCredentialsFile(t, extAccountFile)

	// Start a local TLS BigQuery Storage Write server so managedwriter attaches
	// real per-RPC OAuth2 credentials (gRPC requires transport security for
	// OAuth2 PerRPCCredentials).
	pki := newEndpointTLSPKI(t)
	grpcAddr, _ := startTLSWriteGRPCServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		MinVersion:   tls.VersionTLS12,
	})

	spansSchema := testsupport.MustBigQuerySchema(t, schema.SpansTableSchema())
	newDestinationAdmin = func(
		context.Context, string, string, ...option.ClientOption,
	) (destinationAdmin, error) {
		return &fakeDestinationAdmin{
			datasetMetadata: &bq.DatasetMetadata{},
			tableMetadata:   &bq.TableMetadata{Schema: spansSchema},
		}, nil
	}

	goleakOpts := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)

	cfg := validConfig()
	cfg.Credentials.File = path
	cfg.Endpoint.URL = grpcAddr
	cfg.Endpoint.TLS = configtls.ClientConfig{
		Config: configtls.Config{
			CAFile:                   pki.caFile,
			IncludeSystemCACertsPool: true,
		},
	}
	cfg.Write.ConnectionPoolSize = 1
	cfg.Write.EnableMultiplexing = false

	e, err := newTracesExporter(
		component.TelemetrySettings{
			Logger:        zap.NewNop(),
			MeterProvider: noop.NewMeterProvider(),
		},
		cfg,
	)
	if err != nil {
		t.Fatalf("newTracesExporter error = %v", err)
	}

	startCtx, startCancel := context.WithTimeout(context.Background(), exporterTestWaitTimeout)
	defer startCancel()
	if err := e.start(startCtx, nil); err != nil {
		t.Fatalf("start error = %v", err)
	}

	pushCtx, pushCancel := context.WithCancel(context.Background())
	pushDone := make(chan error, 1)
	shutdownDone := make(chan error, 1)
	var (
		pushReceived     bool
		shutdownStarted  bool
		shutdownReceived bool
	)
	// Registered after server cleanups so LIFO teardown cancels the push,
	// unblocks any stalled token request, shuts down the exporter, and drains
	// both goroutines before gRPC/HTTP servers stop.
	t.Cleanup(func() {
		pushCancel()
		closeStallServer()
		if !shutdownStarted {
			authTestShutdownExporter(t, e, false)
		} else if !shutdownReceived {
			drainTestValue(t, shutdownDone, exporterTestWaitTimeout, "stalled external-account shutdown goroutine")
		}
		if !pushReceived {
			drainTestValue(t, pushDone, exporterTestWaitTimeout, "stalled external-account pushTraceData goroutine")
		}
	})

	go func() {
		pushDone <- e.pushTraceData(pushCtx, newTestTraces(1))
	}()

	// Wait until the real managedwriter RPC triggers an in-flight token
	// exchange against stallServer.
	exporterTestWaitClosed(t, tokenStarted, exporterTestWaitTimeout, "in-flight external_account token request to reach stalling endpoint")

	// Shutdown must cancel the in-flight token request and complete promptly
	// without canceling pushCtx or closing stallServer first.
	shutdownStarted = true
	go func() {
		shutdownDone <- authTestShutdownWithTimeout(e.shutdown)
	}()

	err, ok, closed := tryWaitTestValue(shutdownDone, 3*time.Second)
	if closed {
		shutdownReceived = true
		t.Fatal("shutdown channel closed without delivering a result")
	}
	if !ok {
		t.Fatal("shutdown hung waiting for stalled token refresh; " +
			"cloud.google.com/go/auth Credentials.Token(ctx) should honor stream cancellation")
	}
	shutdownReceived = true
	if err != nil {
		t.Fatalf("shutdown error = %v", err)
	}

	// Verify shutdown itself canceled the stalled token HTTP request before
	// closeStallServer or pushCancel runs.
	exporterTestWaitClosed(t, tokenCanceled, exporterTestWaitTimeout, "stalled token request context cancellation on shutdown")

	pushErr := waitTestValue(t, pushDone, exporterTestWaitTimeout, "in-flight pushTraceData to exit after shutdown")
	pushReceived = true
	pushCancel()
	if pushErr == nil {
		t.Fatal("pushTraceData unexpectedly succeeded against stalled token endpoint")
	}
	if consumererror.IsPermanent(pushErr) {
		t.Fatalf("pushTraceData error after shutdown = %v, want retryable (non-permanent) error", pushErr)
	}

	closeStallServer()
	goleak.VerifyNone(t, goleakOpts...)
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

func TestCredentialsGDCHFileAndJSONParity(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	const testAudience = "https://bigquery.gdch.example.invalid"

	t.Run("valid gdch_service_account loads identically from file and json", func(t *testing.T) {
		gdchJSON, _ := makeTestGDCHCredentials(t, "", "", "")
		for _, source := range []string{"file", "json"} {
			t.Run(source, func(t *testing.T) {
				cfg := validConfig()
				cfg.Credentials.STSAudience = testAudience
				if source == "file" {
					cfg.Credentials.File = writeCredentialsFile(t, gdchJSON)
				} else {
					cfg.Credentials.JSON = configopaque.String(gdchJSON)
				}
				if err := cfg.Validate(); err != nil {
					t.Fatalf("Config.Validate() error = %v", err)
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
					if findAuthCredentialsOption(opts) == nil {
						t.Errorf("%sClientOptions() missing withAuthCredentials option", item.name)
					}
					if got, ok := findUniverseDomainOption(opts); ok {
						t.Errorf("%sClientOptions() unexpectedly set universe domain %q", item.name, got)
					}
				}
			})
		}
	})

	t.Run("valid SEC1 EC P-256 gdch_service_account loads from file and json", func(t *testing.T) {
		sec1Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generating ECDSA P-256 key: %v", err)
		}
		sec1DER, err := x509.MarshalECPrivateKey(sec1Key)
		if err != nil {
			t.Fatalf("marshaling SEC1 EC private key: %v", err)
		}
		sec1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER}))

		baseJSON, _ := makeTestGDCHCredentials(t, "", "", "")
		var doc map[string]string
		if err := json.Unmarshal([]byte(baseJSON), &doc); err != nil {
			t.Fatal(err)
		}
		doc["private_key"] = sec1PEM
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}

		for _, source := range []string{"file", "json"} {
			t.Run(source, func(t *testing.T) {
				cfg := validConfig()
				cfg.Credentials.STSAudience = testAudience
				if source == "file" {
					cfg.Credentials.File = writeCredentialsFile(t, string(raw))
				} else {
					cfg.Credentials.JSON = configopaque.String(raw)
				}
				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				opts, err := e.writerClientOptions(context.Background())
				if err != nil {
					t.Fatalf("writerClientOptions() error = %v", err)
				}
				if findAuthCredentialsOption(opts) == nil {
					t.Fatal("writerClientOptions() missing withAuthCredentials option")
				}
			})
		}
	})

	t.Run("missing credentials.sts_audience fails fast at Config.Validate, load, and startup without leaking key", func(t *testing.T) {
		gdchJSON, keyPEM := makeTestGDCHCredentials(t, "", "", "")
		for _, source := range []string{"file", "json"} {
			t.Run(source, func(t *testing.T) {
				cfg := validConfig()
				if source == "file" {
					cfg.Credentials.File = writeCredentialsFile(t, gdchJSON)
				} else {
					cfg.Credentials.JSON = configopaque.String(gdchJSON)
				}
				valErr := cfg.Validate()
				if valErr == nil || !strings.Contains(valErr.Error(), "credentials.sts_audience") {
					t.Fatalf("Config.Validate() error = %v, want error mentioning credentials.sts_audience", valErr)
				}
				if strings.Contains(valErr.Error(), keyPEM) || (cfg.Credentials.File != "" && strings.Contains(valErr.Error(), cfg.Credentials.File)) {
					t.Errorf("Config.Validate() error leaked private key PEM or file path")
				}
				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				_, err := e.writerClientOptions(context.Background())
				if err == nil || !strings.Contains(err.Error(), "credentials.sts_audience") {
					t.Fatalf("writerClientOptions() error = %v, want actionable error mentioning credentials.sts_audience", err)
				}
				if strings.Contains(err.Error(), keyPEM) {
					t.Errorf("error leaked private key PEM")
				}
				if startErr := e.start(context.Background(), nil); startErr == nil || !strings.Contains(startErr.Error(), "credentials.sts_audience") {
					t.Fatalf("start() error = %v, want actionable error mentioning credentials.sts_audience", startErr)
				}
			})
		}
	})

	t.Run("malformed gdch_service_account fields fail fast at load time", func(t *testing.T) {
		var stsCalls atomic.Int32
		stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			stsCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(stsSrv.Close)

		caCertPath := filepath.Join(t.TempDir(), "gdch-ca.pem")
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stsSrv.Certificate().Raw})
		if err := os.WriteFile(caCertPath, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		emptyCAPath := filepath.Join(t.TempDir(), "empty-ca.pem")
		if err := os.WriteFile(emptyCAPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		const nonCertSentinel = "sentinel-non-cert-ca-file-content-must-not-leak"
		nonCertCAPath := filepath.Join(t.TempDir(), "non-cert-ca.pem")
		if err := os.WriteFile(nonCertCAPath, []byte(nonCertSentinel), 0o600); err != nil {
			t.Fatal(err)
		}

		p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("generating ECDSA P-384 key: %v", err)
		}
		p384PKCS8DER, err := x509.MarshalPKCS8PrivateKey(p384Key)
		if err != nil {
			t.Fatalf("marshaling PKCS8 P-384 key: %v", err)
		}
		p384PKCS8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384PKCS8DER}))
		p384SEC1DER, err := x509.MarshalECPrivateKey(p384Key)
		if err != nil {
			t.Fatalf("marshaling SEC1 P-384 key: %v", err)
		}
		p384SEC1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: p384SEC1DER}))

		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generating RSA key: %v", err)
		}
		rsaPKCS8DER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
		if err != nil {
			t.Fatalf("marshaling PKCS8 RSA key: %v", err)
		}
		rsaPKCS8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaPKCS8DER}))
		rsaPKCS1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))

		_, edKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generating Ed25519 key: %v", err)
		}
		edPKCS8DER, err := x509.MarshalPKCS8PrivateKey(edKey)
		if err != nil {
			t.Fatalf("marshaling PKCS8 Ed25519 key: %v", err)
		}
		edPKCS8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edPKCS8DER}))

		validJSON, _ := makeTestGDCHCredentials(t, stsSrv.URL+"/token", caCertPath, "")
		var base map[string]string
		if err := json.Unmarshal([]byte(validJSON), &base); err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name        string
			mutate      func(map[string]string)
			wantErr     string
			secretProbe string
		}{
			{
				name:    "unsupported format_version",
				mutate:  func(m map[string]string) { m["format_version"] = "2" },
				wantErr: "format",
			},
			{
				name:        "invalid private_key",
				mutate:      func(m map[string]string) { m["private_key"] = "not-a-valid-pem-key" },
				wantErr:     "key",
				secretProbe: "not-a-valid-pem-key",
			},
			{
				name:        "ecdsa p384 pkcs8 private_key",
				mutate:      func(m map[string]string) { m["private_key"] = p384PKCS8PEM },
				wantErr:     "p-256",
				secretProbe: p384PKCS8PEM,
			},
			{
				name:        "ecdsa p384 sec1 private_key",
				mutate:      func(m map[string]string) { m["private_key"] = p384SEC1PEM },
				wantErr:     "p-256",
				secretProbe: p384SEC1PEM,
			},
			{
				name:        "rsa pkcs8 private_key",
				mutate:      func(m map[string]string) { m["private_key"] = rsaPKCS8PEM },
				wantErr:     "p-256",
				secretProbe: rsaPKCS8PEM,
			},
			{
				name:        "rsa pkcs1 private_key",
				mutate:      func(m map[string]string) { m["private_key"] = rsaPKCS1PEM },
				wantErr:     "p-256",
				secretProbe: rsaPKCS1PEM,
			},
			{
				name:        "ed25519 private_key",
				mutate:      func(m map[string]string) { m["private_key"] = edPKCS8PEM },
				wantErr:     "p-256",
				secretProbe: edPKCS8PEM,
			},
			{
				name:    "missing token_uri",
				mutate:  func(m map[string]string) { m["token_uri"] = "" },
				wantErr: "token_uri",
			},
			{
				name:        "insecure http token_uri",
				mutate:      func(m map[string]string) { m["token_uri"] = "http://identity.gdch.example.invalid/token" },
				wantErr:     "https://",
				secretProbe: "identity.gdch.example.invalid",
			},
			{
				name:    "relative token_uri",
				mutate:  func(m map[string]string) { m["token_uri"] = "/token" },
				wantErr: "https://",
			},
			{
				name:    "unreadable ca_cert_path",
				mutate:  func(m map[string]string) { m["ca_cert_path"] = filepath.Join(t.TempDir(), "missing-ca.pem") },
				wantErr: "certificate",
			},
			{
				name:    "empty ca_cert_path file",
				mutate:  func(m map[string]string) { m["ca_cert_path"] = emptyCAPath },
				wantErr: "certificate",
			},
			{
				name:        "ca_cert_path with no valid pem certificates",
				mutate:      func(m map[string]string) { m["ca_cert_path"] = nonCertCAPath },
				wantErr:     "certificate",
				secretProbe: nonCertSentinel,
			},
		}
		for _, tc := range cases {
			for _, source := range []string{"file", "json"} {
				t.Run(tc.name+"/"+source, func(t *testing.T) {
					stsCalls.Store(0)
					m := make(map[string]string, len(base))
					for k, v := range base {
						m[k] = v
					}
					tc.mutate(m)
					raw, err := json.Marshal(m)
					if err != nil {
						t.Fatal(err)
					}
					cfg := validConfig()
					cfg.Credentials.STSAudience = testAudience
					if source == "file" {
						cfg.Credentials.File = writeCredentialsFile(t, string(raw))
					} else {
						cfg.Credentials.JSON = configopaque.String(raw)
					}
					e := newSignalExporter(
						component.TelemetrySettings{Logger: zap.NewNop()},
						cfg, cfg.Traces.Table, schema.SpansTableSchema(),
					)
					_, err = e.writerClientOptions(context.Background())
					if err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
						t.Fatalf("writerClientOptions() error = %v, want error containing %q", err, tc.wantErr)
					}
					if tc.secretProbe != "" && strings.Contains(err.Error(), tc.secretProbe) {
						t.Errorf("writerClientOptions() error leaked sensitive credential contents")
					}
					if strings.Contains(err.Error(), "BEGIN ") {
						t.Errorf("writerClientOptions() error leaked PEM header: %q", err)
					}
					startErr := e.start(context.Background(), nil)
					if startErr == nil || !strings.Contains(strings.ToLower(startErr.Error()), tc.wantErr) {
						t.Fatalf("start() error = %v, want error containing %q", startErr, tc.wantErr)
					}
					if tc.secretProbe != "" && strings.Contains(startErr.Error(), tc.secretProbe) {
						t.Errorf("start() error leaked sensitive credential contents")
					}
					if strings.Contains(startErr.Error(), "BEGIN ") {
						t.Errorf("start() error leaked PEM header: %q", startErr)
					}
					if got := stsCalls.Load(); got != 0 {
						t.Errorf("STS server received %d calls, want 0", got)
					}
				})
			}
		}
	})

	t.Run("rejects malformed credentials.sts_audience with whitespace or control chars", func(t *testing.T) {
		for _, bad := range []string{
			"   ",
			" https://sts.gdch.example.invalid",
			"https://sts.gdch.example.invalid ",
			"\thttps://sts.gdch.example.invalid",
			"https://sts.gdch.example.invalid\n",
			"https://sts.gdch.example.invalid/foo bar",
			"https://sts.gdch.example.invalid\x00",
			"https://sts.gdch.example.invalid\x7f",
			"\u00a0https://sts.gdch.example.invalid",
			"https://sts.gdch.example.invalid\u00a0",
			"https://sts.gdch.example.invalid/\u00a0foo",
			"https://sts.gdch.example.invalid/\u0085foo",
		} {
			cfg := validConfig()
			cfg.Credentials.STSAudience = bad
			if err := cfg.Validate(); err == nil {
				t.Errorf("Config.Validate() accepted malformed credentials.sts_audience %q", bad)
			}
		}
	})
}

func TestCredentialsEmbeddedUniverseDomainPropagationAndConflict(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	const (
		embeddedUniverse = "apis-tpclp.goog"
		secretSentinel   = "sentinel-private-key-material-must-not-leak"
		testSTSAudience  = "https://bigquery.apis-tpclp.goog"
	)

	gdchWithUniverse, _ := makeTestGDCHCredentials(t, "https://identity.apis-tpclp.goog/token", "", embeddedUniverse)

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
		"gdch_service_account": gdchWithUniverse,
	}

	configureCred := func(t *testing.T, cfg *Config, source, raw string) {
		t.Helper()
		if source == "file" {
			cfg.Credentials.File = writeCredentialsFile(t, raw)
		} else {
			cfg.Credentials.JSON = configopaque.String(raw)
		}
		if strings.Contains(raw, `"gdch_service_account"`) && cfg.Credentials.STSAudience == "" {
			cfg.Credentials.STSAudience = testSTSAudience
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
				t.Cleanup(func() { authTestShutdownExporter(t, e, false) })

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
				name:         "gdch_service_account mixed-case YAML live creds UniverseDomain",
				payload:      credTemplates["gdch_service_account"],
				checkLiveUD:  true,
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
					t.Cleanup(func() { authTestShutdownExporter(t, e, false) })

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
			" apis-tpclp.goog",
			"apis-tpclp.goog ",
			"\tapis-tpclp.goog",
			"apis-tpclp.goog\n",
			"apis-\x00tpclp.goog",
			"apis-\x7ftpclp.goog",
			"\u00a0apis-tpclp.goog",
			"apis-tpclp.goog\u00a0",
			"apis-\u00a0tpclp.goog",
			"apis-\u0085tpclp.goog",
			"apis..tpclp.goog",
			".apis-tpclp.goog",
			"apis-tpclp.goog.",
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

	t.Run("GOOGLE_CLOUD_UNIVERSE_DOMAIN conflicts fail closed and matching succeeds", func(t *testing.T) {
		publicSAWithEmbedded := `{
			"type": "service_account",
			"client_email": "writer@example-project.iam.gserviceaccount.com",
			"private_key_id": "example-key-id",
			"private_key": "` + secretSentinel + `",
			"universe_domain": "googleapis.com"
		}`
		saWithoutEmbedded := `{
			"type": "service_account",
			"client_email": "writer@example-project.iam.gserviceaccount.com",
			"private_key_id": "example-key-id",
			"private_key": "` + secretSentinel + `"
		}`

		conflictCases := []struct {
			name        string
			envUniverse string
			jsonPayload string
		}{
			{
				name:        "sovereign env vs public embedded googleapis.com",
				envUniverse: embeddedUniverse,
				jsonPayload: publicSAWithEmbedded,
			},
			{
				name:        "public env googleapis.com vs sovereign embedded",
				envUniverse: "googleapis.com",
				jsonPayload: credTemplates["service_account"],
			},
		}
		for _, source := range []string{"file", "json"} {
			for _, tc := range conflictCases {
				t.Run("conflict/"+source+"/"+tc.name, func(t *testing.T) {
					t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUniverse)
					cfg := validConfig()
					cfg.Credentials.UniverseDomain = ""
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
							t.Fatalf("%sClientOptions() error = nil, want GOOGLE_CLOUD_UNIVERSE_DOMAIN conflict", item.name)
						}
						if !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") ||
							!strings.Contains(err.Error(), "conflicts with embedded universe_domain") {
							t.Errorf("%sClientOptions() error = %q, want GOOGLE_CLOUD_UNIVERSE_DOMAIN conflict", item.name, err)
						}
						if strings.Contains(err.Error(), secretSentinel) {
							t.Errorf("%sClientOptions() error leaked private key material", item.name)
						}
					}

					if err := e.start(context.Background(), nil); err == nil {
						t.Fatal("start() error = nil, want GOOGLE_CLOUD_UNIVERSE_DOMAIN conflict")
					} else if !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") {
						t.Errorf("start() error = %q, want GOOGLE_CLOUD_UNIVERSE_DOMAIN conflict", err)
					} else if strings.Contains(err.Error(), secretSentinel) {
						t.Errorf("start() error leaked private key material")
					}
				})
			}

			for _, envUD := range []string{embeddedUniverse, strings.ToUpper(embeddedUniverse)} {
				t.Run("matching/"+source+"/"+envUD, func(t *testing.T) {
					t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", envUD)
					cfg := validConfig()
					cfg.Credentials.UniverseDomain = ""
					configureCred(t, cfg, source, credTemplates["service_account"])
					e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

					opts, err := e.writerClientOptions(context.Background())
					if err != nil {
						t.Fatalf("writerClientOptions() error = %v", err)
					}
					got, ok := findUniverseDomainOption(opts)
					if !ok || got != embeddedUniverse {
						t.Errorf("writerClientOptions() universe_domain = (%q, %v), want exact embedded %q", got, ok, embeddedUniverse)
					}
				})
			}

			t.Run("env_preserved_when_key_omits_universe_domain/"+source, func(t *testing.T) {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", embeddedUniverse)
				cfg := validConfig()
				cfg.Credentials.UniverseDomain = ""
				configureCred(t, cfg, source, saWithoutEmbedded)
				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

				opts, err := e.writerClientOptions(context.Background())
				if err != nil {
					t.Fatalf("writerClientOptions() error = %v", err)
				}
				if got, ok := findUniverseDomainOption(opts); ok {
					t.Errorf("writerClientOptions() set explicit universe_domain %q when key omitted it; want unset so GOOGLE_CLOUD_UNIVERSE_DOMAIN stays active", got)
				}
			})

			for _, badEnv := range []string{" apis-tpclp.goog", "apis..tpclp.goog", "evil.example/foo", "apis-\u00a0tpclp.goog"} {
				t.Run("invalid_env/"+source+"/"+badEnv, func(t *testing.T) {
					t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", badEnv)
					cfg := validConfig()
					cfg.Credentials.UniverseDomain = ""
					configureCred(t, cfg, source, credTemplates["service_account"])
					e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
					if _, err := e.writerClientOptions(context.Background()); err == nil {
						t.Fatalf("writerClientOptions() accepted malformed GOOGLE_CLOUD_UNIVERSE_DOMAIN %q", badEnv)
					}
				})
			}

			for _, yamlUD := range []string{"", embeddedUniverse} {
				t.Run("invalid_env_without_embedded/"+source+"/yaml_"+yamlUD, func(t *testing.T) {
					t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "https://evil.example")
					cfg := validConfig()
					cfg.Credentials.UniverseDomain = yamlUD
					configureCred(t, cfg, source, saWithoutEmbedded)
					e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
					_, err := e.writerClientOptions(context.Background())
					if err == nil {
						t.Fatal("writerClientOptions() accepted malformed GOOGLE_CLOUD_UNIVERSE_DOMAIN when key omitted universe_domain")
					}
					if !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") ||
						!strings.Contains(err.Error(), "must be a bare host domain") {
						t.Errorf("writerClientOptions() error = %q, want GOOGLE_CLOUD_UNIVERSE_DOMAIN bare host domain error", err)
					}
					if strings.Contains(err.Error(), secretSentinel) {
						t.Errorf("writerClientOptions() error leaked private key material")
					}
					if startErr := e.start(context.Background(), nil); startErr == nil {
						t.Fatal("start() accepted malformed GOOGLE_CLOUD_UNIVERSE_DOMAIN when key omitted universe_domain")
					} else if !strings.Contains(startErr.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") ||
						!strings.Contains(startErr.Error(), "must be a bare host domain") {
						t.Errorf("start() error = %q, want GOOGLE_CLOUD_UNIVERSE_DOMAIN bare host domain error", startErr)
					}
				})
			}
		}
	})

	t.Run("gdch_service_account omitting universe_domain fails fast at load time with zero STS requests", func(t *testing.T) {
		var stsCalls atomic.Int32
		stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			stsCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(stsSrv.Close)

		caCertPath := filepath.Join(t.TempDir(), "gdch-ca.pem")
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stsSrv.Certificate().Raw})
		if err := os.WriteFile(caCertPath, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		gdchNoUniverse, gdchKeyPEM := makeTestGDCHCredentials(t, stsSrv.URL+"/token", caCertPath, "")

		for _, tc := range []struct {
			name         string
			yamlUniverse string
			envUniverse  string
			wantSubstr   string
		}{
			{
				name:         "yaml_sovereign_universe",
				yamlUniverse: embeddedUniverse,
				wantSubstr:   "credentials.universe_domain",
			},
			{
				name:        "env_sovereign_universe",
				envUniverse: embeddedUniverse,
				wantSubstr:  "GOOGLE_CLOUD_UNIVERSE_DOMAIN",
			},
			{
				name:         "yaml_googleapis_cannot_mask_env_sovereign_universe",
				yamlUniverse: "googleapis.com",
				envUniverse:  embeddedUniverse,
				wantSubstr:   "GOOGLE_CLOUD_UNIVERSE_DOMAIN",
			},
			{
				name:         "yaml_sovereign_conflicts_even_when_env_googleapis",
				yamlUniverse: embeddedUniverse,
				envUniverse:  "googleapis.com",
				wantSubstr:   "credentials.universe_domain",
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

					var adminCalls, writerCalls, offloadCalls atomic.Int32
					newDestinationAdmin = func(context.Context, string, string, ...option.ClientOption) (destinationAdmin, error) {
						adminCalls.Add(1)
						return nil, errors.New("unexpected admin client construction")
					}
					newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
						writerCalls.Add(1)
						return nil, errors.New("unexpected writer client construction")
					}
					newBlobStore = func(context.Context, ...option.ClientOption) (offload.BlobStore, error) {
						offloadCalls.Add(1)
						return nil, errors.New("unexpected offload client construction")
					}

					stsCalls.Store(0)
					t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUniverse)
					cfg := validConfig()
					cfg.Credentials.UniverseDomain = tc.yamlUniverse
					cfg.Credentials.STSAudience = testSTSAudience
					cfg.Offload.Enabled = true
					cfg.Offload.Bucket = "sovereign-offload-bucket"
					configureCred(t, cfg, source, gdchNoUniverse)

					e := newSignalExporter(
						component.TelemetrySettings{Logger: zap.NewNop()},
						cfg, cfg.Traces.Table, schema.SpansTableSchema(),
					)
					for _, item := range []struct {
						name string
						fn   func(context.Context) ([]option.ClientOption, error)
					}{
						{"metadata", e.metadataClientOptions},
						{"writer", e.writerClientOptions},
						{"offload", e.offloadClientOptions},
					} {
						_, optErr := item.fn(context.Background())
						if optErr == nil || !strings.Contains(optErr.Error(), "conflicts with configured universe_domain") ||
							!strings.Contains(optErr.Error(), "omits universe_domain") ||
							!strings.Contains(optErr.Error(), tc.wantSubstr) {
							t.Fatalf("%sClientOptions() error = %v, want GDCH missing-universe_domain conflict mentioning %q",
								item.name, optErr, tc.wantSubstr)
						}
						if strings.Contains(optErr.Error(), `credential universe_domain "googleapis.com"`) {
							t.Errorf("%sClientOptions() error = %q, must report omitted universe_domain rather than claiming key declared googleapis.com", item.name, optErr)
						}
						if strings.Contains(optErr.Error(), gdchKeyPEM) {
							t.Errorf("%sClientOptions() error leaked private key material", item.name)
						}
					}

					err := e.start(context.Background(), nil)
					if err == nil || !strings.Contains(err.Error(), "conflicts with configured universe_domain") ||
						!strings.Contains(err.Error(), "omits universe_domain") ||
						!strings.Contains(err.Error(), tc.wantSubstr) {
						t.Fatalf("start() error = %v, want load-time GDCH missing-universe_domain conflict mentioning %q",
							err, tc.wantSubstr)
					}
					if strings.Contains(err.Error(), `credential universe_domain "googleapis.com"`) {
						t.Errorf("start() error = %q, must report omitted universe_domain rather than claiming key declared googleapis.com", err)
					}
					if strings.Contains(err.Error(), gdchKeyPEM) {
						t.Errorf("start() error leaked private key material")
					}
					if got := stsCalls.Load(); got != 0 {
						t.Errorf("STS server received %d calls, want 0 (must fail fast before live STS exchange)", got)
					}
					if got := adminCalls.Load(); got != 0 {
						t.Errorf("admin client constructor called %d times, want 0", got)
					}
					if got := writerCalls.Load(); got != 0 {
						t.Errorf("writer client constructor called %d times, want 0", got)
					}
					if got := offloadCalls.Load(); got != 0 {
						t.Errorf("offload client constructor called %d times, want 0", got)
					}
				})
			}
		}

		for _, source := range []string{"file", "json"} {
			t.Run("matching_env_only_preserves_unset_with_universe_domain/"+source, func(t *testing.T) {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "googleapis.com")
				cfg := validConfig()
				cfg.Credentials.UniverseDomain = ""
				cfg.Credentials.STSAudience = testSTSAudience
				configureCred(t, cfg, source, gdchNoUniverse)

				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				opts, err := e.writerClientOptions(context.Background())
				if err != nil {
					t.Fatalf("writerClientOptions() error = %v", err)
				}
				if got, ok := findUniverseDomainOption(opts); ok {
					t.Errorf("writerClientOptions() set explicit universe_domain %q when YAML and embedded were unset; want unset", got)
				}
			})

			t.Run("matching_mixed_case_yaml_and_env_uses_canonical_cred_domain/"+source, func(t *testing.T) {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "googleapis.com")
				cfg := validConfig()
				cfg.Credentials.UniverseDomain = "GOOGLEAPIS.COM"
				cfg.Credentials.STSAudience = testSTSAudience
				configureCred(t, cfg, source, gdchNoUniverse)

				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				opts, err := e.writerClientOptions(context.Background())
				if err != nil {
					t.Fatalf("writerClientOptions() error = %v", err)
				}
				got, ok := findUniverseDomainOption(opts)
				if !ok || got != "googleapis.com" {
					t.Errorf("writerClientOptions() universe_domain = (%q, %v), want canonical (\"googleapis.com\", true)", got, ok)
				}
			})

			t.Run("matching_uppercase_env_only_normalizes_and_succeeds_first_request/"+source, func(t *testing.T) {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "GOOGLEAPIS.COM")
				t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

				tokenSTS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"access_token":"gdch-upper-env-tok","token_type":"Bearer","expires_in":3600}`))
				}))
				t.Cleanup(tokenSTS.Close)
				tokenCAPath := filepath.Join(t.TempDir(), "gdch-upper-ca.pem")
				tokenCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tokenSTS.Certificate().Raw})
				if err := os.WriteFile(tokenCAPath, tokenCAPEM, 0o600); err != nil {
					t.Fatal(err)
				}
				gdchLiveDefaultUD, _ := makeTestGDCHCredentials(t, tokenSTS.URL+"/token", tokenCAPath, "")

				var gotAdminAuth atomic.Value
				adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					gotAdminAuth.Store(r.Header.Get("Authorization"))
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"my-gcp-project","datasetId":"otel_telemetry"},"location":"US"}`))
				}))
				t.Cleanup(adminSrv.Close)

				cfg := validConfig()
				cfg.Credentials.UniverseDomain = ""
				cfg.Credentials.STSAudience = testSTSAudience
				cfg.Endpoint.AdminURL = adminSrv.URL
				configureCred(t, cfg, source, gdchLiveDefaultUD)

				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				e.lifetimeCtx, e.lifetimeCancel = context.WithCancel(context.Background())
				t.Cleanup(func() {
					e.lifetimeCancel()
					for i := len(e.authCleanup) - 1; i >= 0; i-- {
						e.authCleanup[i]()
					}
				})

				metaOpts, err := e.metadataClientOptions(context.Background())
				if err != nil {
					t.Fatalf("metadataClientOptions() error = %v", err)
				}
				got, ok := findUniverseDomainOption(metaOpts)
				if !ok || got != "googleapis.com" {
					t.Fatalf("metadataClientOptions() universe_domain = (%q, %v), want canonical (\"googleapis.com\", true)", got, ok)
				}

				admin, err := newDestinationAdmin(context.Background(), cfg.Project, cfg.Dataset, metaOpts...)
				if err != nil {
					t.Fatalf("newDestinationAdmin() error = %v", err)
				}
				t.Cleanup(func() { _ = admin.Close() })

				if _, err := admin.DatasetMetadata(context.Background()); err != nil {
					t.Fatalf("first DatasetMetadata() request failed under GOOGLE_CLOUD_UNIVERSE_DOMAIN=GOOGLEAPIS.COM: %v", err)
				}
				if authHdr, _ := gotAdminAuth.Load().(string); authHdr != "Bearer gdch-upper-env-tok" {
					t.Errorf("Authorization header = %q, want %q", authHdr, "Bearer gdch-upper-env-tok")
				}
			})

			t.Run("non_gdch_uppercase_googleapis_yaml_and_env_normalize_to_canonical/"+source, func(t *testing.T) {
				authorizedUserNoUniverse := `{
					"type": "authorized_user",
					"client_id": "example-client-id",
					"client_secret": "example-client-secret",
					"refresh_token": "example-refresh-token"
				}`
				for _, tc := range []struct {
					name string
					yaml string
					env  string
				}{
					{name: "uppercase_env_only", yaml: "", env: "GOOGLEAPIS.COM"},
					{name: "uppercase_yaml", yaml: "GOOGLEAPIS.COM", env: ""},
				} {
					t.Run(tc.name, func(t *testing.T) {
						t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.env)
						cfg := validConfig()
						cfg.Credentials.UniverseDomain = tc.yaml
						configureCred(t, cfg, source, authorizedUserNoUniverse)

						e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
						opts, err := e.writerClientOptions(context.Background())
						if err != nil {
							t.Fatalf("writerClientOptions() error = %v", err)
						}
						got, ok := findUniverseDomainOption(opts)
						if !ok || got != "googleapis.com" {
							t.Errorf("writerClientOptions() universe_domain = (%q, %v), want canonical (\"googleapis.com\", true)", got, ok)
						}
					})
				}
			})
		}
	})

	t.Run("ambient_adc_and_impersonation_uppercase_googleapis_yaml_and_env_normalize_to_canonical", func(t *testing.T) {
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		tokenSTS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"gdch-ambient-src-tok","token_type":"Bearer","expires_in":3600}`))
		}))
		t.Cleanup(tokenSTS.Close)

		tokenCAPath := filepath.Join(t.TempDir(), "gdch-ambient-ca.pem")
		tokenCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tokenSTS.Certificate().Raw})
		if err := os.WriteFile(tokenCAPath, tokenCAPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		gdchADCJSON, _ := makeTestGDCHCredentials(t, tokenSTS.URL+"/token", tokenCAPath, "")
		adcPath := writeCredentialsFile(t, gdchADCJSON)

		var gotAdminAuth atomic.Value
		adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAdminAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"my-gcp-project","datasetId":"otel_telemetry"},"location":"US"}`))
		}))
		t.Cleanup(adminSrv.Close)

		iamKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		const iamHost = "iamcredentials.googleapis.com"
		iamTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(11),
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
		iamPool.AddCert(tokenSTS.Certificate())

		var gotIAMAuth atomic.Value
		iamSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotIAMAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"impersonated-canonical-tok","expireTime":%q}`, exp)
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
			return baseDialer.DialContext(ctx, network, addr)
		}
		http.DefaultTransport = clonedTransport
		t.Cleanup(func() {
			clonedTransport.CloseIdleConnections()
			http.DefaultTransport = origDefaultTransport
		})

		for _, tc := range []struct {
			name        string
			yamlUD      string
			envUD       string
			impersonate string
			wantToken   string
		}{
			{
				name:      "ambient_adc_uppercase_env",
				yamlUD:    "",
				envUD:     "GOOGLEAPIS.COM",
				wantToken: "Bearer gdch-ambient-src-tok",
			},
			{
				name:      "ambient_adc_uppercase_yaml",
				yamlUD:    "GOOGLEAPIS.COM",
				envUD:     "",
				wantToken: "Bearer gdch-ambient-src-tok",
			},
			{
				name:        "impersonation_uppercase_env",
				yamlUD:      "",
				envUD:       "GOOGLEAPIS.COM",
				impersonate: "target-sa@my-gcp-project.iam.gserviceaccount.com",
				wantToken:   "Bearer impersonated-canonical-tok",
			},
			{
				name:        "impersonation_uppercase_yaml",
				yamlUD:      "GOOGLEAPIS.COM",
				envUD:       "",
				impersonate: "target-sa@my-gcp-project.iam.gserviceaccount.com",
				wantToken:   "Bearer impersonated-canonical-tok",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
				gotAdminAuth.Store("")
				gotIAMAuth.Store("")

				cfg := validConfig()
				cfg.Credentials.UniverseDomain = tc.yamlUD
				cfg.Credentials.STSAudience = testSTSAudience
				cfg.Credentials.ImpersonateServiceAccount = tc.impersonate
				cfg.Endpoint.AdminURL = adminSrv.URL

				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				e.lifetimeCtx, e.lifetimeCancel = context.WithCancel(context.Background())
				t.Cleanup(func() {
					e.lifetimeCancel()
					for i := len(e.authCleanup) - 1; i >= 0; i-- {
						e.authCleanup[i]()
					}
				})

				writerOpts, err := e.writerClientOptions(context.Background())
				if err != nil {
					t.Fatalf("writerClientOptions() error = %v", err)
				}
				if got, ok := findUniverseDomainOption(writerOpts); !ok || got != "googleapis.com" {
					t.Fatalf("writerClientOptions() universe_domain = (%q, %v), want (\"googleapis.com\", true)", got, ok)
				}

				metaOpts, err := e.metadataClientOptions(context.Background())
				if err != nil {
					t.Fatalf("metadataClientOptions() error = %v", err)
				}
				if got, ok := findUniverseDomainOption(metaOpts); !ok || got != "googleapis.com" {
					t.Fatalf("metadataClientOptions() universe_domain = (%q, %v), want (\"googleapis.com\", true)", got, ok)
				}

				admin, err := newDestinationAdmin(context.Background(), cfg.Project, cfg.Dataset, metaOpts...)
				if err != nil {
					t.Fatalf("newDestinationAdmin() error = %v", err)
				}
				t.Cleanup(func() { _ = admin.Close() })

				if _, err := admin.DatasetMetadata(context.Background()); err != nil {
					t.Fatalf("DatasetMetadata() failed under yaml=%q env=%q: %v", tc.yamlUD, tc.envUD, err)
				}
				if authHdr, _ := gotAdminAuth.Load().(string); authHdr != tc.wantToken {
					t.Errorf("BigQuery Authorization = %q, want %q", authHdr, tc.wantToken)
				}
				if tc.impersonate != "" {
					if iamHdr, _ := gotIAMAuth.Load().(string); iamHdr != "Bearer gdch-ambient-src-tok" {
						t.Errorf("IAM Authorization = %q, want %q", iamHdr, "Bearer gdch-ambient-src-tok")
					}
				}
			})
		}
	})

	t.Run("matching YAML and embedded universe_domain still fails closed when GOOGLE_CLOUD_UNIVERSE_DOMAIN differs", func(t *testing.T) {
		var stsCalls atomic.Int32
		stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			stsCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(stsSrv.Close)

		caCertPath := filepath.Join(t.TempDir(), "gdch-ca.pem")
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stsSrv.Certificate().Raw})
		if err := os.WriteFile(caCertPath, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		gdchLiveWithUniverse, gdchKeyPEM := makeTestGDCHCredentials(t, stsSrv.URL+"/token", caCertPath, embeddedUniverse)

		for _, credCase := range []struct {
			name    string
			payload string
			secret  string
		}{
			{
				name:    "service_account",
				payload: credTemplates["service_account"],
				secret:  secretSentinel,
			},
			{
				name:    "gdch_service_account",
				payload: gdchLiveWithUniverse,
				secret:  gdchKeyPEM,
			},
		} {
			for _, source := range []string{"file", "json"} {
				for _, envUD := range []string{"other-universe.goog", "googleapis.com"} {
					t.Run(credCase.name+"/"+source+"/"+envUD, func(t *testing.T) {
						stsCalls.Store(0)
						t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", envUD)
						cfg := validConfig()
						cfg.Credentials.UniverseDomain = embeddedUniverse
						configureCred(t, cfg, source, credCase.payload)
						e := newSignalExporter(
							component.TelemetrySettings{Logger: zap.NewNop()},
							cfg, cfg.Traces.Table, schema.SpansTableSchema(),
						)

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
								t.Fatalf("%sClientOptions() error = nil, want GOOGLE_CLOUD_UNIVERSE_DOMAIN conflict", item.name)
							}
							if !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") ||
								!strings.Contains(err.Error(), "conflicts with embedded universe_domain") {
								t.Errorf("%sClientOptions() error = %q, want GOOGLE_CLOUD_UNIVERSE_DOMAIN conflict", item.name, err)
							}
							if strings.Contains(err.Error(), credCase.secret) {
								t.Errorf("%sClientOptions() error leaked private key material", item.name)
							}
						}

						err := e.start(context.Background(), nil)
						if err == nil {
							t.Fatal("start() error = nil, want GOOGLE_CLOUD_UNIVERSE_DOMAIN conflict")
						}
						if !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") ||
							!strings.Contains(err.Error(), "conflicts with embedded universe_domain") {
							t.Errorf("start() error = %q, want GOOGLE_CLOUD_UNIVERSE_DOMAIN conflict", err)
						}
						if strings.Contains(err.Error(), credCase.secret) {
							t.Errorf("start() error leaked private key material")
						}
						if got := stsCalls.Load(); got != 0 {
							t.Errorf("STS server received %d calls, want 0 (must fail fast before live STS exchange)", got)
						}
					})
				}

				t.Run("invalid_env_even_when_yaml_matches/"+credCase.name+"/"+source, func(t *testing.T) {
					stsCalls.Store(0)
					t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "https://evil.example")
					cfg := validConfig()
					cfg.Credentials.UniverseDomain = embeddedUniverse
					configureCred(t, cfg, source, credCase.payload)
					e := newSignalExporter(
						component.TelemetrySettings{Logger: zap.NewNop()},
						cfg, cfg.Traces.Table, schema.SpansTableSchema(),
					)
					_, err := e.writerClientOptions(context.Background())
					if err == nil {
						t.Fatal("writerClientOptions() accepted malformed GOOGLE_CLOUD_UNIVERSE_DOMAIN when YAML matched embedded")
					}
					if !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") ||
						!strings.Contains(err.Error(), "must be a bare host domain") {
						t.Errorf("writerClientOptions() error = %q, want GOOGLE_CLOUD_UNIVERSE_DOMAIN bare host domain error", err)
					}
					if strings.Contains(err.Error(), credCase.secret) {
						t.Errorf("writerClientOptions() error leaked private key material")
					}
					err = e.start(context.Background(), nil)
					if err == nil {
						t.Fatal("start() accepted malformed GOOGLE_CLOUD_UNIVERSE_DOMAIN when YAML matched embedded")
					}
					if !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") ||
						!strings.Contains(err.Error(), "must be a bare host domain") {
						t.Errorf("start() error = %q, want GOOGLE_CLOUD_UNIVERSE_DOMAIN bare host domain error", err)
					}
					if strings.Contains(err.Error(), credCase.secret) {
						t.Errorf("start() error leaked private key material")
					}
					if got := stsCalls.Load(); got != 0 {
						t.Errorf("STS server received %d calls, want 0", got)
					}
				})

				t.Run("matching_env_and_yaml_succeeds/"+credCase.name+"/"+source, func(t *testing.T) {
					t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", strings.ToUpper(embeddedUniverse))
					cfg := validConfig()
					cfg.Credentials.UniverseDomain = embeddedUniverse
					configureCred(t, cfg, source, credCase.payload)
					e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

					opts, err := e.writerClientOptions(context.Background())
					if err != nil {
						t.Fatalf("writerClientOptions() error = %v", err)
					}
					got, ok := findUniverseDomainOption(opts)
					if !ok || got != embeddedUniverse {
						t.Errorf("writerClientOptions() universe_domain = (%q, %v), want exact embedded %q", got, ok, embeddedUniverse)
					}
				})
			}
		}
	})
}

// TestCredentialsGDCHEndToEndStartupAndOffload exercises the full, unmocked
// startup and GCS offload path for gdch_service_account credentials:
//   - REAL newDestinationAdmin (against a local BigQuery REST v2 server)
//   - REAL managedwriter.NewClient
//   - REAL offload.NewGCSBlobStore (with sovereign universe_domain routing)
//   - REAL GDCH STS ES256 token exchange against a local TLS mock STS endpoint
//     trusted via ca_cert_path.
func TestCredentialsGDCHEndToEndStartupAndOffload(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	const (
		embeddedUniverse = "apis-tpclp.goog"
		stsAudience      = "https://bigquery.apis-tpclp.goog"
		issuedToken      = "gdch-test-access-token"
		bucketName       = "sovereign-offload-bucket"
	)

	// 1. Mock GDCH STS TLS server; write its certificate to ca_cert_path.
	var (
		stsCalls    atomic.Int32
		stsMu       sync.Mutex
		gotSTSBody  map[string]string
		gotSTSToken string
	)
	stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/token" {
			http.NotFound(w, r)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		stsCalls.Add(1)
		stsMu.Lock()
		gotSTSBody = body
		gotSTSToken = body["subject_token"]
		stsMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, issuedToken)
	}))
	t.Cleanup(stsSrv.Close)

	caCertPath := filepath.Join(t.TempDir(), "sts-ca.pem")
	stsCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stsSrv.Certificate().Raw})
	if err := os.WriteFile(caCertPath, stsCertPEM, 0o600); err != nil {
		t.Fatalf("writing STS CA cert: %v", err)
	}
	gdchJSON, _ := makeTestGDCHCredentials(t, stsSrv.URL+"/token", caCertPath, embeddedUniverse)

	// 2. Local BigQuery REST v2 admin server serving valid dataset + v1.0.0 spans table.
	rawFields, err := testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()).ToJSONFields()
	if err != nil {
		t.Fatalf("encoding spans schema fields: %v", err)
	}
	tablePayload, err := json.Marshal(map[string]any{
		"tableReference": map[string]string{
			"projectId": "my-project",
			"datasetId": "otel",
			"tableId":   "otel_spans",
		},
		"schema": map[string]any{
			"fields": json.RawMessage(rawFields),
		},
		"labels": schema.ContractLabels(schema.ContractV1),
	})
	if err != nil {
		t.Fatalf("marshaling table payload: %v", err)
	}

	var (
		adminMu       sync.Mutex
		adminAuthHdrs []string
	)
	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adminMu.Lock()
		adminAuthHdrs = append(adminAuthHdrs, r.Header.Get("Authorization"))
		adminMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch strings.TrimPrefix(r.URL.Path, "/bigquery/v2") {
		case "/projects/my-project/datasets/otel":
			_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`))
		case "/projects/my-project/datasets/otel/tables/otel_spans":
			_, _ = w.Write(tablePayload)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(adminSrv.Close)

	// 3. Local TLS server with a cert valid for storage.<embeddedUniverse> to
	// verify unmocked offload.NewGCSBlobStore routes to the sovereign host.
	gcsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating GCS TLS key: %v", err)
	}
	gcsHost := "storage." + embeddedUniverse
	gcsCertTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: gcsHost},
		DNSNames:     []string{gcsHost},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
	}
	gcsCertDER, err := x509.CreateCertificate(rand.Reader, gcsCertTmpl, gcsCertTmpl, &gcsKey.PublicKey, gcsKey)
	if err != nil {
		t.Fatalf("creating GCS TLS cert: %v", err)
	}
	gcsTLSCert := tls.Certificate{
		Certificate: [][]byte{gcsCertDER},
		PrivateKey:  gcsKey,
	}
	gcsCert, err := x509.ParseCertificate(gcsCertDER)
	if err != nil {
		t.Fatalf("parsing GCS TLS cert: %v", err)
	}
	gcsPool := x509.NewCertPool()
	gcsPool.AddCert(gcsCert)

	var (
		gcsMu      sync.Mutex
		gcsGotHost string
		gcsGotPath string
		gcsGotAuth string
	)
	gcsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gcsMu.Lock()
		gcsGotHost = r.Host
		gcsGotPath = r.URL.Path
		gcsGotAuth = r.Header.Get("Authorization")
		gcsMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"generation":"42"}`))
	}))
	gcsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{gcsTLSCert}}
	gcsSrv.StartTLS()
	t.Cleanup(gcsSrv.Close)

	// Redirect only storage.<embeddedUniverse>:443 to the local TLS GCS server
	// while keeping DialContext plain TCP so gdch.go's ca_cert_path TLS config
	// remains active for the STS server. Fail closed on storage.googleapis.com.
	origDefaultTransport := http.DefaultTransport
	clonedTransport := origDefaultTransport.(*http.Transport).Clone()
	// Bypass any HTTPS proxy env var so storage.<embeddedUniverse>:443 always hits DialContext.
	clonedTransport.Proxy = nil
	clonedTransport.TLSClientConfig = &tls.Config{RootCAs: gcsPool}
	var (
		dialMu    sync.Mutex
		dialAddrs []string
	)
	baseDialer := &net.Dialer{Timeout: 5 * time.Second}
	clonedTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialMu.Lock()
		dialAddrs = append(dialAddrs, addr)
		dialMu.Unlock()
		if addr == gcsHost+":443" {
			return baseDialer.DialContext(ctx, network, gcsSrv.Listener.Addr().String())
		}
		if strings.HasPrefix(addr, "storage.googleapis.com:") {
			return nil, fmt.Errorf("unexpected dial to public GCS host %s", addr)
		}
		return baseDialer.DialContext(ctx, network, addr)
	}
	http.DefaultTransport = clonedTransport
	t.Cleanup(func() {
		clonedTransport.CloseIdleConnections()
		http.DefaultTransport = origDefaultTransport
	})

	for _, source := range []string{"file", "json"} {
		t.Run(source, func(t *testing.T) {
			stsCalls.Store(0)
			adminMu.Lock()
			adminAuthHdrs = nil
			adminMu.Unlock()
			gcsMu.Lock()
			gcsGotHost, gcsGotPath, gcsGotAuth = "", "", ""
			gcsMu.Unlock()
			dialMu.Lock()
			dialAddrs = nil
			dialMu.Unlock()

			cfg := validConfig()
			cfg.Credentials.STSAudience = stsAudience
			cfg.Credentials.UniverseDomain = "" // Must propagate from embedded JSON!
			if source == "file" {
				cfg.Credentials.File = writeCredentialsFile(t, gdchJSON)
			} else {
				cfg.Credentials.JSON = configopaque.String(gdchJSON)
			}
			cfg.Endpoint.URL = "127.0.0.1:1"
			cfg.Endpoint.AdminURL = adminSrv.URL
			cfg.Offload.Enabled = true
			cfg.Offload.Bucket = bucketName

			if err := cfg.Validate(); err != nil {
				t.Fatalf("Config.Validate() error = %v", err)
			}

			e := newSignalExporter(
				component.TelemetrySettings{Logger: zap.NewNop()},
				cfg, cfg.Traces.Table, schema.SpansTableSchema(),
			)
			if err := e.start(context.Background(), nil); err != nil {
				t.Fatalf("unmocked start() with gdch_service_account failed: %v", err)
			}
			t.Cleanup(func() {
				authTestShutdownExporter(t, e, true)
			})

			if stsCalls.Load() == 0 {
				t.Fatal("expected live GDCH STS token exchange during startup, got 0 calls")
			}
			stsMu.Lock()
			if gotSTSBody["audience"] != stsAudience {
				t.Errorf("STS audience = %q, want %q", gotSTSBody["audience"], stsAudience)
			}
			if gotSTSBody["grant_type"] != "urn:ietf:params:oauth:token-type:token-exchange" {
				t.Errorf("STS grant_type = %q", gotSTSBody["grant_type"])
			}
			if len(strings.Split(gotSTSToken, ".")) != 3 {
				t.Errorf("STS subject_token = %q, want 3-part ES256 JWT", gotSTSToken)
			}
			stsMu.Unlock()

			adminMu.Lock()
			gotAdminHdrs := slices.Clone(adminAuthHdrs)
			adminMu.Unlock()
			if len(gotAdminHdrs) < 2 {
				t.Fatalf("admin calls = %d, want at least 2 (dataset + table)", len(gotAdminHdrs))
			}
			for i, hdr := range gotAdminHdrs {
				if hdr != "Bearer "+issuedToken {
					t.Errorf("admin call[%d] Authorization = %q, want %q", i, hdr, "Bearer "+issuedToken)
				}
			}

			// Exercise the REAL offload store built during e.start().
			if e.offloader == nil || e.offloader.Store() == nil {
				t.Fatal("e.offloader.Store() is nil after start() with offload.enabled=true")
			}
			gen, err := e.offloader.Store().WriteObject(
				context.Background(), bucketName, "spans/sovereign-obj",
				"application/octet-stream", []byte("sovereign-payload"),
			)
			if err != nil {
				t.Fatalf("unmocked offload WriteObject() failed: %v", err)
			}
			if gen != "42" {
				t.Errorf("offload WriteObject() generation = %q, want 42", gen)
			}
			gcsMu.Lock()
			if gcsGotHost != gcsHost {
				t.Errorf("offload request Host = %q, want %q", gcsGotHost, gcsHost)
			}
			if gcsGotPath != "/upload/storage/v1/b/"+bucketName+"/o" {
				t.Errorf("offload request Path = %q, want /upload/storage/v1/b/%s/o", gcsGotPath, bucketName)
			}
			if gcsGotAuth != "Bearer "+issuedToken {
				t.Errorf("offload request Authorization = %q, want %q", gcsGotAuth, "Bearer "+issuedToken)
			}
			gcsMu.Unlock()

			dialMu.Lock()
			if !slices.Contains(dialAddrs, gcsHost+":443") {
				t.Errorf("dialAddrs = %v, want sovereign GCS dial %s:443", dialAddrs, gcsHost)
			}
			for _, addr := range dialAddrs {
				if strings.HasPrefix(addr, "storage.googleapis.com:") {
					t.Errorf("sovereign offload leaked traffic to public %s", addr)
				}
			}
			dialMu.Unlock()
		})
	}
}

func TestCredentialsGDCHCACertAndFileBounds(t *testing.T) {
	t.Run("ca_cert_path_fifo_does_not_block", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX FIFOs are unsupported on Windows")
		}
		mkfifo, err := exec.LookPath("mkfifo")
		if err != nil {
			t.Skipf("mkfifo unavailable: %v", err)
		}
		fifoPath := filepath.Join(t.TempDir(), "fifo-ca.pem")
		if err := exec.Command(mkfifo, fifoPath).Run(); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- validateGDCHCACertPath(fifoPath) }()
		received := false
		t.Cleanup(func() {
			if received {
				return
			}
			authTestUnblockAndDrainFIFOReader(t, fifoPath, done, exporterTestWaitTimeout, "validateGDCHCACertPath(FIFO) goroutine")
		})
		err, ok, closed := tryWaitTestValue(done, 3*time.Second)
		if closed {
			received = true
			t.Fatal("validateGDCHCACertPath(FIFO) channel closed without delivering a result")
		}
		if !ok {
			t.Fatal("validateGDCHCACertPath blocked on a FIFO ca_cert_path")
		}
		received = true
		if err == nil {
			t.Fatal("validateGDCHCACertPath(FIFO) = nil, want error")
		}
	})

	t.Run("ca_cert_path_oversized_valid_pem_rejected", func(t *testing.T) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "test-ca"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			IsCA:         true,
			KeyUsage:     x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatalf("x509.CreateCertificate: %v", err)
		}
		// Valid PEM certificate followed by >1 MiB of non-PEM trailer that an unbounded reader would accept.
		data := append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			bytes.Repeat([]byte("#"), maxCredentialsFileBytes)...,
		)
		bigCAPath := filepath.Join(t.TempDir(), "oversized-valid-ca.pem")
		if err := os.WriteFile(bigCAPath, data, 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}
		err = validateGDCHCACertPath(bigCAPath)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("validateGDCHCACertPath(oversized valid PEM) = %v, want size error", err)
		}
	})

	t.Run("startup_credentials_file_fifo_and_oversized_valid_json_rejected", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		bigCredData := append([]byte(authorizedUserFile), bytes.Repeat([]byte(" "), maxCredentialsFileBytes)...)
		bigCredPath := filepath.Join(t.TempDir(), "oversized-valid-creds.json")
		if err := os.WriteFile(bigCredPath, bigCredData, 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}
		_, err := credentialsFileOption(context.Background(), bigCredPath, nil)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("credentialsFileOption(oversized valid JSON) = %v, want size error", err)
		}

		t.Run("fifo_does_not_block", func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("POSIX FIFOs are unsupported on Windows")
			}
			mkfifo, lookErr := exec.LookPath("mkfifo")
			if lookErr != nil {
				t.Skipf("mkfifo unavailable: %v", lookErr)
			}
			fifoCredPath := filepath.Join(t.TempDir(), "fifo-creds.json")
			if err := exec.Command(mkfifo, fifoCredPath).Run(); err != nil {
				t.Fatalf("mkfifo: %v", err)
			}
			done := make(chan error, 1)
			go func() {
				_, cErr := credentialsFileOption(context.Background(), fifoCredPath, nil)
				done <- cErr
			}()
			received := false
			t.Cleanup(func() {
				if received {
					return
				}
				authTestUnblockAndDrainFIFOReader(t, fifoCredPath, done, exporterTestWaitTimeout, "credentialsFileOption(FIFO) goroutine")
			})
			cErr, ok, closed := tryWaitTestValue(done, 3*time.Second)
			if closed {
				received = true
				t.Fatal("credentialsFileOption(FIFO) channel closed without delivering a result")
			}
			if !ok {
				t.Fatal("credentialsFileOption blocked on a FIFO credentials.file")
			}
			received = true
			if cErr == nil || !strings.Contains(cErr.Error(), "not a regular file") {
				t.Fatalf("credentialsFileOption(FIFO) = %v, want non-regular file error", cErr)
			}
		})
	})
}

// TestCredentialsGDCHAmbientKeysUseStartupPolicy covers gdch_service_account
// keys that the running exporter only discovers when it first loads
// credentials: application default credentials (whatever the file name), the
// source of credentials.impersonate_service_account, and the source nested in
// an impersonated_service_account file. The checks applied to an explicit key
// must run before any token exchange, and a matching configuration must still
// authenticate.
func TestCredentialsGDCHAmbientKeysUseStartupPolicy(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	const (
		sovereign    = "apis-tpclp.goog"
		stsAudience  = "https://bigquery.apis-tpclp.goog"
		issuedToken  = "gdch-ambient-policy-token"
		targetSA     = "target-sa@my-gcp-project.iam.gserviceaccount.com"
		tokenPayload = `{"access_token":"` + issuedToken + `","token_type":"Bearer","expires_in":3600}`
	)

	var stsCalls atomic.Int32
	stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		stsCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(tokenPayload))
	}))
	t.Cleanup(stsSrv.Close)
	caCertPath := filepath.Join(t.TempDir(), "gdch-ambient-ca.pem")
	if err := os.WriteFile(caCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stsSrv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	// A plain-HTTP token endpoint must never receive the signed assertion.
	var plainCalls atomic.Int32
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		plainCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(tokenPayload))
	}))
	t.Cleanup(plainSrv.Close)

	var (
		adminCalls atomic.Int32
		adminAuth  atomic.Value
	)
	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adminCalls.Add(1)
		adminAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"my-gcp-project","datasetId":"otel_telemetry"},"location":"US"}`))
	}))
	t.Cleanup(adminSrv.Close)

	// Keep the test hermetic: impersonation requests to IAM fail immediately
	// instead of leaving the machine.
	origDefaultTransport := http.DefaultTransport
	loopbackOnly := origDefaultTransport.(*http.Transport).Clone()
	loopbackOnly.Proxy = nil
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	loopbackOnly.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("test blocks non-loopback dial to %s", addr)
		}
		return dialer.DialContext(ctx, network, addr)
	}
	http.DefaultTransport = loopbackOnly
	t.Cleanup(func() {
		loopbackOnly.CloseIdleConnections()
		http.DefaultTransport = origDefaultTransport
	})

	// writeKey stores a credential under a name without a .json suffix.
	writeKey := func(t *testing.T, contents string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "application_default_credentials")
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	impersonatedWithSource := func(source string) string {
		return `{"type":"impersonated_service_account",` +
			`"service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/` + targetSA + `:generateAccessToken",` +
			`"source_credentials":` + source + `}`
	}
	// fetchDataset starts the exporter's credential lifecycle and issues one
	// authenticated BigQuery metadata request.
	fetchDataset := func(t *testing.T, cfg *Config) error {
		t.Helper()
		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		e.lifetimeCtx, e.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() {
			e.lifetimeCancel()
			for i := len(e.authCleanup) - 1; i >= 0; i-- {
				e.authCleanup[i]()
			}
		})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		metaOpts, err := e.metadataClientOptions(ctx)
		if err != nil {
			return err
		}
		admin, err := newDestinationAdmin(ctx, cfg.Project, cfg.Dataset, metaOpts...)
		if err != nil {
			return err
		}
		defer func() { _ = admin.Close() }()
		_, err = admin.DatasetMetadata(ctx)
		return err
	}
	resetCounters := func() {
		stsCalls.Store(0)
		plainCalls.Store(0)
		adminCalls.Store(0)
		adminAuth.Store("")
	}

	httpsOmitted, httpsOmittedKey := makeTestGDCHCredentials(t, stsSrv.URL+"/token", caCertPath, "")
	httpsSovereign, httpsSovereignKey := makeTestGDCHCredentials(t, stsSrv.URL+"/token", caCertPath, sovereign)
	plainOmitted, plainOmittedKey := makeTestGDCHCredentials(t, plainSrv.URL+"/token", caCertPath, "")

	for _, tc := range []struct {
		name        string
		key         string
		keyPEM      string
		explicit    bool // load the key through credentials.file instead of ADC
		yamlUD      string
		envUD       string
		stsAudience string
		impersonate bool
		wantErr     []string
	}{
		{
			name: "env_conflict_masked_by_matching_yaml", key: httpsOmitted, keyPEM: httpsOmittedKey,
			yamlUD: "googleapis.com", envUD: sovereign, stsAudience: stsAudience,
			wantErr: []string{"loading application default credentials", "omits universe_domain", "GOOGLE_CLOUD_UNIVERSE_DOMAIN"},
		},
		{
			name: "impersonation_source_env_conflict_masked_by_matching_yaml", key: httpsOmitted, keyPEM: httpsOmittedKey,
			yamlUD: "googleapis.com", envUD: sovereign, stsAudience: stsAudience, impersonate: true,
			wantErr: []string{"loading application default credentials", "omits universe_domain", "GOOGLE_CLOUD_UNIVERSE_DOMAIN"},
		},
		{
			name: "embedded_universe_conflicts_with_env", key: httpsSovereign, keyPEM: httpsSovereignKey,
			envUD: "other-universe.goog", stsAudience: stsAudience,
			wantErr: []string{"universe_domain \"apis-tpclp.goog\" conflicts with configured universe_domain", "GOOGLE_CLOUD_UNIVERSE_DOMAIN"},
		},
		{
			name: "embedded_universe_conflicts_with_yaml", key: httpsSovereign, keyPEM: httpsSovereignKey,
			yamlUD: "googleapis.com", stsAudience: stsAudience,
			wantErr: []string{"universe_domain \"apis-tpclp.goog\" conflicts with configured universe_domain", "credentials.universe_domain"},
		},
		{
			name: "embedded_universe_without_configured_universe", key: httpsSovereign, keyPEM: httpsSovereignKey,
			stsAudience: stsAudience,
			wantErr:     []string{"must exactly match the client universe_domain \"googleapis.com\"", "set credentials.universe_domain"},
		},
		{
			name: "embedded_universe_case_mismatch", key: httpsSovereign, keyPEM: httpsSovereignKey,
			yamlUD: strings.ToUpper(sovereign), stsAudience: stsAudience,
			wantErr: []string{"must exactly match the client universe_domain"},
		},
		{
			name: "plain_http_token_uri", key: plainOmitted, keyPEM: plainOmittedKey,
			stsAudience: stsAudience,
			wantErr:     []string{"loading application default credentials", "token_uri must be an absolute https:// URL"},
		},
		{
			name: "impersonation_source_plain_http_token_uri", key: plainOmitted, keyPEM: plainOmittedKey,
			stsAudience: stsAudience, impersonate: true,
			wantErr: []string{"token_uri must be an absolute https:// URL"},
		},
		{
			name: "missing_sts_audience", key: httpsOmitted, keyPEM: httpsOmittedKey,
			wantErr: []string{"credentials.sts_audience must be set when using gdch_service_account credentials"},
		},
		{
			name: "nested_impersonation_source_in_adc", key: impersonatedWithSource(plainOmitted), keyPEM: plainOmittedKey,
			stsAudience: stsAudience,
			wantErr:     []string{"loading application default credentials", "token_uri must be an absolute https:// URL"},
		},
		{
			name: "nested_impersonation_source_in_credentials_file", key: impersonatedWithSource(plainOmitted), keyPEM: plainOmittedKey,
			explicit: true, stsAudience: stsAudience,
			wantErr: []string{"loading credentials.file", "token_uri must be an absolute https:// URL"},
		},
		{
			name: "nested_impersonation_source_universe_conflict", key: impersonatedWithSource(httpsOmitted), keyPEM: httpsOmittedKey,
			yamlUD: "googleapis.com", envUD: sovereign, stsAudience: stsAudience,
			wantErr: []string{"omits universe_domain", "GOOGLE_CLOUD_UNIVERSE_DOMAIN"},
		},
	} {
		t.Run("rejects_before_token_exchange/"+tc.name, func(t *testing.T) {
			resetCounters()
			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
			cfg := validConfig()
			cfg.Credentials.UniverseDomain = tc.yamlUD
			cfg.Credentials.STSAudience = tc.stsAudience
			cfg.Endpoint.AdminURL = adminSrv.URL
			keyPath := writeKey(t, tc.key)
			if tc.explicit {
				cfg.Credentials.File = keyPath
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
			} else {
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", keyPath)
			}
			if tc.impersonate {
				cfg.Credentials.ImpersonateServiceAccount = targetSA
			}

			err := fetchDataset(t, cfg)
			if err == nil {
				t.Fatal("authenticated request succeeded, want the gdch_service_account policy to reject the key")
			}
			for _, want := range tc.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %q, want it to contain %q", err, want)
				}
			}
			for _, secret := range []string{tc.keyPEM, "BEGIN PRIVATE KEY", plainSrv.URL, stsSrv.URL} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error leaked credential material %q: %q", secret, err)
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
		{name: "matching_yaml_env_and_embedded_universe", key: httpsSovereign, yamlUD: sovereign, envUD: sovereign},
		{name: "matching_env_and_embedded_universe", key: httpsSovereign, envUD: sovereign},
		{name: "matching_yaml_and_embedded_universe", key: httpsSovereign, yamlUD: sovereign},
		{name: "omitted_universe_defaults_to_googleapis", key: httpsOmitted},
		{name: "omitted_universe_matching_default_yaml_and_env", key: httpsOmitted, yamlUD: "googleapis.com", envUD: "googleapis.com"},
	} {
		t.Run("authenticates/"+tc.name, func(t *testing.T) {
			resetCounters()
			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeKey(t, tc.key))
			cfg := validConfig()
			cfg.Credentials.UniverseDomain = tc.yamlUD
			cfg.Credentials.STSAudience = stsAudience
			cfg.Endpoint.AdminURL = adminSrv.URL

			if err := fetchDataset(t, cfg); err != nil {
				t.Fatalf("DatasetMetadata() error = %v", err)
			}
			if got := stsCalls.Load(); got == 0 {
				t.Error("GDCH STS exchange did not run")
			}
			if got, _ := adminAuth.Load().(string); got != "Bearer "+issuedToken {
				t.Errorf("BigQuery Authorization = %q, want %q", got, "Bearer "+issuedToken)
			}
		})
	}
}

func TestSignalExporterMixedCaseCustomUniverseDomain(t *testing.T) {
	const (
		mixedUniverse    = "Apis-Tpclp.Goog"
		universeMismatch = "does not match the universe domain found in the credentials"
		testSTSAudience  = "https://bigquery.apis-tpclp.goog"
	)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() = %v", err)
	}
	saKeyPath := writeAmbientServiceAccountKey(t, key, mixedUniverse)
	saKeyBytes, err := os.ReadFile(saKeyPath)
	if err != nil {
		t.Fatalf("os.ReadFile(%q) = %v", saKeyPath, err)
	}
	gdchJSON, _ := makeTestGDCHCredentials(t, "https://identity.apis-tpclp.goog/token", "", mixedUniverse)

	t.Run("start_preserves_exact_mixed_case_custom_universe", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

		for _, tc := range []struct {
			name         string
			payload      string
			yamlUniverse string
			isGDCH       bool
		}{
			{
				name:    "service_account_yaml_unset",
				payload: string(saKeyBytes),
			},
			{
				name:         "service_account_yaml_uppercase",
				payload:      string(saKeyBytes),
				yamlUniverse: strings.ToUpper(mixedUniverse),
			},
			{
				name:         "gdch_service_account_yaml_uppercase",
				payload:      gdchJSON,
				yamlUniverse: strings.ToUpper(mixedUniverse),
				isGDCH:       true,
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
					if tc.isGDCH {
						cfg.Credentials.STSAudience = testSTSAudience
					}
					cfg.Offload.Enabled = true
					cfg.Offload.Bucket = "sovereign-offload-bucket"
					if source == "file" {
						cfg.Credentials.File = writeCredentialsFile(t, tc.payload)
					} else {
						cfg.Credentials.JSON = configopaque.String(tc.payload)
					}

					e := newSignalExporter(
						component.TelemetrySettings{Logger: zap.NewNop()},
						cfg, cfg.Traces.Table, schema.SpansTableSchema(),
					)
					if err := e.start(context.Background(), nil); err != nil {
						t.Fatalf("start() error = %v", err)
					}
					e.client = nil
					t.Cleanup(func() { authTestShutdownExporter(t, e, false) })

					if adminUniverse != mixedUniverse || writerUniverse != mixedUniverse || offloadUniverse != mixedUniverse {
						t.Fatalf("client universe domains = (admin=%q, writer=%q, offload=%q), want exact %q",
							adminUniverse, writerUniverse, offloadUniverse, mixedUniverse)
					}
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
						if gotUD != mixedUniverse {
							t.Errorf("%s creds.UniverseDomain() = %q, want exact %q", name, gotUD, mixedUniverse)
						}
					}
				})
			}
		}
	})

	t.Run("running_exporter_clients_validate_mixed_case_custom_universe", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			useFile      bool
			yamlUniverse string
			wantRejected bool
		}{
			{
				name:    "explicit_file_yaml_unset",
				useFile: true,
			},
			{
				name:         "explicit_file_yaml_uppercase",
				useFile:      true,
				yamlUniverse: strings.ToUpper(mixedUniverse),
			},
			{
				name:         "ambient_adc_exact_mixed_case_yaml",
				yamlUniverse: mixedUniverse,
			},
			{
				name:         "ambient_adc_mismatched_lowercase_yaml_fails_closed",
				yamlUniverse: strings.ToLower(mixedUniverse),
				wantRejected: true,
			},
		} {
			for _, c := range runningExporterClients {
				t.Run(tc.name+"/"+c.name, func(t *testing.T) {
					t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
					t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
					if tc.useFile {
						t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
					} else {
						t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", saKeyPath)
					}

					api := newRecordingAPIServer(t, "{}")
					cfg := validConfig()
					if tc.useFile {
						cfg.Credentials.File = saKeyPath
					}
					cfg.Credentials.UniverseDomain = tc.yamlUniverse
					cfg.Endpoint.AdminURL = api.URL
					cfg.Endpoint.StorageURL = api.URL

					e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
					lifetime, cancel := context.WithCancel(context.Background())
					e.lifetimeCtx, e.lifetimeCancel = lifetime, cancel
					t.Cleanup(func() { exporterTestShutdownStatusCleanup(t, e) })

					err := c.get(lifetime, e, api.URL)
					if tc.wantRejected {
						if n := api.requests.Load(); n != 0 {
							t.Fatalf("API server received %d request(s) with Authorization %.24q (error %v); want none",
								n, api.lastAuthorization(), err)
						}
						if err == nil || !strings.Contains(err.Error(), universeMismatch) {
							t.Fatalf("error = %v, want a universe domain mismatch", err)
						}
						return
					}
					if err != nil {
						t.Fatalf("error = %v, want nil", err)
					}
					if n := api.requests.Load(); n != 1 {
						t.Fatalf("API server received %d request(s), want 1", n)
					}
					if token, ok := strings.CutPrefix(api.lastAuthorization(), "Bearer "); !ok || strings.Count(token, ".") != 2 {
						t.Fatalf("Authorization = %.24q, want a self-signed JWT bearer token", api.lastAuthorization())
					}
				})
			}
		}
	})
}
