// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	bq "cloud.google.com/go/bigquery"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configopaque"
	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

type stubPrepareNetError struct {
	msg     string
	timeout bool
}

func (e stubPrepareNetError) Error() string   { return e.msg }
func (e stubPrepareNetError) Timeout() bool   { return e.timeout }
func (e stubPrepareNetError) Temporary() bool { return true }

type nonComparablePrepareError struct {
	tags []string
}

func (e nonComparablePrepareError) Error() string {
	return "non-comparable error"
}

func TestClassifyDestinationPrepareErrorFilesystemAndCredentialConfig(t *testing.T) {
	var rawSyntaxErr *json.SyntaxError
	err := json.Unmarshal([]byte(`{"type": "service_account",`), new(map[string]any))
	require.ErrorAs(t, err, &rawSyntaxErr)

	var rawTypeErr *json.UnmarshalTypeError
	err = json.Unmarshal([]byte(`{"type": 42}`), &struct {
		Type string `json:"type"`
	}{})
	require.ErrorAs(t, err, &rawTypeErr)

	tests := []struct {
		name      string
		err       error
		wantPerm  bool
		wantLabel string
	}{
		{
			name: "fs_path_error_enoent_direct_permanent_auth",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.ENOENT,
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "fs_path_error_eacces_wrapped_permanent_auth",
			err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.EACCES,
			}),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "url_error_wrapped_fs_path_error_enoent_permanent_auth",
			err: &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
					Op:   "stat",
					Path: "/etc/otel/bq-sa.json",
					Err:  syscall.ENOENT,
				}),
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "fs_path_error_directory_not_regular_file_permanent_auth",
			err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/creds-dir",
				Err:  errors.New("not a regular file"),
			}),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "fs_path_error_oversized_file_permanent_auth",
			err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
				Op:   "read",
				Path: "/etc/otel/huge.json",
				Err:  errors.New("exceeds maximum size"),
			}),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "fs_path_error_deadline_exceeded_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/etc/otel/bq-sa.json",
				Err:  os.ErrDeadlineExceeded,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "corrupt_credentials_file_json_permanent_auth",
			err:       fmt.Errorf("parsing credentials file %q: %w", "/etc/otel/bq-sa.json", rawSyntaxErr),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "loading_credentials_file_invalid_key_permanent_auth",
			err:       fmt.Errorf("loading credentials file %q: credentials: could not parse key", "/etc/otel/bq-sa.json"),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "loading_credentials_json_invalid_key_permanent_auth",
			err:       errors.New("loading credentials.json: credentials: could not parse key"),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "missing_adc_google_message_permanent_auth",
			err:       errors.New("google: could not find default credentials. See https://cloud.google.com/docs/authentication/external/set-up-adc"),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "missing_adc_auth_message_permanent_auth",
			err:       errors.New("credentials: could not find default credentials. See https://cloud.google.com/docs/authentication/external/set-up-adc"),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "bare_rest_json_syntax_error_stays_retryable_unknown",
			err:       fmt.Errorf("decoding response body: %w", rawSyntaxErr),
			wantPerm:  false,
			wantLabel: bqi.LabelUnknown,
		},
		{
			name:      "bare_rest_json_unmarshal_type_error_stays_retryable_unknown",
			err:       fmt.Errorf("decoding table metadata: %w", rawTypeErr),
			wantPerm:  false,
			wantLabel: bqi.LabelUnknown,
		},
		{
			name:      "tls_record_header_error_value_permanent_auth",
			err:       tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "tls_record_header_error_ptr_permanent_auth",
			err:       &tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "dns_error_stays_retryable_connection",
			err:       &net.DNSError{Err: "no such host", Name: "bigquery.googleapis.com", IsTemporary: true},
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "net_op_error_stays_retryable_connection",
			err:       &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "transient_socket_errno_eagain_stays_retryable_connection",
			err:       fmt.Errorf("socket read: %w", syscall.EAGAIN),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "non_transient_bare_errno_enoent_not_connection",
			err:       fmt.Errorf("unexpected syscall error: %w", syscall.ENOENT),
			wantPerm:  false,
			wantLabel: bqi.LabelUnknown,
		},
		{
			name:      "custom_timeout_net_error_stays_retryable_connection",
			err:       stubPrepareNetError{msg: "i/o timeout", timeout: true},
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "io_unexpected_eof_stays_retryable_connection",
			err:       fmt.Errorf("reading response: %w", io.ErrUnexpectedEOF),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "non_comparable_error_value_does_not_panic",
			err:       nonComparablePrepareError{tags: []string{"transient"}},
			wantPerm:  false,
			wantLabel: bqi.LabelUnknown,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPerm, gotLabel := classifyDestinationPrepareError(tc.err)
			assert.Equal(t, tc.wantPerm, gotPerm, "permanent mismatch for %v", tc.err)
			assert.Equal(t, tc.wantLabel, gotLabel, "label mismatch for %v", tc.err)
		})
	}
}

func TestClassifyDestinationPrepareErrorAuthOAuthAndMetadataHTTPCodes(t *testing.T) {
	statusCases := []struct {
		code      int
		wantPerm  bool
		wantLabel string
	}{
		{code: stdhttp.StatusMovedPermanently, wantPerm: true, wantLabel: bqi.LabelInvalidArgument},
		{code: stdhttp.StatusFound, wantPerm: true, wantLabel: bqi.LabelInvalidArgument},
		{code: stdhttp.StatusTemporaryRedirect, wantPerm: true, wantLabel: bqi.LabelInvalidArgument},
		{code: stdhttp.StatusBadRequest, wantPerm: true, wantLabel: bqi.LabelInvalidArgument},
		{code: stdhttp.StatusUnauthorized, wantPerm: false, wantLabel: bqi.LabelAuth},
		{code: stdhttp.StatusForbidden, wantPerm: true, wantLabel: bqi.LabelPermission},
		{code: stdhttp.StatusTooManyRequests, wantPerm: false, wantLabel: bqi.LabelQuota},
		{code: stdhttp.StatusInternalServerError, wantPerm: false, wantLabel: bqi.LabelInternal},
		{code: stdhttp.StatusNotImplemented, wantPerm: true, wantLabel: bqi.LabelInvalidArgument},
		{code: stdhttp.StatusServiceUnavailable, wantPerm: false, wantLabel: bqi.LabelUnavailable},
	}

	for _, sc := range statusCases {
		carriers := []struct {
			name string
			err  error
		}{
			{
				name: "auth_Error",
				err:  &auth.Error{Response: &stdhttp.Response{StatusCode: sc.code}},
			},
			{
				name: "url_wrapped_auth_Error",
				err: &url.Error{
					Op:  "Get",
					URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
					Err: &auth.Error{Response: &stdhttp.Response{StatusCode: sc.code}},
				},
			},
			{
				name: "auth_Error_wrapping_url_Error",
				err: &auth.Error{
					Response: &stdhttp.Response{StatusCode: sc.code},
					Err: &url.Error{
						Op:  "Post",
						URL: "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa:generateAccessToken",
						Err: errors.New("token exchange rejected"),
					},
				},
			},
			{
				name: "oauth2_RetrieveError",
				err:  &oauth2.RetrieveError{Response: &stdhttp.Response{StatusCode: sc.code}},
			},
			{
				name: "url_wrapped_oauth2_RetrieveError",
				err: &url.Error{
					Op:  "Post",
					URL: "https://oauth2.googleapis.com/token",
					Err: &oauth2.RetrieveError{Response: &stdhttp.Response{StatusCode: sc.code}},
				},
			},
			{
				name: "compute_metadata_text_error",
				err:  fmt.Errorf("compute: Received %d `%s`", sc.code, stdhttp.StatusText(sc.code)),
			},
		}

		for _, carrier := range carriers {
			t.Run(fmt.Sprintf("http_%d/%s", sc.code, carrier.name), func(t *testing.T) {
				gotPerm, gotLabel := classifyDestinationPrepareError(carrier.err)
				assert.Equal(t, sc.wantPerm, gotPerm, "permanent mismatch for %v", carrier.err)
				assert.Equal(t, sc.wantLabel, gotLabel, "label mismatch for %v", carrier.err)
			})
		}
	}
}

func TestDynamicRoutingPrepareErrorsDestNegCacheLatching(t *testing.T) {
	dest := bqi.DestinationKey{
		Project: "tenant-a-proj",
		Dataset: "otel_a",
		Table:   "spans_a",
	}

	newExporter := func(t *testing.T, configure func(*Config)) *tracesExporter {
		t.Helper()
		cfg := routingTestConfig(false, false)
		if configure != nil {
			configure(cfg)
		}
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() {
			exp.lifetimeCancel()
			exp.destPrepareWG.Wait()
		})
		return exp
	}

	t.Run("missing_credentials_file_latches_destNegCache", func(t *testing.T) {
		missingPath := filepath.Join(t.TempDir(), "missing-creds.json")
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		var adminCalls atomic.Int32
		newDestinationAdmin = func(context.Context, string, string, ...option.ClientOption) (destinationAdmin, error) {
			adminCalls.Add(1)
			return &routingFakeAdmin{key: dest.Project + "." + dest.Dataset}, nil
		}

		exp := newExporter(t, func(cfg *Config) {
			cfg.Credentials.JSON = ""
			cfg.Credentials.File = missingPath
		})

		err1 := exp.ensureRoutedDestination(context.Background(), dest)
		require.Error(t, err1)
		perm, label := classifyDestinationPrepareError(err1)
		assert.True(t, perm, "missing credentials.file must be permanent: %v", err1)
		assert.Equal(t, bqi.LabelAuth, label)
		assert.Zero(t, adminCalls.Load(), "missing credentials.file fails before creating admin")

		exp.destReadyMu.Lock()
		negEntry, cached := exp.destNegCache[dest]
		exp.destReadyMu.Unlock()
		require.True(t, cached, "missing credentials.file must populate destNegCache")
		assert.Equal(t, err1, negEntry.err)

		// Even if the file is later created during the negative-cache TTL,
		// ensureRoutedDestination returns the cached error without re-probing.
		err2 := exp.ensureRoutedDestination(context.Background(), dest)
		require.Error(t, err2)
		assert.Equal(t, err1, err2)
		assert.Zero(t, adminCalls.Load())
	})

	t.Run("corrupt_credentials_file_json_latches_destNegCache", func(t *testing.T) {
		corruptPath := filepath.Join(t.TempDir(), "corrupt-creds.json")
		require.NoError(t, os.WriteFile(corruptPath, []byte(`{"type": "service_account",`), 0o600))

		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		var adminCalls atomic.Int32
		newDestinationAdmin = func(context.Context, string, string, ...option.ClientOption) (destinationAdmin, error) {
			adminCalls.Add(1)
			return &routingFakeAdmin{key: dest.Project + "." + dest.Dataset}, nil
		}

		exp := newExporter(t, func(cfg *Config) {
			cfg.Credentials.JSON = ""
			cfg.Credentials.File = corruptPath
		})

		err1 := exp.ensureRoutedDestination(context.Background(), dest)
		require.Error(t, err1)
		perm, label := classifyDestinationPrepareError(err1)
		assert.True(t, perm, "corrupt credentials.file JSON must be permanent: %v", err1)
		assert.Equal(t, bqi.LabelAuth, label)
		assert.Zero(t, adminCalls.Load())

		exp.destReadyMu.Lock()
		_, cached := exp.destNegCache[dest]
		exp.destReadyMu.Unlock()
		require.True(t, cached, "corrupt credentials.file JSON must populate destNegCache")

		err2 := exp.ensureRoutedDestination(context.Background(), dest)
		require.Error(t, err2)
		assert.Equal(t, err1, err2)
	})

	t.Run("auth_403_and_oauth2_400_latch_destNegCache_and_suppress_repeat_probes", func(t *testing.T) {
		cases := []struct {
			name             string
			autoCreateTables bool
			failAdminInit    bool
			err              error
			wantLabel        string
		}{
			{
				name:             "auth_error_403_iam_impersonation_denied_fails_fast_on_first_metadata_probe",
				autoCreateTables: true,
				err:              &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
				wantLabel:        bqi.LabelPermission,
			},
			{
				name:          "auth_error_403_iam_impersonation_denied_on_admin_init",
				failAdminInit: true,
				err:           &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
				wantLabel:     bqi.LabelPermission,
			},
			{
				name:      "oauth2_retrieve_error_400_invalid_grant",
				err:       &oauth2.RetrieveError{Response: &stdhttp.Response{StatusCode: stdhttp.StatusBadRequest}},
				wantLabel: bqi.LabelInvalidArgument,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				origAdmin := newDestinationAdmin
				t.Cleanup(func() { newDestinationAdmin = origAdmin })

				var probeCalls, createCalls atomic.Int32
				newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
					if tc.failAdminInit {
						probeCalls.Add(1)
						return nil, tc.err
					}
					return &routingFakeAdmin{
						key: project + "." + dataset,
						onTableMetadata: func(string) (*bq.TableMetadata, error) {
							probeCalls.Add(1)
							return nil, tc.err
						},
						onCreateTable: func(string, *bq.TableMetadata) error {
							createCalls.Add(1)
							return tc.err
						},
					}, nil
				}

				exp := newExporter(t, func(cfg *Config) {
					cfg.AutoCreate.Tables = tc.autoCreateTables
				})

				err1 := exp.ensureRoutedDestination(context.Background(), dest)
				require.Error(t, err1)
				perm, label := classifyDestinationPrepareError(err1)
				assert.True(t, perm)
				assert.Equal(t, tc.wantLabel, label)
				assert.Equal(t, int32(1), probeCalls.Load())
				assert.Zero(t, createCalls.Load(), "token-minting error must fail on TableMetadata without attempting CreateTable")

				exp.destReadyMu.Lock()
				_, cached := exp.destNegCache[dest]
				deferred := exp.destDeferred[dest]
				exp.destReadyMu.Unlock()
				require.True(t, cached, "%s must populate destNegCache", tc.name)
				assert.False(t, deferred, "%s must not set destDeferred", tc.name)

				err2 := exp.ensureRoutedDestination(context.Background(), dest)
				require.Error(t, err2)
				assert.Equal(t, int32(1), probeCalls.Load(), "second call must hit destNegCache without re-probing")
			})
		}
	})

	t.Run("transient_401_503_and_bare_rest_json_syntax_error_do_not_poison_destNegCache", func(t *testing.T) {
		var rawSyntaxErr *json.SyntaxError
		require.ErrorAs(t, json.Unmarshal([]byte("<html>502 Bad Gateway</html>"), new(map[string]any)), &rawSyntaxErr)

		cases := []struct {
			name      string
			err       error
			wantLabel string
		}{
			{
				name:      "auth_error_401_retryable",
				err:       &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusUnauthorized}},
				wantLabel: bqi.LabelAuth,
			},
			{
				name:      "oauth2_retrieve_error_503_retryable",
				err:       &oauth2.RetrieveError{Response: &stdhttp.Response{StatusCode: stdhttp.StatusServiceUnavailable}},
				wantLabel: bqi.LabelUnavailable,
			},
			{
				name:      "bare_rest_json_syntax_error_retryable",
				err:       fmt.Errorf("decoding response: %w", rawSyntaxErr),
				wantLabel: bqi.LabelUnknown,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				origAdmin := newDestinationAdmin
				t.Cleanup(func() { newDestinationAdmin = origAdmin })

				exp := newExporter(t, nil)
				validMD, _, mdErr := exp.destinationMetadata()
				require.NoError(t, mdErr)

				var metaCalls atomic.Int32
				newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
					return &routingFakeAdmin{
						key: project + "." + dataset,
						onTableMetadata: func(string) (*bq.TableMetadata, error) {
							if metaCalls.Add(1) == 1 {
								return nil, tc.err
							}
							return validMD, nil
						},
					}, nil
				}

				err1 := exp.ensureRoutedDestination(context.Background(), dest)
				require.Error(t, err1)
				perm, label := classifyDestinationPrepareError(err1)
				assert.False(t, perm, "%s must remain retryable", tc.name)
				assert.Equal(t, tc.wantLabel, label)

				exp.destReadyMu.Lock()
				_, cached := exp.destNegCache[dest]
				exp.destReadyMu.Unlock()
				require.False(t, cached, "%s must not poison destNegCache", tc.name)

				require.NoError(t, exp.ensureRoutedDestination(context.Background(), dest))
				assert.Equal(t, int32(2), metaCalls.Load(), "second call must retry and succeed")

				exp.destReadyMu.Lock()
				ready := exp.destReady[dest]
				exp.destReadyMu.Unlock()
				assert.True(t, ready)
			})
		}
	})
}

func TestIsPermissionDeniedReadExcludesAuthCarriers(t *testing.T) {
	iamDeniedBody := `{"error":{"code":403,"status":"PERMISSION_DENIED","message":"Permission 'iam.serviceAccounts.getAccessToken' denied"}}`

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "bigquery_googleapi_403_defers",
			err:  &googleapi.Error{Code: stdhttp.StatusForbidden, Message: "Access Denied: Dataset p:d"},
			want: true,
		},
		{
			name: "bigquery_googleapi_403_with_auth_like_text_still_defers",
			err:  &googleapi.Error{Code: stdhttp.StatusForbidden, Message: "Access Denied on table credentials: status code 403: foo"},
			want: true,
		},
		{
			name: "bigquery_bq_error_accessDenied_defers",
			err:  &bq.Error{Reason: "accessDenied", Message: "Access Denied"},
			want: true,
		},
		{
			name: "grpc_permission_denied_defers",
			err:  status.Error(codes.PermissionDenied, "iam permission denied"),
			want: true,
		},
		{
			name: "bigquery_403_rateLimitExceeded_does_not_defer",
			err: &googleapi.Error{
				Code:    stdhttp.StatusForbidden,
				Message: "Rate Limit Exceeded",
				Errors:  []googleapi.ErrorItem{{Reason: "rateLimitExceeded"}},
			},
			want: false,
		},
		{
			name: "auth_error_403_does_not_defer",
			err:  &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
			want: false,
		},
		{
			name: "url_wrapped_auth_error_403_does_not_defer",
			err: &url.Error{
				Op:  "Get",
				URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
				Err: &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
			},
			want: false,
		},
		{
			name: "outer_auth_error_403_wrapping_url_error_does_not_defer",
			err: &auth.Error{
				Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden},
				Err: &url.Error{
					Op:  "Post",
					URL: "https://oauth2.googleapis.com/token",
					Err: errors.New("denied"),
				},
			},
			want: false,
		},
		{
			name: "oauth2_retrieve_error_403_does_not_defer",
			err:  &oauth2.RetrieveError{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
			want: false,
		},
		{
			name: "gce_metadata_403_does_not_defer",
			err:  errors.New("compute: Received 403 `Forbidden`"),
			want: false,
		},
		{
			name: "impersonate_status_code_403_does_not_defer",
			err: &url.Error{
				Op:  "Get",
				URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
				Err: fmt.Errorf("impersonate: status code 403: %s", iamDeniedBody),
			},
			want: false,
		},
		{
			name: "credentials_status_code_403_does_not_defer",
			err: &url.Error{
				Op:  "Get",
				URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
				Err: fmt.Errorf("credentials: status code 403: %s", iamDeniedBody),
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isPermissionDeniedRead(tc.err))
		})
	}
}

func TestDynamicRoutingPrepareAuthToken403VsBigQueryReadOnly403(t *testing.T) {
	dest := bqi.DestinationKey{
		Project: "tenant-a-proj",
		Dataset: "otel_a",
		Table:   "spans_a",
	}
	newExporter := func(t *testing.T, autoCreateTables bool) *tracesExporter {
		t.Helper()
		cfg := routingTestConfig(false, false)
		cfg.AutoCreate.Tables = autoCreateTables
		cfg.AutoCreate.Dataset = false
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() {
			exp.lifetimeCancel()
			exp.destPrepareWG.Wait()
		})
		return exp
	}

	tokenCarriers := []struct {
		name string
		err  error
	}{
		{
			name: "auth_error_403",
			err:  &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
		},
		{
			name: "oauth2_retrieve_error_403",
			err:  &oauth2.RetrieveError{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
		},
		{
			name: "gce_metadata_403",
			err:  errors.New("compute: Received 403 `Forbidden`"),
		},
		{
			name: "impersonate_status_code_403",
			err:  errors.New(`impersonate: status code 403: {"error":{"code":403,"status":"PERMISSION_DENIED"}}`),
		},
		{
			name: "credentials_status_code_403",
			err:  errors.New(`credentials: status code 403: {"error":{"code":403,"status":"PERMISSION_DENIED"}}`),
		},
	}

	for _, autoCreate := range []bool{false, true} {
		for _, carrier := range tokenCarriers {
			t.Run(fmt.Sprintf("auto_create_%v/%s_fails_fast_on_first_rpc", autoCreate, carrier.name), func(t *testing.T) {
				origAdmin := newDestinationAdmin
				t.Cleanup(func() { newDestinationAdmin = origAdmin })

				var dsCalls, tblCalls, createCalls atomic.Int32
				newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
					return &routingFakeAdmin{
						key: project + "." + dataset,
						onDatasetMetadata: func(context.Context) (*bq.DatasetMetadata, error) {
							dsCalls.Add(1)
							return nil, carrier.err
						},
						onTableMetadata: func(string) (*bq.TableMetadata, error) {
							tblCalls.Add(1)
							return nil, carrier.err
						},
						onCreateTable: func(string, *bq.TableMetadata) error {
							createCalls.Add(1)
							return carrier.err
						},
					}, nil
				}

				exp := newExporter(t, autoCreate)
				err1 := exp.ensureRoutedDestination(context.Background(), dest)
				require.Error(t, err1)
				perm, label := classifyDestinationPrepareError(err1)
				assert.True(t, perm)
				assert.Equal(t, bqi.LabelPermission, label)
				assert.Equal(t, int32(1), dsCalls.Load(), "must fail immediately on DatasetMetadata")
				assert.Zero(t, tblCalls.Load(), "must not cascade to TableMetadata on token-minting 403")
				assert.Zero(t, createCalls.Load(), "must not cascade to CreateTable on token-minting 403")

				exp.destReadyMu.Lock()
				_, cached := exp.destNegCache[dest]
				deferred := exp.destDeferred[dest]
				exp.destReadyMu.Unlock()
				require.True(t, cached, "token-minting 403 must latch destNegCache")
				assert.False(t, deferred, "token-minting 403 must never set destDeferred")

				err2 := exp.ensureRoutedDestination(context.Background(), dest)
				require.Error(t, err2)
				assert.Equal(t, int32(1), dsCalls.Load(), "second call must hit destNegCache")
			})
		}
	}

	t.Run("bigquery_read_only_403_with_auto_create_false_still_defers", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		bqReadDenied := &googleapi.Error{
			Code:    stdhttp.StatusForbidden,
			Message: "Access Denied: Dataset tenant-a-proj:tenant_a_ds: User does not have bigquery.datasets.get permission",
		}
		var dsCalls, tblCalls atomic.Int32
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onDatasetMetadata: func(context.Context) (*bq.DatasetMetadata, error) {
					dsCalls.Add(1)
					return nil, bqReadDenied
				},
				onTableMetadata: func(string) (*bq.TableMetadata, error) {
					tblCalls.Add(1)
					return nil, bqReadDenied
				},
			}, nil
		}

		exp := newExporter(t, false)
		require.NoError(t, exp.ensureRoutedDestination(context.Background(), dest))
		assert.Equal(t, int32(1), dsCalls.Load())
		assert.Equal(t, int32(1), tblCalls.Load())

		exp.destReadyMu.Lock()
		_, cached := exp.destNegCache[dest]
		deferred := exp.destDeferred[dest]
		exp.destReadyMu.Unlock()
		assert.False(t, cached, "write-only BigQuery metadata 403 must not populate destNegCache")
		assert.True(t, deferred, "write-only BigQuery metadata 403 must defer cleanly")
	})
}

func TestDynamicRoutingPrepareRealAuthEndpointsEndToEnd(t *testing.T) {
	dest := bqi.DestinationKey{
		Project: "tenant-a-proj",
		Dataset: "otel_a",
		Table:   "spans_a",
	}

	rawFields, err := testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()).ToJSONFields()
	require.NoError(t, err)
	tablePayload, err := json.Marshal(map[string]any{
		"tableReference": map[string]string{
			"projectId": dest.Project,
			"datasetId": dest.Dataset,
			"tableId":   dest.Table,
		},
		"schema": map[string]any{
			"fields": json.RawMessage(rawFields),
		},
		"labels": schema.ContractLabels(schema.ContractV1),
	})
	require.NoError(t, err)

	newBQServer := func(t *testing.T, hits *atomic.Int32) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			switch strings.TrimPrefix(r.URL.Path, "/bigquery/v2") {
			case "/projects/" + dest.Project + "/datasets/" + dest.Dataset:
				_, _ = fmt.Fprintf(w, `{"datasetReference":{"projectId":%q,"datasetId":%q},"location":"US"}`, dest.Project, dest.Dataset)
			case "/projects/" + dest.Project + "/datasets/" + dest.Dataset + "/tables/" + dest.Table:
				_, _ = w.Write(tablePayload)
			default:
				stdhttp.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	newSourceSTSServer := func(t *testing.T) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"source-token","token_type":"Bearer","expires_in":3600}`))
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	newRoutedExporter := func(t *testing.T, bqURL string, autoCreateTables bool, mutate func(*Config)) *tracesExporter {
		t.Helper()
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", "")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")

		cfg := routingTestConfig(false, false)
		cfg.Credentials = CredentialsConfig{}
		cfg.Endpoint.AdminURL = bqURL
		cfg.AutoCreate.Tables = autoCreateTables
		cfg.AutoCreate.Dataset = false
		if mutate != nil {
			mutate(cfg)
		}
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() {
			exp.lifetimeCancel()
			exp.destPrepareWG.Wait()
		})
		return exp
	}

	const iamDeniedBody = `{"error":{"code":403,"message":"Permission 'iam.serviceAccounts.getAccessToken' denied on resource (or it may not exist).","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"IAM_PERMISSION_DENIED","domain":"iam.googleapis.com"}]}}`
	const iamQuotaBody = `{"error":{"code":403,"message":"Quota exceeded for quota metric 'GenerateAccessToken requests'.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED","domain":"iamcredentials.googleapis.com"}]}}`

	for _, autoCreate := range []bool{false, true} {
		t.Run(fmt.Sprintf("impersonated_service_account_json_403_auto_create_%v", autoCreate), func(t *testing.T) {
			sourceSrv := newSourceSTSServer(t)
			var iamHits, bqHits atomic.Int32
			iamSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
				iamHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(stdhttp.StatusForbidden)
				_, _ = w.Write([]byte(iamDeniedBody))
			}))
			t.Cleanup(iamSrv.Close)
			bqSrv := newBQServer(t, &bqHits)

			subjectPath := filepath.Join(t.TempDir(), "subject-token")
			writePrivateFile(t, subjectPath, []byte("subject"))
			credJSON := fmt.Sprintf(`{
				"type": "impersonated_service_account",
				"service_account_impersonation_url": %q,
				"source_credentials": {
					"type": "external_account",
					"audience": "test-audience",
					"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
					"token_url": %q,
					"credential_source": {"file": %q}
				}
			}`, iamSrv.URL+"/v1/projects/-/serviceAccounts/target@example.iam.gserviceaccount.com:generateAccessToken", sourceSrv.URL, subjectPath)

			exp := newRoutedExporter(t, bqSrv.URL, autoCreate, func(cfg *Config) {
				cfg.Credentials.JSON = configopaque.String(credJSON)
			})

			err1 := exp.ensureRoutedDestination(context.Background(), dest)
			require.Error(t, err1)
			assert.Contains(t, err1.Error(), "credentials: status code 403:")
			perm, label := classifyDestinationPrepareError(err1)
			assert.True(t, perm, "real impersonated_service_account 403 must be permanent: %v", err1)
			assert.Equal(t, bqi.LabelPermission, label)
			assert.Equal(t, int32(1), iamHits.Load(), "must fail on first IAM call without cascading")
			assert.Zero(t, bqHits.Load(), "must not reach BigQuery when token minting fails")

			exp.destReadyMu.Lock()
			_, cached := exp.destNegCache[dest]
			deferred := exp.destDeferred[dest]
			exp.destReadyMu.Unlock()
			require.True(t, cached, "real impersonated_service_account 403 must latch destNegCache")
			assert.False(t, deferred, "real impersonated_service_account 403 must not defer")

			err2 := exp.ensureRoutedDestination(context.Background(), dest)
			require.Error(t, err2)
			assert.Equal(t, int32(1), iamHits.Load(), "second call must hit destNegCache")
		})

		t.Run(fmt.Sprintf("cfg_impersonate_service_account_403_auto_create_%v", autoCreate), func(t *testing.T) {
			sourceSrv := newSourceSTSServer(t)
			var iamHits, bqHits atomic.Int32
			iamSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
				iamHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(stdhttp.StatusForbidden)
				_, _ = w.Write([]byte(iamDeniedBody))
			}))
			t.Cleanup(iamSrv.Close)
			iamEndpoint, parseErr := url.Parse(iamSrv.URL)
			require.NoError(t, parseErr)
			bqSrv := newBQServer(t, &bqHits)

			subjectPath := filepath.Join(t.TempDir(), "subject-token")
			writePrivateFile(t, subjectPath, []byte("subject"))
			adcJSON := fmt.Sprintf(`{
				"type": "external_account",
				"audience": "test-audience",
				"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
				"token_url": %q,
				"credential_source": {"file": %q}
			}`, sourceSrv.URL, subjectPath)
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeCredentialsFile(t, adcJSON))

			origHTTP := newBigQueryHTTPClient
			t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
			newBigQueryHTTPClient = func(ctx context.Context, opts ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
				client, base, err := origHTTP(ctx, opts...)
				if err == nil {
					baseRT := client.Transport
					client.Transport = roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
						if req.URL.Hostname() == "iamcredentials.googleapis.com" {
							return impersonationLoopbackTransport{base: baseRT, endpoint: iamEndpoint}.RoundTrip(req)
						}
						return baseRT.RoundTrip(req)
					})
				}
				return client, base, err
			}

			exp := newRoutedExporter(t, bqSrv.URL, autoCreate, func(cfg *Config) {
				cfg.Credentials.ImpersonateServiceAccount = "target@example.iam.gserviceaccount.com"
			})

			err1 := exp.ensureRoutedDestination(context.Background(), dest)
			require.Error(t, err1)
			assert.Contains(t, err1.Error(), "impersonate: status code 403:")
			perm, label := classifyDestinationPrepareError(err1)
			assert.True(t, perm, "real ImpersonateServiceAccount 403 must be permanent: %v", err1)
			assert.Equal(t, bqi.LabelPermission, label)
			assert.Equal(t, int32(1), iamHits.Load(), "must fail on first IAM call without cascading")
			assert.Zero(t, bqHits.Load(), "must not reach BigQuery when token minting fails")

			exp.destReadyMu.Lock()
			_, cached := exp.destNegCache[dest]
			deferred := exp.destDeferred[dest]
			exp.destReadyMu.Unlock()
			require.True(t, cached, "real ImpersonateServiceAccount 403 must latch destNegCache")
			assert.False(t, deferred, "real ImpersonateServiceAccount 403 must not defer")

			err2 := exp.ensureRoutedDestination(context.Background(), dest)
			require.Error(t, err2)
			assert.Equal(t, int32(1), iamHits.Load(), "second call must hit destNegCache")
		})
	}

	t.Run("external_account_sts_400_invalid_grant_latches_destNegCache", func(t *testing.T) {
		var stsHits, bqHits atomic.Int32
		stsSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
			stsHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(stdhttp.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"attribute condition rejected"}`))
		}))
		t.Cleanup(stsSrv.Close)
		bqSrv := newBQServer(t, &bqHits)

		subjectPath := filepath.Join(t.TempDir(), "subject-token")
		writePrivateFile(t, subjectPath, []byte("subject"))
		credJSON := fmt.Sprintf(`{
			"type": "external_account",
			"audience": "test-audience",
			"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
			"token_url": %q,
			"credential_source": {"file": %q}
		}`, stsSrv.URL, subjectPath)

		exp := newRoutedExporter(t, bqSrv.URL, false, func(cfg *Config) {
			cfg.Credentials.JSON = configopaque.String(credJSON)
		})

		err1 := exp.ensureRoutedDestination(context.Background(), dest)
		require.Error(t, err1)
		assert.Contains(t, err1.Error(), "credentials: status code 400:")
		perm, label := classifyDestinationPrepareError(err1)
		assert.True(t, perm, "real WIF/STS 400 must be permanent: %v", err1)
		assert.Equal(t, bqi.LabelInvalidArgument, label)
		assert.Equal(t, int32(1), stsHits.Load())
		assert.Zero(t, bqHits.Load())

		exp.destReadyMu.Lock()
		_, cached := exp.destNegCache[dest]
		exp.destReadyMu.Unlock()
		require.True(t, cached)

		err2 := exp.ensureRoutedDestination(context.Background(), dest)
		require.Error(t, err2)
		assert.Equal(t, int32(1), stsHits.Load(), "second call must hit destNegCache")
	})

	t.Run("external_account_sts_503_stays_retryable_and_recovers", func(t *testing.T) {
		var stsHits, bqHits atomic.Int32
		stsSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
			w.Header().Set("Content-Type", "application/json")
			if stsHits.Add(1) == 1 {
				w.WriteHeader(stdhttp.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"recovered-token","token_type":"Bearer","expires_in":3600}`))
		}))
		t.Cleanup(stsSrv.Close)
		bqSrv := newBQServer(t, &bqHits)

		subjectPath := filepath.Join(t.TempDir(), "subject-token")
		writePrivateFile(t, subjectPath, []byte("subject"))
		credJSON := fmt.Sprintf(`{
			"type": "external_account",
			"audience": "test-audience",
			"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
			"token_url": %q,
			"credential_source": {"file": %q}
		}`, stsSrv.URL, subjectPath)

		exp := newRoutedExporter(t, bqSrv.URL, false, func(cfg *Config) {
			cfg.Credentials.JSON = configopaque.String(credJSON)
		})

		err1 := exp.ensureRoutedDestination(context.Background(), dest)
		require.Error(t, err1)
		assert.Contains(t, err1.Error(), "credentials: status code 503:")
		perm, label := classifyDestinationPrepareError(err1)
		assert.False(t, perm, "real WIF/STS 503 must remain retryable: %v", err1)
		assert.Equal(t, bqi.LabelUnavailable, label)
		assert.Zero(t, bqHits.Load())

		exp.destReadyMu.Lock()
		_, cached := exp.destNegCache[dest]
		exp.destReadyMu.Unlock()
		assert.False(t, cached, "transient STS 503 must not poison destNegCache")

		require.NoError(t, exp.ensureRoutedDestination(context.Background(), dest))
		assert.Equal(t, int32(2), stsHits.Load())
		assert.Equal(t, int32(2), bqHits.Load(), "recovered call should query DatasetMetadata and TableMetadata")

		exp.destReadyMu.Lock()
		ready := exp.destReady[dest]
		exp.destReadyMu.Unlock()
		assert.True(t, ready)
	})

	t.Run("impersonated_service_account_403_quota_rate_limit_stays_retryable_and_recovers", func(t *testing.T) {
		sourceSrv := newSourceSTSServer(t)
		var iamHits, bqHits atomic.Int32
		iamSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
			w.Header().Set("Content-Type", "application/json")
			if iamHits.Add(1) == 1 {
				w.WriteHeader(stdhttp.StatusForbidden)
				_, _ = w.Write([]byte(iamQuotaBody))
				return
			}
			_, _ = fmt.Fprintf(w, `{"accessToken":"impersonated-ok","expireTime":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		}))
		t.Cleanup(iamSrv.Close)
		bqSrv := newBQServer(t, &bqHits)

		subjectPath := filepath.Join(t.TempDir(), "subject-token")
		writePrivateFile(t, subjectPath, []byte("subject"))
		credJSON := fmt.Sprintf(`{
			"type": "impersonated_service_account",
			"service_account_impersonation_url": %q,
			"source_credentials": {
				"type": "external_account",
				"audience": "test-audience",
				"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
				"token_url": %q,
				"credential_source": {"file": %q}
			}
		}`, iamSrv.URL+"/v1/projects/-/serviceAccounts/target@example.iam.gserviceaccount.com:generateAccessToken", sourceSrv.URL, subjectPath)

		exp := newRoutedExporter(t, bqSrv.URL, false, func(cfg *Config) {
			cfg.Credentials.JSON = configopaque.String(credJSON)
		})

		err1 := exp.ensureRoutedDestination(context.Background(), dest)
		require.Error(t, err1)
		perm, label := classifyDestinationPrepareError(err1)
		assert.False(t, perm, "quota-throttled IAM 403 must stay retryable: %v", err1)
		assert.Equal(t, bqi.LabelQuota, label)
		assert.Zero(t, bqHits.Load())

		exp.destReadyMu.Lock()
		_, cached := exp.destNegCache[dest]
		deferred := exp.destDeferred[dest]
		exp.destReadyMu.Unlock()
		assert.False(t, cached, "quota-throttled IAM 403 must not poison destNegCache")
		assert.False(t, deferred, "quota-throttled IAM 403 must not set destDeferred")

		require.NoError(t, exp.ensureRoutedDestination(context.Background(), dest))
		assert.Equal(t, int32(2), iamHits.Load())
		assert.Equal(t, int32(2), bqHits.Load())

		exp.destReadyMu.Lock()
		ready := exp.destReady[dest]
		exp.destReadyMu.Unlock()
		assert.True(t, ready)
	})
}
