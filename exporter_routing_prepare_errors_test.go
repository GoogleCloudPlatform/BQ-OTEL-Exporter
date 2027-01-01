// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	stdhttp "net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	bq "cloud.google.com/go/bigquery"
	"github.com/googleapis/gax-go/v2/apierror"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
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

	parsed404APIErr, ok := apierror.ParseError(&googleapi.Error{
		Code:    stdhttp.StatusNotFound,
		Message: "Not found: Table tenant-a-proj:otel_a.spans_a",
	}, false)
	require.True(t, ok, "apierror.ParseError should parse 404 googleapi.Error")

	tests := []struct {
		name      string
		err       error
		wantPerm  bool
		wantLabel string
	}{
		{
			name: "fs_path_error_not_exist_direct_permanent_auth",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  os.ErrNotExist,
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "fs_path_error_permission_wrapped_permanent_auth",
			err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  os.ErrPermission,
			}),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "url_error_wrapped_fs_path_error_not_exist_permanent_auth",
			err: &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
					Op:   "stat",
					Path: "/etc/otel/bq-sa.json",
					Err:  os.ErrNotExist,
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
			name: "fs_path_error_file_changed_while_opening_stays_retryable_unavailable",
			err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  errors.New("file changed while opening"),
			}),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_file_changed_in_path_name_stays_permanent_auth",
			err: &fs.PathError{
				Op:   "open",
				Path: "/tmp/file changed while opening/creds.json",
				Err:  os.ErrNotExist,
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "oauth2_400_form_urlencoded_semicolon_in_error_description_retryable_unavailable",
			err: &oauth2.RetrieveError{
				Response: &stdhttp.Response{StatusCode: stdhttp.StatusBadRequest},
				Body:     []byte("error=temporarily_unavailable&error_description=upstream;retry"),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "typed_auth_403_quoting_impersonate_quota_json_stays_permanent_permission",
			err: &auth.Error{
				Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden},
				Body:     []byte(`Permission denied: impersonate: status code 403: {"error":{"status":"RESOURCE_EXHAUSTED"}}`),
			},
			wantPerm:  true,
			wantLabel: bqi.LabelPermission,
		},
		{
			name:      "http_err_scheme_mismatch_direct_permanent_auth",
			err:       stdhttp.ErrSchemeMismatch,
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "http_err_scheme_mismatch_url_wrapped_permanent_auth",
			err: &url.Error{
				Op:  "Post",
				URL: "https://127.0.0.1:8080/token",
				Err: stdhttp.ErrSchemeMismatch,
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "impersonate_http_404_permanent_auth",
			err:       errors.New(`impersonate: status code 404: {"error":{"code":404,"message":"Not found"}}`),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "credentials_http_404_permanent_auth",
			err:       errors.New(`credentials: status code 404: {"error":"not_found"}`),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "oauth2_google_http_404_permanent_auth",
			err:       errors.New(`oauth2/google: status code 404: {"error":"not_found"}`),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "oauth2_google_externalaccount_http_404_permanent_auth",
			err:       errors.New(`oauth2/google/externalaccount: status code 404: {"error":"not_found"}`),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "oauth2_google_http_403_quota_retryable_quota",
			err:       errors.New(`oauth2/google: status code 403: {"error":{"code":403,"status":"RESOURCE_EXHAUSTED"}}`),
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "oauth2_google_http_403_denied_permanent_permission",
			err:       errors.New(`oauth2/google: status code 403: {"error":{"code":403,"status":"PERMISSION_DENIED"}}`),
			wantPerm:  true,
			wantLabel: bqi.LabelPermission,
		},
		{
			name:      "oauth2_google_http_400_slow_down_retryable_quota",
			err:       errors.New(`oauth2/google: status code 400: {"error":"slow_down"}`),
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "oauth2_google_externalaccount_http_503_retryable_unavailable",
			err:       errors.New(`oauth2/google/externalaccount: status code 503: upstream unavailable`),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "bigquery_rest_googleapi_404_stays_invalid_stream",
			err:       &googleapi.Error{Code: stdhttp.StatusNotFound, Message: "Not found: Table tenant-a-proj:otel_a.spans_a"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidStream,
		},
		{
			name:      "bigquery_rest_apierror_404_stays_invalid_stream",
			err:       parsed404APIErr,
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidStream,
		},
		{
			name: "joined_googleapi_and_auth_404_stays_invalid_stream",
			err: errors.Join(
				&googleapi.Error{Code: stdhttp.StatusNotFound, Message: "Not found: Table tenant-a-proj:otel_a.spans_a"},
				&auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusNotFound}},
			),
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidStream,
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
			name: "url_wrapped_custom_net_error_stays_retryable_connection",
			err: &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: stubPrepareNetError{msg: "custom dial timeout", timeout: true},
			},
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name: "errors_join_context_canceled_and_url_wrapped_auth_403_stays_retryable",
			err: errors.Join(
				context.Canceled,
				&url.Error{
					Op:  "Post",
					URL: "https://oauth2.googleapis.com/token",
					Err: &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
				},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelCanceled,
		},
		{
			name: "errors_join_context_deadline_and_url_wrapped_auth_403_stays_retryable",
			err: errors.Join(
				context.DeadlineExceeded,
				&url.Error{
					Op:  "Post",
					URL: "https://oauth2.googleapis.com/token",
					Err: &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
				},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_unexpected_eof_and_url_wrapped_auth_403_stays_retryable",
			err: errors.Join(
				io.ErrUnexpectedEOF,
				&url.Error{
					Op:  "Post",
					URL: "https://oauth2.googleapis.com/token",
					Err: &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
				},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name: "errors_join_bq_backend_error_and_url_wrapped_auth_403_stays_retryable",
			err: errors.Join(
				&bq.Error{Reason: "backendError", Message: "temporary backend error"},
				&url.Error{
					Op:  "Post",
					URL: "https://oauth2.googleapis.com/token",
					Err: &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
				},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelInternal,
		},
		{
			name: "errors_join_fs_path_not_exist_and_url_wrapped_dial_error_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: os.ErrNotExist},
				&url.Error{
					Op:  "Get",
					URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
					Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
				},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name: "errors_join_fs_path_not_exist_and_deadline_exceeded_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: os.ErrNotExist},
				&fs.PathError{Op: "read", Path: "/etc/otel/bq-sa.json", Err: os.ErrDeadlineExceeded},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_deadline_exceeded_and_not_exist_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "read", Path: "/etc/otel/bq-sa.json", Err: os.ErrDeadlineExceeded},
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: os.ErrNotExist},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_oauth2_403_and_auth_503_transient_dominates",
			err: errors.Join(
				&oauth2.RetrieveError{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
				&auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusServiceUnavailable}},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_auth_503_and_oauth2_403_transient_dominates",
			err: errors.Join(
				&auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusServiceUnavailable}},
				&oauth2.RetrieveError{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_googleapi_403_and_auth_503_transient_dominates",
			err: errors.Join(
				&googleapi.Error{Code: stdhttp.StatusForbidden, Message: "Forbidden"},
				&auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusServiceUnavailable}},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_auth_503_and_googleapi_403_transient_dominates",
			err: errors.Join(
				&auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusServiceUnavailable}},
				&googleapi.Error{Code: stdhttp.StatusForbidden, Message: "Forbidden"},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "errors_join_scheme_mismatch_and_unexpected_eof_transient_dominates",
			err:       errors.Join(stdhttp.ErrSchemeMismatch, io.ErrUnexpectedEOF),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "errors_join_unexpected_eof_and_scheme_mismatch_transient_dominates",
			err:       errors.Join(io.ErrUnexpectedEOF, stdhttp.ErrSchemeMismatch),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name: "fmt_wrapped_errors_join_503_and_close_path_error_transient_dominates",
			err: fmt.Errorf("preparing destination: %w", errors.Join(
				&googleapi.Error{Code: stdhttp.StatusServiceUnavailable, Message: "backend unavailable"},
				fmt.Errorf("closing BigQuery metadata client: %w", &fs.PathError{Op: "close", Path: "/etc/creds.json", Err: fs.ErrClosed}),
			)),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "grpc_unauthenticated_plain_stays_retryable_auth",
			err:       status.Error(codes.Unauthenticated, "Request had invalid authentication credentials."),
			wantPerm:  false,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "grpc_unauthenticated_universe_domain_mismatch_permanent_auth",
			err:       status.Errorf(codes.Unauthenticated, "transport: per-RPC creds failed due to error: the configured universe domain (%q) does not match the universe domain found in the credentials (%q)", "apis-tpclp.goog", "googleapis.com"),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "grpc_unauthenticated_wrapping_cred_url_parse_error_permanent_auth",
			err: unauthenticatedWrappedErr{
				inner: fmt.Errorf("credentials: unable to create impersonation request: %w", &url.Error{
					Op:  "parse",
					URL: "://bad-token-uri",
					Err: errors.New("missing protocol scheme"),
				}),
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "oauth2_400_temporarily_unavailable_stays_retryable_unavailable",
			err: &oauth2.RetrieveError{
				Response:  &stdhttp.Response{StatusCode: stdhttp.StatusBadRequest},
				ErrorCode: "temporarily_unavailable",
				Body:      []byte(`{"error":"temporarily_unavailable"}`),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "oauth2_400_slow_down_stays_retryable_quota",
			err: &oauth2.RetrieveError{
				Response:  &stdhttp.Response{StatusCode: stdhttp.StatusBadRequest},
				ErrorCode: "slow_down",
				Body:      []byte(`{"error":"slow_down"}`),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name: "oauth2_400_server_error_stays_retryable_unavailable",
			err: &oauth2.RetrieveError{
				Response:  &stdhttp.Response{StatusCode: stdhttp.StatusBadRequest},
				ErrorCode: "server_error",
				Body:      []byte(`{"error":"server_error"}`),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "auth_error_400_temporarily_unavailable_body_stays_retryable_unavailable",
			err: &auth.Error{
				Response: &stdhttp.Response{StatusCode: stdhttp.StatusBadRequest},
				Body:     []byte(`{"error":"temporarily_unavailable"}`),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "auth_error_400_slow_down_body_stays_retryable_quota",
			err: &auth.Error{
				Response: &stdhttp.Response{StatusCode: stdhttp.StatusBadRequest},
				Body:     []byte(`{"error":"slow_down"}`),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "credentials_400_temporarily_unavailable_stays_retryable_unavailable",
			err:       errors.New(`credentials: status code 400: {"error":"temporarily_unavailable","error_description":"try again"}`),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "credentials_400_slow_down_stays_retryable_quota",
			err:       errors.New(`credentials: status code 400: {"error":"slow_down"}`),
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "credentials_400_server_error_stays_retryable_unavailable",
			err:       errors.New(`credentials: status code 400: {"error":"server_error"}`),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "credentials_400_invalid_grant_remains_permanent",
			err:       errors.New(`credentials: status code 400: {"error":"invalid_grant"}`),
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name: "oauth2_400_invalid_client_remains_permanent",
			err: &oauth2.RetrieveError{
				Response:  &stdhttp.Response{StatusCode: stdhttp.StatusBadRequest},
				ErrorCode: "invalid_client",
				Body:      []byte(`{"error":"invalid_client"}`),
			},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "table_name_universe_domain_logs_with_transient_json_error_stays_retryable",
			err:       fmt.Errorf("reading destination table metadata for tenant-a-proj.otel_a.universe_domain_logs: %w", rawSyntaxErr),
			wantPerm:  false,
			wantLabel: bqi.LabelUnknown,
		},
		{
			name:      "table_name_gdch_service_account_audit_with_transient_json_error_stays_retryable",
			err:       fmt.Errorf("reading destination table metadata for tenant-a-proj.otel_a.gdch_service_account_audit: %w", rawSyntaxErr),
			wantPerm:  false,
			wantLabel: bqi.LabelUnknown,
		},
		{
			name:      "loading_credentials_file_generic_transient_error_stays_retryable",
			err:       fmt.Errorf("loading credentials file %q: upstream transient backend timeout", "/etc/otel/bq-sa.json"),
			wantPerm:  false,
			wantLabel: bqi.LabelUnknown,
		},
		{
			name:      "credentials_503_quoting_impersonate_403_stays_retryable_unavailable",
			err:       errors.New(`credentials: status code 503: upstream proxy said "impersonate: status code 403: denied"`),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "pipeline_compute_received_403_rows_not_metadata_error",
			err:       errors.New("pipeline compute: Received 403 rows from upstream"),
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
		{code: stdhttp.StatusNotFound, wantPerm: true, wantLabel: bqi.LabelAuth},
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

	t.Run("compute_metadata_403_quota_does_not_poison_destNegCache_and_recovers_on_next_batch", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		exp := newExporter(t, nil)
		router := exp.router.(*fakeSignalRouter)
		validMD, _, mdErr := exp.destinationMetadata()
		require.NoError(t, mdErr)

		quotaJSON := `{"error":{"code":403,"status":"RESOURCE_EXHAUSTED","message":"quota exceeded"}}`
		var metaCalls atomic.Int32
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onTableMetadata: func(string) (*bq.TableMetadata, error) {
					if metaCalls.Add(1) == 1 {
						return nil, &url.Error{
							Op:  "Get",
							URL: "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
							Err: fmt.Errorf("compute: Received 403 `%s`", quotaJSON),
						}
					}
					return validMD, nil
				},
			}, nil
		}

		err1 := exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
		require.Error(t, err1)
		assert.False(t, consumererror.IsPermanent(err1), "compute metadata 403 quota must remain retryable: %v", err1)
		perm, label := classifyDestinationPrepareError(err1)
		assert.False(t, perm, "compute metadata 403 quota must not be permanent: %v", err1)
		assert.Equal(t, bqi.LabelQuota, label)

		exp.destReadyMu.Lock()
		_, cached := exp.destNegCache[dest]
		exp.destReadyMu.Unlock()
		require.False(t, cached, "compute metadata 403 quota must not poison destNegCache")

		require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
		assert.Equal(t, int32(2), metaCalls.Load(), "next batch must retry destination preparation and succeed")

		exp.destReadyMu.Lock()
		ready := exp.destReady[dest]
		exp.destReadyMu.Unlock()
		assert.True(t, ready)

		assert.Equal(t, 1, router.batchCount(dest), "recovered batch must append rows")
		assert.Equal(t, 1, router.rowCount(dest), "recovered batch must deliver 1 span row")
	})

	t.Run("transient_503_with_close_fs_path_error_logs_warn_and_recovers_without_poisoning_destNegCache", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		core, recorded := observer.New(zap.WarnLevel)
		settings := componenttest.NewNopTelemetrySettings()
		settings.Logger = zap.New(core)

		cfg := routingTestConfig(false, false)
		require.NoError(t, cfg.Validate())
		exp, err := newTracesExporter(settings, cfg)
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

		router := exp.router.(*fakeSignalRouter)
		validMD, _, mdErr := exp.destinationMetadata()
		require.NoError(t, mdErr)

		var metaCalls atomic.Int32
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onTableMetadata: func(string) (*bq.TableMetadata, error) {
					if metaCalls.Add(1) == 1 {
						return nil, &googleapi.Error{Code: stdhttp.StatusServiceUnavailable, Message: "backend unavailable"}
					}
					return validMD, nil
				},
				onClose: func() error {
					if metaCalls.Load() == 1 {
						return &fs.PathError{Op: "close", Path: "/etc/otel/bq-sa.json", Err: fs.ErrClosed}
					}
					return nil
				},
			}, nil
		}

		err1 := exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
		require.Error(t, err1)
		assert.False(t, consumererror.IsPermanent(err1), "transient 503 with close PathError must stay retryable: %v", err1)
		perm, label := classifyDestinationPrepareError(err1)
		assert.False(t, perm, "transient 503 with close PathError must not be permanent: %v", err1)
		assert.Equal(t, bqi.LabelUnavailable, label)
		assert.False(t, errors.Is(err1, fs.ErrClosed), "teardown closeErr must be logged rather than joined onto prepareErr")

		warnLogs := recorded.FilterMessage("closing BigQuery metadata client failed").All()
		require.Len(t, warnLogs, 1, "teardown closeErr must be logged at Warn")
		assert.Equal(t, zap.WarnLevel, warnLogs[0].Level)

		exp.destReadyMu.Lock()
		_, cached := exp.destNegCache[dest]
		exp.destReadyMu.Unlock()
		require.False(t, cached, "teardown closeErr alongside transient 503 must not poison destNegCache")

		require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
		assert.Equal(t, int32(2), metaCalls.Load(), "next batch must retry destination preparation and succeed")

		exp.destReadyMu.Lock()
		ready := exp.destReady[dest]
		exp.destReadyMu.Unlock()
		assert.True(t, ready)

		assert.Equal(t, 1, router.batchCount(dest), "recovered batch must append rows")
		assert.Equal(t, 1, router.rowCount(dest), "recovered batch must deliver 1 span row")
	})

	t.Run("directory_and_oversized_credentials_file_latch_destNegCache", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(t *testing.T, path string)
		}{
			{
				name: "directory_path",
				mutate: func(t *testing.T, path string) {
					t.Helper()
					require.NoError(t, os.Remove(path))
					require.NoError(t, os.Mkdir(path, 0o700))
				},
			},
			{
				name: "oversized_file",
				mutate: func(t *testing.T, path string) {
					t.Helper()
					require.NoError(t, os.WriteFile(path, bytes.Repeat([]byte{' '}, maxCredentialsFileBytes+1), 0o600))
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				credPath := filepath.Join(t.TempDir(), "creds.json")
				require.NoError(t, os.WriteFile(credPath, []byte(`{"type":"service_account"}`), 0o600))

				origAdmin := newDestinationAdmin
				t.Cleanup(func() { newDestinationAdmin = origAdmin })

				var adminCalls atomic.Int32
				newDestinationAdmin = func(context.Context, string, string, ...option.ClientOption) (destinationAdmin, error) {
					adminCalls.Add(1)
					return &routingFakeAdmin{key: dest.Project + "." + dest.Dataset}, nil
				}

				exp := newExporter(t, func(cfg *Config) {
					cfg.Credentials.JSON = ""
					cfg.Credentials.File = credPath
				})
				tc.mutate(t, credPath)

				err1 := exp.ensureRoutedDestination(context.Background(), dest)
				require.Error(t, err1)
				perm, label := classifyDestinationPrepareError(err1)
				assert.True(t, perm, "%s must classify permanent: %v", tc.name, err1)
				assert.Equal(t, bqi.LabelAuth, label)
				assert.Zero(t, adminCalls.Load())

				exp.destReadyMu.Lock()
				_, cached := exp.destNegCache[dest]
				exp.destReadyMu.Unlock()
				require.True(t, cached, "%s must populate destNegCache", tc.name)
			})
		}
	})

	t.Run("table_names_containing_credential_keywords_do_not_poison_destNegCache_on_transient_error", func(t *testing.T) {
		var rawSyntaxErr *json.SyntaxError
		require.ErrorAs(t, json.Unmarshal([]byte("<html>502 Bad Gateway</html>"), new(map[string]any)), &rawSyntaxErr)

		for _, tableName := range []string{"universe_domain_logs", "gdch_service_account_audit"} {
			t.Run(tableName, func(t *testing.T) {
				tableDest := bqi.DestinationKey{
					Project: "tenant-a-proj",
					Dataset: "otel_a",
					Table:   tableName,
				}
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
								return nil, rawSyntaxErr
							}
							return validMD, nil
						},
					}, nil
				}

				err1 := exp.ensureRoutedDestination(context.Background(), tableDest)
				require.Error(t, err1)
				perm, label := classifyDestinationPrepareError(err1)
				assert.False(t, perm, "table %s with transient JSON error must stay retryable: %v", tableName, err1)
				assert.Equal(t, bqi.LabelUnknown, label)

				exp.destReadyMu.Lock()
				_, cached := exp.destNegCache[tableDest]
				exp.destReadyMu.Unlock()
				require.False(t, cached, "table %s must not poison destNegCache", tableName)

				require.NoError(t, exp.ensureRoutedDestination(context.Background(), tableDest))
				assert.Equal(t, int32(2), metaCalls.Load())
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
		{
			name: "grpc_per_rpc_creds_unauthenticated_wrapping_impersonate_403_does_not_defer",
			err:  status.Errorf(codes.Unauthenticated, "transport: per-RPC creds failed due to error: %v", "impersonate: status code 403: "+iamDeniedBody),
			want: false,
		},
		{
			name: "grpc_per_rpc_creds_unauthenticated_wrapping_credentials_403_does_not_defer",
			err:  status.Errorf(codes.Unauthenticated, "transport: per-RPC creds failed due to error: %v", "credentials: status code 403: "+iamDeniedBody),
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isPermissionDeniedRead(tc.err))
		})
	}

	t.Run("grpc_per_rpc_creds_auth_403_is_auth_token_carrier", func(t *testing.T) {
		err := status.Errorf(codes.Unauthenticated, "transport: per-RPC creds failed due to error: %v", "impersonate: status code 403: denied")
		assert.True(t, isAuthTokenCarrierError(err))
		assert.False(t, isPermissionDeniedRead(err))
		assert.False(t, isAuthTokenCarrierError(status.Error(codes.PermissionDenied, "impersonate: status code 403: quoted in BQ error")))
	})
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
		{
			name: "grpc_per_rpc_creds_unauthenticated_wrapping_impersonate_403",
			err:  status.Errorf(codes.Unauthenticated, "transport: per-RPC creds failed due to error: %v", `impersonate: status code 403: {"error":{"code":403,"status":"PERMISSION_DENIED"}}`),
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

	for _, tc := range []struct {
		name        string
		contentType string
		body        string
		wantPerm    bool
		wantLabel   string
	}{
		{
			name:        "sts_form_urlencoded_400_temporarily_unavailable_recovers",
			contentType: "application/x-www-form-urlencoded",
			body:        "error=temporarily_unavailable&error_description=transient+upstream+blip",
			wantPerm:    false,
			wantLabel:   bqi.LabelUnavailable,
		},
		{
			name:        "sts_text_plain_400_slow_down_recovers",
			contentType: "text/plain; charset=utf-8",
			body:        "error=slow_down&error_description=back+off",
			wantPerm:    false,
			wantLabel:   bqi.LabelQuota,
		},
		{
			name:        "sts_form_urlencoded_400_server_error_recovers",
			contentType: "application/x-www-form-urlencoded; charset=utf-8",
			body:        "error=server_error&error_description=upstream+error",
			wantPerm:    false,
			wantLabel:   bqi.LabelUnavailable,
		},
		{
			name:        "sts_form_urlencoded_400_invalid_grant_latches_destNegCache",
			contentType: "application/x-www-form-urlencoded",
			body:        "error=invalid_grant&error_description=revoked",
			wantPerm:    true,
			wantLabel:   bqi.LabelInvalidArgument,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stsHits, bqHits atomic.Int32
			stsSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
				if stsHits.Add(1) == 1 || tc.wantPerm {
					w.Header().Set("Content-Type", tc.contentType)
					w.WriteHeader(stdhttp.StatusBadRequest)
					_, _ = w.Write([]byte(tc.body))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"sts-ok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`))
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
			perm, label := classifyDestinationPrepareError(err1)
			assert.Equal(t, tc.wantPerm, perm, "unexpected permanence for %s: %v", tc.name, err1)
			assert.Equal(t, tc.wantLabel, label, "unexpected label for %s: %v", tc.name, err1)
			assert.Zero(t, bqHits.Load())

			exp.destReadyMu.Lock()
			_, cached := exp.destNegCache[dest]
			exp.destReadyMu.Unlock()
			assert.Equal(t, tc.wantPerm, cached, "destNegCache mismatch for %s", tc.name)

			if !tc.wantPerm {
				require.NoError(t, exp.ensureRoutedDestination(context.Background(), dest))
				assert.Equal(t, int32(2), stsHits.Load())
				assert.Equal(t, int32(2), bqHits.Load())
			}
		})
	}

	t.Run("authorized_user_form_urlencoded_400_temporarily_unavailable_recovers", func(t *testing.T) {
		var tokHits atomic.Int32
		tokSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
			if tokHits.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
				w.WriteHeader(stdhttp.StatusBadRequest)
				_, _ = w.Write([]byte("error=temporarily_unavailable&error_description=try+again"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"au-ok","token_type":"Bearer","expires_in":3600}`))
		}))
		t.Cleanup(tokSrv.Close)

		credJSON := `{
			"type": "authorized_user",
			"client_id": "test-client-id",
			"client_secret": "test-client-secret",
			"refresh_token": "test-refresh-token"
		}`
		creds, err := credentials.NewCredentialsFromJSON(credentials.AuthorizedUser, []byte(credJSON), &credentials.DetectOptions{
			TokenURL: tokSrv.URL,
			Client:   tokSrv.Client(),
		})
		require.NoError(t, err)

		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		exp := newRoutedExporter(t, "http://127.0.0.1:1", false, nil)
		validMD, _, mdErr := exp.destinationMetadata()
		require.NoError(t, mdErr)

		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onDatasetMetadata: func(ctx context.Context) (*bq.DatasetMetadata, error) {
					if _, tokErr := creds.Token(ctx); tokErr != nil {
						return nil, tokErr
					}
					return &bq.DatasetMetadata{Location: "US"}, nil
				},
				onTableMetadata: func(string) (*bq.TableMetadata, error) {
					return validMD, nil
				},
			}, nil
		}

		err1 := exp.ensureRoutedDestination(context.Background(), dest)
		require.Error(t, err1)
		perm, label := classifyDestinationPrepareError(err1)
		assert.False(t, perm, "authorized_user form-urlencoded temporarily_unavailable must stay retryable: %v", err1)
		assert.Equal(t, bqi.LabelUnavailable, label)
		verdict := bqi.ClassifyClientError(err1)
		assert.Equal(t, bqi.Retryable, verdict.Class)
		assert.Equal(t, bqi.LabelUnavailable, verdict.Label)

		exp.destReadyMu.Lock()
		_, cached := exp.destNegCache[dest]
		exp.destReadyMu.Unlock()
		assert.False(t, cached, "authorized_user transient 400 must not poison destNegCache")

		require.NoError(t, exp.ensureRoutedDestination(context.Background(), dest))
		assert.Equal(t, int32(2), tokHits.Load())
	})

	t.Run("credential_url_parse_errors_latch_destNegCache_end_to_end", func(t *testing.T) {
		subjectPath := filepath.Join(t.TempDir(), "subject-token")
		writePrivateFile(t, subjectPath, []byte("subject"))

		type urlParsePayload struct {
			name    string
			body    func(sourceSTSURL string) string
			wantSub string
		}
		payloads := []urlParsePayload{
			{
				name: "external_account_bad_token_url",
				body: func(string) string {
					return fmt.Sprintf(`{
						"type": "external_account",
						"audience": "test-audience",
						"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
						"token_url": "://bad-token-url",
						"credential_source": {"file": %q}
					}`, subjectPath)
				},
				wantSub: `parse "://bad-token-url"`,
			},
			{
				name: "external_account_bad_credential_source_url",
				body: func(sourceSTSURL string) string {
					return fmt.Sprintf(`{
						"type": "external_account",
						"audience": "test-audience",
						"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
						"token_url": %q,
						"credential_source": {"url": "://bad-source-url"}
					}`, sourceSTSURL)
				},
				wantSub: `parse "://bad-source-url"`,
			},
			{
				name: "external_account_authorized_user_bad_token_url",
				body: func(string) string {
					return `{
						"type": "external_account_authorized_user",
						"audience": "test-audience",
						"refresh_token": "test-refresh",
						"token_url": "://bad-eaau-url",
						"client_id": "test-client",
						"client_secret": "test-secret"
					}`
				},
				wantSub: `parse "://bad-eaau-url"`,
			},
			{
				name: "impersonated_service_account_bad_impersonation_url",
				body: func(sourceSTSURL string) string {
					return fmt.Sprintf(`{
						"type": "impersonated_service_account",
						"service_account_impersonation_url": "://bad-imp-url",
						"source_credentials": {
							"type": "external_account",
							"audience": "test-audience",
							"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
							"token_url": %q,
							"credential_source": {"file": %q}
						}
					}`, sourceSTSURL, subjectPath)
				},
				wantSub: `parse "://bad-imp-url"`,
			},
		}

		modes := []string{"rotated_file", "lazy_adc", "inline_json"}
		for _, mode := range modes {
			for _, tc := range payloads {
				t.Run(mode+"_"+tc.name, func(t *testing.T) {
					var sourceHits, bqHits atomic.Int32
					sourceSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
						sourceHits.Add(1)
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"access_token":"source-token","token_type":"Bearer","expires_in":3600}`))
					}))
					t.Cleanup(sourceSrv.Close)
					bqSrv := newBQServer(t, &bqHits)
					credJSON := tc.body(sourceSrv.URL)

					var credPath string
					var exp *tracesExporter
					switch mode {
					case "rotated_file":
						credPath = filepath.Join(t.TempDir(), "creds.json")
						writePrivateFile(t, credPath, []byte(`{"type":"service_account"}`))
						exp = newRoutedExporter(t, bqSrv.URL, false, func(cfg *Config) {
							cfg.Credentials.File = credPath
						})
						writePrivateFile(t, credPath, []byte(credJSON))
					case "lazy_adc":
						credPath = filepath.Join(t.TempDir(), "adc.json")
						writePrivateFile(t, credPath, []byte(credJSON))
						t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credPath)
						exp = newRoutedExporter(t, bqSrv.URL, false, func(cfg *Config) {
							cfg.Quarantine.Enabled = false
						})
					case "inline_json":
						exp = newRoutedExporter(t, bqSrv.URL, false, func(cfg *Config) {
							cfg.Credentials.JSON = configopaque.String(credJSON)
						})
					}

					err1 := exp.ensureRoutedDestination(context.Background(), dest)
					require.Error(t, err1)
					assert.Contains(t, err1.Error(), tc.wantSub)
					perm, label := classifyDestinationPrepareError(err1)
					assert.True(t, perm, "%s %s must classify permanent: %v", mode, tc.name, err1)
					assert.Equal(t, bqi.LabelAuth, label)
					assert.Equal(t, bqi.Verdict{Class: bqi.Permanent, Owner: bqi.OwnerExporter, Label: bqi.LabelAuth}, bqi.ClassifyClientError(err1))
					assert.Zero(t, bqHits.Load(), "must not reach BigQuery when credential URL parse fails")

					exp.destReadyMu.Lock()
					_, cached := exp.destNegCache[dest]
					deferred := exp.destDeferred[dest]
					exp.destReadyMu.Unlock()
					require.True(t, cached, "%s %s must latch destNegCache", mode, tc.name)
					assert.False(t, deferred, "%s %s must not defer", mode, tc.name)

					hitsBeforeSecond := sourceHits.Load()
					err2 := exp.ensureRoutedDestination(context.Background(), dest)
					require.Error(t, err2)
					assert.Equal(t, hitsBeforeSecond, sourceHits.Load(), "second call must hit destNegCache without re-invoking token minting")
					assert.Zero(t, bqHits.Load(), "second call must hit destNegCache without reaching BigQuery")
				})
			}
		}
	})
}

type routingSingleChainAPIErrorWrapper struct {
	apiErr *apierror.APIError
	inner  error
}

func (e *routingSingleChainAPIErrorWrapper) Error() string {
	return e.apiErr.Error() + ": " + e.inner.Error()
}

func (e *routingSingleChainAPIErrorWrapper) Unwrap() error { return e.inner }

func (e *routingSingleChainAPIErrorWrapper) As(target any) bool {
	if out, ok := target.(**apierror.APIError); ok {
		*out = e.apiErr
		return true
	}
	return false
}

type unauthenticatedWrappedErr struct {
	inner error
}

func (e unauthenticatedWrappedErr) Error() string {
	return "rpc error: code = Unauthenticated desc = " + e.inner.Error()
}

func (e unauthenticatedWrappedErr) Unwrap() error { return e.inner }

func (e unauthenticatedWrappedErr) GRPCStatus() *status.Status {
	return status.New(codes.Unauthenticated, e.inner.Error())
}

type stubRoutingNetErr struct {
	timeout bool
}

func (e stubRoutingNetErr) Error() string   { return "stub routing net error" }
func (e stubRoutingNetErr) Timeout() bool   { return e.timeout }
func (e stubRoutingNetErr) Temporary() bool { return true }

func TestClassifyDestinationPrepareErrorStructuredGuardsAndRotations(t *testing.T) {
	t.Run("structured_api_and_grpc_errors_ignore_embedded_auth_text", func(t *testing.T) {
		bqQuotaMsg := `Access Denied: credentials: status code 403: {"error":{"status":"RESOURCE_EXHAUSTED"}}`
		apiErr403, ok := apierror.FromError(&googleapi.Error{Code: stdhttp.StatusForbidden, Message: "credentials: status code 403: denied"})
		require.True(t, ok)
		parsedAPI403, ok := apierror.ParseError(&googleapi.Error{Code: stdhttp.StatusForbidden, Message: "Access Denied"}, false)
		require.True(t, ok)
		parsedAPI503, ok := apierror.ParseError(&googleapi.Error{Code: stdhttp.StatusServiceUnavailable, Message: "backend unavailable"}, false)
		require.True(t, ok)
		quotaAuth403 := &auth.Error{
			Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden},
			Body:     []byte(`{"error":{"code":403,"status":"RESOURCE_EXHAUSTED","message":"quota"}}`),
		}
		permAuth403 := &auth.Error{
			Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden},
			Body:     []byte(`{"error":{"code":403,"status":"PERMISSION_DENIED"}}`),
		}

		cases := []struct {
			name            string
			err             error
			wantPerm        bool
			wantLabel       string
			wantAuthCarrier bool
			wantPermRead    bool
		}{
			{
				name:            "grpc_unavailable_quoting_credentials_403_stays_retryable_unavailable",
				err:             status.Error(codes.Unavailable, "upstream rpc failed: credentials: status code 403: denied"),
				wantPerm:        false,
				wantLabel:       bqi.LabelUnavailable,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "bq_error_ptr_unknown_reason_quoting_credentials_403_stays_retryable_unknown",
				err:             &bq.Error{Reason: "customUnknown", Message: "credentials: status code 403: denied"},
				wantPerm:        false,
				wantLabel:       bqi.LabelUnknown,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "bq_error_val_unknown_reason_quoting_credentials_403_stays_retryable_unknown",
				err:             bq.Error{Reason: "customUnknown", Message: "credentials: status code 403: denied"},
				wantPerm:        false,
				wantLabel:       bqi.LabelUnknown,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "googleapi_403_quoting_auth_quota_body_stays_permanent_permission",
				err:             &googleapi.Error{Code: stdhttp.StatusForbidden, Message: bqQuotaMsg},
				wantPerm:        true,
				wantLabel:       bqi.LabelPermission,
				wantAuthCarrier: false,
				wantPermRead:    true,
			},
			{
				name:            "apierror_403_quoting_credentials_403_not_auth_carrier",
				err:             apiErr403,
				wantPerm:        true,
				wantLabel:       bqi.LabelPermission,
				wantAuthCarrier: false,
				wantPermRead:    true,
			},
			{
				name:            "grpc_permission_denied_quoting_credentials_403_not_auth_carrier",
				err:             status.Error(codes.PermissionDenied, "credentials: status code 403: denied"),
				wantPerm:        true,
				wantLabel:       bqi.LabelPermission,
				wantAuthCarrier: false,
				wantPermRead:    true,
			},
			{
				name:            "googleapi_403_rateLimitExceeded_joined_with_url_error_stays_retryable_quota",
				err:             errors.Join(&googleapi.Error{Code: stdhttp.StatusForbidden, Errors: []googleapi.ErrorItem{{Reason: "rateLimitExceeded"}}}, &url.Error{Op: "Get", URL: "https://bigquery.googleapis.com", Err: errors.New("wrapped")}),
				wantPerm:        false,
				wantLabel:       bqi.LabelQuota,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "outer_credentials_503_quoting_metadata_403_stays_retryable_unavailable",
				err:             errors.New("credentials: status code 503: upstream metadata: compute: Received 403 `Forbidden`"),
				wantPerm:        false,
				wantLabel:       bqi.LabelUnavailable,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "outer_metadata_503_quoting_impersonate_403_stays_retryable_unavailable",
				err:             errors.New("compute: Received 503 `impersonate: status code 403: denied`"),
				wantPerm:        false,
				wantLabel:       bqi.LabelUnavailable,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "outer_metadata_403_quoting_impersonate_quota_json_stays_permanent_permission",
				err:             errors.New("compute: Received 403 `upstream: impersonate: status code 403: {\"error\":{\"status\":\"RESOURCE_EXHAUSTED\"}}`"),
				wantPerm:        true,
				wantLabel:       bqi.LabelPermission,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "outer_metadata_400_quoting_credentials_slow_down_stays_permanent_invalid_argument",
				err:             errors.New("compute: Received 400 `upstream: credentials: status code 400: {\"error\":\"slow_down\"}`"),
				wantPerm:        true,
				wantLabel:       bqi.LabelInvalidArgument,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "bq_error_ptr_unknown_reason_quoting_cred_config_msg_stays_retryable_unknown",
				err:             &bq.Error{Reason: "customUnknown", Message: "Query failed: unknown credential type: custom"},
				wantPerm:        false,
				wantLabel:       bqi.LabelUnknown,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "bq_error_val_unknown_reason_quoting_cred_config_msg_stays_retryable_unknown",
				err:             bq.Error{Reason: "customUnknown", Message: "Query failed: unknown credential type: custom"},
				wantPerm:        false,
				wantLabel:       bqi.LabelUnknown,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "grpc_unknown_quoting_cred_config_msg_stays_retryable_unknown",
				err:             status.Error(codes.Unknown, "upstream error: unknown credential type: custom"),
				wantPerm:        false,
				wantLabel:       bqi.LabelUnknown,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "bq_error_ptr_joined_with_cred_url_parse_stays_retryable_unknown",
				err:             errors.Join(&bq.Error{Reason: "customUnknown", Message: "server failure"}, fmt.Errorf("credentials: failed to properly build http request: %w", &url.Error{Op: "parse", URL: "://bad", Err: errors.New("missing protocol scheme")})),
				wantPerm:        false,
				wantLabel:       bqi.LabelUnknown,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "credentials_403_quota_body_quoting_impersonate_403_stays_retryable_quota",
				err:             errors.New(`credentials: status code 403: {"error":{"code":403,"status":"RESOURCE_EXHAUSTED","message":"impersonate: status code 403: quota"}}`),
				wantPerm:        false,
				wantLabel:       bqi.LabelQuota,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "compute_metadata_403_quota_body_stays_retryable_quota",
				err:             errors.New("compute: Received 403 `{\"error\":{\"code\":403,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"quota\"}}`"),
				wantPerm:        false,
				wantLabel:       bqi.LabelQuota,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "compute_metadata_403_nested_quota_string_stays_permanent_permission",
				err:             errors.New("compute: Received 403 `{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"{\\\"error\\\":{\\\"status\\\":\\\"RESOURCE_EXHAUSTED\\\"}}\"}}`"),
				wantPerm:        true,
				wantLabel:       bqi.LabelPermission,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "joined_auth_403_and_grpc_unavailable_is_auth_carrier_and_retryable",
				err:             errors.Join(&auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}}, status.Error(codes.Unavailable, "transient")),
				wantPerm:        false,
				wantLabel:       bqi.LabelUnavailable,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "joined_grpc_unavailable_and_auth_403_is_auth_carrier_and_retryable",
				err:             errors.Join(status.Error(codes.Unavailable, "transient"), &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}}),
				wantPerm:        false,
				wantLabel:       bqi.LabelUnavailable,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "single_chain_apierror_403_wrapping_quota_auth_403_stays_permanent_permission",
				err:             &routingSingleChainAPIErrorWrapper{apiErr: parsedAPI403, inner: quotaAuth403},
				wantPerm:        true,
				wantLabel:       bqi.LabelPermission,
				wantAuthCarrier: false,
				wantPermRead:    true,
			},
			{
				name:            "single_chain_apierror_503_wrapping_perm_auth_403_uses_api_503_retryable",
				err:             &routingSingleChainAPIErrorWrapper{apiErr: parsedAPI503, inner: permAuth403},
				wantPerm:        false,
				wantLabel:       bqi.LabelUnavailable,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "joined_apierror_403_and_quota_auth_403_stays_retryable_quota",
				err:             errors.Join(parsedAPI403, quotaAuth403),
				wantPerm:        false,
				wantLabel:       bqi.LabelQuota,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "joined_quota_auth_403_and_apierror_403_stays_retryable_quota",
				err:             errors.Join(quotaAuth403, parsedAPI403),
				wantPerm:        false,
				wantLabel:       bqi.LabelQuota,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "non_timeout_custom_net_error_stays_retryable_connection",
				err:             stubRoutingNetErr{timeout: false},
				wantPerm:        false,
				wantLabel:       bqi.LabelConnection,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "auth_temp_fallback_when_earlier_carrier_has_non_error_status",
				err:             errors.Join(&oauth2.RetrieveError{Response: &stdhttp.Response{StatusCode: stdhttp.StatusOK}}, &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusServiceUnavailable}}),
				wantPerm:        false,
				wantLabel:       bqi.LabelUnavailable,
				wantAuthCarrier: true,
				wantPermRead:    false,
			},
			{
				name:            "permanent_credential_config_gdch_format_version",
				err:             errors.New(`loading credentials file "/etc/gdch.json": credentials: unsupported gdch_service_account format "2"`),
				wantPerm:        true,
				wantLabel:       bqi.LabelAuth,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "permanent_credential_config_impersonated_missing_source",
				err:             errors.New("missing 'source_credentials' field or 'service_account_impersonation_url' in credentials"),
				wantPerm:        true,
				wantLabel:       bqi.LabelAuth,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
			{
				name:            "permanent_credential_config_mtls_universe_domain",
				err:             errors.New(`mTLS client certificate is not supported for universe domain "apis-tpclp.goog"`),
				wantPerm:        true,
				wantLabel:       bqi.LabelAuth,
				wantAuthCarrier: false,
				wantPermRead:    false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				perm, label := classifyDestinationPrepareError(tc.err)
				assert.Equal(t, tc.wantPerm, perm)
				assert.Equal(t, tc.wantLabel, label)
				assert.Equal(t, tc.wantAuthCarrier, isAuthTokenCarrierError(tc.err))
				assert.Equal(t, tc.wantPermRead, isPermissionDeniedRead(tc.err))
			})
		}
	})

	t.Run("rotated_credentials_file_and_lazy_adc_permanent_validation_errors_latch_destNegCache", func(t *testing.T) {
		dest := bqi.DestinationKey{
			Project: "tenant-a-proj",
			Dataset: "otel_a",
			Table:   "spans_a",
		}
		rotatedCases := []struct {
			name string
			body string
		}{
			{name: "impersonated_service_account_missing_source", body: `{"type":"impersonated_service_account"}`},
			{name: "service_account_private_key_type_mismatch", body: `{"type":"service_account","private_key":12345}`},
			{name: "authorized_user_missing_fields", body: `{"type":"authorized_user"}`},
			{name: "external_account_missing_fields", body: `{"type":"external_account"}`},
			{name: "external_account_authorized_user_missing_fields", body: `{"type":"external_account_authorized_user"}`},
			{
				name: "external_account_workforce_pool_user_project_non_workforce",
				body: `{"type":"external_account","audience":"//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/my-pool/providers/my-provider","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":"https://sts.googleapis.com/v1/token","workforce_pool_user_project":"123456789","credential_source":{"file":"/tmp/token"}}`,
			},
		}
		for _, tc := range rotatedCases {
			t.Run("rotated_"+tc.name, func(t *testing.T) {
				credPath := filepath.Join(t.TempDir(), "creds.json")
				require.NoError(t, os.WriteFile(credPath, []byte(`{"type":"service_account"}`), 0o600))

				cfg := routingTestConfig(false, false)
				cfg.Credentials.JSON = ""
				cfg.Credentials.File = credPath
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

				require.NoError(t, os.WriteFile(credPath, []byte(tc.body), 0o600))

				err1 := exp.ensureRoutedDestination(context.Background(), dest)
				require.Error(t, err1)
				perm, label := classifyDestinationPrepareError(err1)
				assert.True(t, perm, "rotated %s must classify permanent: %v", tc.name, err1)
				assert.Equal(t, bqi.LabelAuth, label)
				assert.Equal(t, bqi.Verdict{Class: bqi.Permanent, Owner: bqi.OwnerExporter, Label: bqi.LabelAuth}, bqi.ClassifyClientError(err1))

				exp.destReadyMu.Lock()
				_, cached := exp.destNegCache[dest]
				exp.destReadyMu.Unlock()
				assert.True(t, cached, "rotated %s must latch destNegCache", tc.name)
			})
		}

		lazyADCCases := []struct {
			name string
			body string
		}{
			{name: "impersonated_service_account_missing_source", body: `{"type":"impersonated_service_account"}`},
			{name: "service_account_private_key_type_mismatch", body: `{"type":"service_account","private_key":12345}`},
			{name: "external_account_string_credential_source", body: `{"type":"external_account","credential_source":"bad"}`},
		}
		for _, tc := range lazyADCCases {
			t.Run("lazy_adc_"+tc.name, func(t *testing.T) {
				adcPath := filepath.Join(t.TempDir(), "adc.json")
				require.NoError(t, os.WriteFile(adcPath, []byte(tc.body), 0o600))
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)

				cfg := routingTestConfig(false, false)
				cfg.Credentials.JSON = ""
				cfg.Credentials.File = ""
				cfg.Quarantine.Enabled = false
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

				err1 := exp.ensureRoutedDestination(context.Background(), dest)
				require.Error(t, err1)
				perm, label := classifyDestinationPrepareError(err1)
				assert.True(t, perm, "lazy ADC %s must classify permanent: %v", tc.name, err1)
				assert.Equal(t, bqi.LabelAuth, label)

				exp.destReadyMu.Lock()
				_, cached := exp.destNegCache[dest]
				exp.destReadyMu.Unlock()
				assert.True(t, cached, "lazy ADC %s must latch destNegCache", tc.name)
			})
		}
	})
}

type cyclicRoutingMultiErr struct {
	children []error
}

func (e *cyclicRoutingMultiErr) Error() string   { return "cyclic routing multi error" }
func (e *cyclicRoutingMultiErr) Unwrap() []error { return e.children }

type customRoutingGRPCWrapper struct {
	code codes.Code
	msg  string
	err  error
}

func (e *customRoutingGRPCWrapper) Error() string {
	return e.msg + ": " + e.err.Error()
}

func (e *customRoutingGRPCWrapper) Unwrap() error { return e.err }

func (e *customRoutingGRPCWrapper) GRPCStatus() *status.Status {
	return status.New(e.code, e.msg)
}

func writeValidGDCHTestMaterial(t *testing.T, dir string) (privateKeyPEM, caCertPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	privateKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "gdch-test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	caCertPath = filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(caCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return privateKeyPEM, caCertPath
}

func TestIsPermissionDeniedReadOrderInvarianceAndOuterWrappers(t *testing.T) {
	t.Run("isPermissionDeniedRead_order_invariant_across_joined_permanent_errors", func(t *testing.T) {
		bq403 := &googleapi.Error{Code: stdhttp.StatusForbidden, Message: "Access Denied"}
		bq403Other := &googleapi.Error{Code: stdhttp.StatusForbidden, Message: "Access Denied 2"}

		assert.True(t, isPermissionDeniedRead(errors.Join(bq403, bq403Other)))
		assert.True(t, isPermissionDeniedRead(errors.Join(bq403Other, bq403)))

		nonPermSiblings := []struct {
			name string
			err  error
		}{
			{name: "fs_path_not_exist", err: &fs.PathError{Op: "open", Path: "/etc/creds.json", Err: fs.ErrNotExist}},
			{name: "bq_404_not_found", err: &googleapi.Error{Code: stdhttp.StatusNotFound, Message: "Not found"}},
			{name: "bq_302_redirect", err: &googleapi.Error{Code: stdhttp.StatusFound, Message: "Found"}},
			{name: "perm_cred_config", err: errors.New("credentials: missing 'type' field")},
			{name: "cred_url_parse", err: fmt.Errorf("loading credentials file %q: %w", "/etc/c.json", &url.Error{Op: "parse", URL: "://bad", Err: errors.New("missing protocol scheme")})},
			{name: "auth_403", err: &auth.Error{Response: &stdhttp.Response{StatusCode: stdhttp.StatusForbidden}}},
			{name: "transient_503", err: &googleapi.Error{Code: stdhttp.StatusServiceUnavailable, Message: "Unavailable"}},
		}
		for _, tc := range nonPermSiblings {
			t.Run(tc.name, func(t *testing.T) {
				ab := errors.Join(bq403, tc.err)
				ba := errors.Join(tc.err, bq403)
				assert.False(t, isPermissionDeniedRead(ab), "errors.Join(bq403, %s) must not defer to write-only", tc.name)
				assert.False(t, isPermissionDeniedRead(ba), "errors.Join(%s, bq403) must not defer to write-only", tc.name)
				assert.False(t, isPermissionDeniedRead(fmt.Errorf("reading metadata: %w", ab)), "wrapped (bq403, %s) must not defer", tc.name)
				assert.False(t, isPermissionDeniedRead(fmt.Errorf("reading metadata: %w", ba)), "wrapped (%s, bq403) must not defer", tc.name)
			})
		}
	})

	t.Run("cyclic_multi_error_and_outer_wrappers_around_join", func(t *testing.T) {
		bq403 := &googleapi.Error{Code: stdhttp.StatusForbidden, Message: "Access Denied"}
		cyc := &cyclicRoutingMultiErr{}
		cyc.children = []error{bq403, cyc}

		perm, label := classifyDestinationPrepareError(cyc)
		assert.False(t, perm, "cyclic multi-error must fail open without stack overflow")
		assert.Equal(t, bqi.LabelUnknown, label)
		assert.False(t, isPermissionDeniedRead(cyc))
		assert.False(t, isAuthTokenCarrierError(cyc))

		var syntaxErr1, syntaxErr2 *json.SyntaxError
		_ = errors.As(json.Unmarshal([]byte("{"), new(map[string]any)), &syntaxErr1)
		_ = errors.As(json.Unmarshal([]byte("["), new(map[string]any)), &syntaxErr2)
		permWrappedJoin := wrapPermanentPrepareError(
			bqi.LabelAuth,
			fmt.Errorf("creating BigQuery metadata client for p.d.t: %w", errors.Join(syntaxErr1, syntaxErr2)),
		)
		perm, label = classifyDestinationPrepareError(permWrappedJoin)
		assert.True(t, perm)
		assert.Equal(t, bqi.LabelAuth, label)

		transWrappedJoin := wrapTransientPrepareError(
			bqi.LabelUnavailable,
			errors.Join(bq403, &googleapi.Error{Code: stdhttp.StatusNotFound, Message: "Not found"}),
		)
		perm, label = classifyDestinationPrepareError(transWrappedJoin)
		assert.False(t, perm)
		assert.Equal(t, bqi.LabelUnavailable, label)

		consPermJoin := consumererror.NewPermanent(errors.Join(errors.New("perm_a"), errors.New("perm_b")))
		perm, label = classifyDestinationPrepareError(consPermJoin)
		assert.True(t, perm)
		assert.Equal(t, bqi.LabelUnknown, label)

		gErr403 := &googleapi.Error{Code: stdhttp.StatusForbidden, Message: "Forbidden"}
		gErr403.Wrap(errors.Join(errors.New("e1"), errors.New("e2")))
		perm, label = classifyDestinationPrepareError(gErr403)
		assert.True(t, perm)
		assert.Equal(t, bqi.LabelPermission, label)
		assert.True(t, isPermissionDeniedRead(gErr403))

		grpcJoin := &customRoutingGRPCWrapper{
			code: codes.InvalidArgument,
			msg:  "invalid argument",
			err:  errors.Join(errors.New("e1"), errors.New("e2")),
		}
		perm, label = classifyDestinationPrepareError(grpcJoin)
		assert.True(t, perm)
		assert.Equal(t, bqi.LabelInvalidArgument, label)

		urlParseJoin := fmt.Errorf(
			"loading credentials file %q: %w",
			"/etc/creds.json",
			errors.Join(
				&url.Error{Op: "parse", URL: "://bad-1", Err: errors.New("missing protocol scheme")},
				&url.Error{Op: "parse", URL: "://bad-2", Err: errors.New("missing protocol scheme")},
			),
		)
		perm, label = classifyDestinationPrepareError(urlParseJoin)
		assert.True(t, perm, "outer credential prefix around joined url.Error must stay permanent auth")
		assert.Equal(t, bqi.LabelAuth, label)
	})

	t.Run("rotated_gdch_json_type_mismatch_and_detect_default_vs_bq_rest_decode", func(t *testing.T) {
		dir := t.TempDir()
		privKeyPEM, caCertPath := writeValidGDCHTestMaterial(t, dir)
		gdchBadBody, err := json.Marshal(map[string]any{
			"type":           "gdch_service_account",
			"format_version": 1,
			"private_key":    privKeyPEM,
			"private_key_id": "key-1",
			"name":           "sa-1",
			"project":        "proj-1",
			"token_uri":      "https://sts.example.internal/v1/token",
			"ca_cert_path":   caCertPath,
		})
		require.NoError(t, err)

		credPath := filepath.Join(dir, "gdch.json")
		require.NoError(t, os.WriteFile(credPath, []byte(`{"type":"service_account"}`), 0o600))

		cfg := routingTestConfig(false, false)
		cfg.Credentials.JSON = ""
		cfg.Credentials.File = credPath
		cfg.Credentials.STSAudience = "https://bigquery.googleapis.com/"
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

		require.NoError(t, os.WriteFile(credPath, gdchBadBody, 0o600))

		dest := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
		err1 := exp.ensureRoutedDestination(context.Background(), dest)
		require.Error(t, err1)
		perm, label := classifyDestinationPrepareError(err1)
		assert.True(t, perm, "rotated gdch_service_account format_version type mismatch must classify permanent: %v", err1)
		assert.Equal(t, bqi.LabelAuth, label)
		assert.Equal(t, bqi.Verdict{Class: bqi.Permanent, Owner: bqi.OwnerExporter, Label: bqi.LabelAuth}, bqi.ClassifyClientError(err1))

		exp.destReadyMu.Lock()
		_, cached := exp.destNegCache[dest]
		exp.destReadyMu.Unlock()
		assert.True(t, cached, "rotated gdch_service_account type mismatch must latch destNegCache")

		// Real credentials.DetectDefault on service_account private_key type
		// mismatch wrapped in gRPC codes.Unauthenticated must classify permanent.
		adcPath := filepath.Join(dir, "bad_sa.json")
		require.NoError(t, os.WriteFile(adcPath, []byte(`{"type":"service_account","private_key":12345}`), 0o600))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)
		_, detectErr := credentials.DetectDefault(&credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		})
		require.Error(t, detectErr)

		unauthStr := status.Errorf(codes.Unauthenticated, "transport: per-RPC creds failed due to error: %v", detectErr)
		perm, label = classifyDestinationPrepareError(unauthStr)
		assert.True(t, perm, "Unauthenticated wrapping DetectDefault type mismatch must classify permanent: %v", unauthStr)
		assert.Equal(t, bqi.LabelAuth, label)

		perm, label = classifyDestinationPrepareError(unauthenticatedWrappedErr{inner: detectErr})
		assert.True(t, perm)
		assert.Equal(t, bqi.LabelAuth, label)

		// Guard: BigQuery REST HTTP 200 JSON decode error on TableMetadata
		// ({"type":12345}) must stay Retryable / unknown and must NOT latch
		// destNegCache.
		bqSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/tables/") {
				_, _ = w.Write([]byte(`{"type":12345}`))
				return
			}
			_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"tenant-a-proj","datasetId":"otel_a"}}`))
		}))
		t.Cleanup(bqSrv.Close)

		bqClient, err := bq.NewClient(context.Background(), "tenant-a-proj",
			option.WithEndpoint(bqSrv.URL),
			option.WithoutAuthentication(),
			option.WithHTTPClient(bqSrv.Client()),
		)
		require.NoError(t, err)
		t.Cleanup(func() { _ = bqClient.Close() })
		_, mdErr := bqClient.Dataset("otel_a").Table("spans_a").Metadata(context.Background())
		require.Error(t, mdErr)
		wrappedMDErr := fmt.Errorf("reading destination table metadata for tenant-a-proj.otel_a.spans_a: %w", mdErr)
		perm, label = classifyDestinationPrepareError(wrappedMDErr)
		assert.False(t, perm, "BigQuery REST TableMetadata JSON decode error must stay retryable: %v", wrappedMDErr)
		assert.Equal(t, bqi.LabelUnknown, label)
	})

	t.Run("oauth2_400_prose_with_embedded_url_stays_permanent_invalid_argument", func(t *testing.T) {
		for _, err := range []error{
			errors.New("credentials: status code 400: Invalid client_id; see https://auth.example.com/help?section=oauth&error=server_error"),
			errors.New("credentials: status code 400: Invalid client configuration &error=temporarily_unavailable"),
			errors.New("credentials: status code 400: error=temporarily_unavailable&trailing_prose"),
		} {
			perm, label := classifyDestinationPrepareError(err)
			assert.True(t, perm, "prose 400 must stay permanent: %v", err)
			assert.Equal(t, bqi.LabelInvalidArgument, label)
		}
	})
}
