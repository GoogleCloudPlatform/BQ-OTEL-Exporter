// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/googleapis/gax-go/v2/apierror"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/protoadapt"
	"google.golang.org/protobuf/types/known/durationpb"
)

type stubNetTimeoutErr struct{}

func (stubNetTimeoutErr) Error() string   { return "stub network timeout" }
func (stubNetTimeoutErr) Timeout() bool   { return true }
func (stubNetTimeoutErr) Temporary() bool { return true }

func mustStatusWithDetails(t *testing.T, c codes.Code, msg string, details ...protoadapt.MessageV1) error {
	t.Helper()
	st, err := status.New(c, msg).WithDetails(details...)
	if err != nil {
		t.Fatalf("WithDetails: %v", err)
	}
	return st.Err()
}

func mustStatusWithStorageError(t *testing.T, c codes.Code, msg string, seCode storagepb.StorageError_StorageErrorCode) error {
	t.Helper()
	st, err := status.New(c, msg).WithDetails(&storagepb.StorageError{Code: seCode})
	if err != nil {
		t.Fatalf("WithDetails: %v", err)
	}
	return st.Err()
}

// One row per line of the error matrix that Classify implements. Class and
// owner together are the contract: two components retrying the same failure
// would multiply attempts and break the duplicate bound.
func TestClassifyMatrix(t *testing.T) {
	tests := map[string]struct {
		err      error
		class    Class
		owner    Owner
		label    string
		recreate bool
	}{
		"throughput quota exhaustion is retryable": {
			status.Error(codes.ResourceExhausted, throughputQuotaPrefix+" for project x"),
			Retryable, OwnerExporterHelper, LabelQuota, false,
		},
		"concurrent connections quota exhaustion is retryable": {
			status.Error(codes.ResourceExhausted, "Exceeds 'Concurrent connections' quota for project x"),
			Retryable, OwnerExporterHelper, LabelQuota, false,
		},
		"rate limit resource exhaustion is retryable": {
			status.Error(codes.ResourceExhausted, "Rate limit exceeded"),
			Retryable, OwnerExporterHelper, LabelQuota, false,
		},
		"oversize grpc message resource exhaustion is permanent": {
			status.Error(codes.ResourceExhausted, "grpc: received message larger than max (10485760 vs. 10000000)"),
			Permanent, OwnerExporter, LabelQuota, false,
		},
		"oversize request payload resource exhaustion is permanent": {
			status.Error(codes.ResourceExhausted, "Request payload size exceeds the limit: 10485760 bytes."),
			Permanent, OwnerExporter, LabelQuota, false,
		},
		"appendrows request size quota is permanent": {
			status.Error(codes.ResourceExhausted, "Exceeds 'AppendRows request size' quota"),
			Permanent, OwnerExporter, LabelQuota, false,
		},
		"unavailable is retryable": {
			status.Error(codes.Unavailable, "backend down"),
			Retryable, OwnerExporterHelper, LabelUnavailable, false,
		},
		"internal is retryable": {
			status.Error(codes.Internal, "oops"),
			Retryable, OwnerExporterHelper, LabelInternal, false,
		},
		"deadline mid-append is uncertain": {
			status.Error(codes.DeadlineExceeded, "too slow"),
			Uncertain, OwnerExporterHelper, LabelUncertainAck, false,
		},
		"permission denied fails fast": {
			status.Error(codes.PermissionDenied, "nope"),
			Permanent, OwnerExporter, LabelPermission, false,
		},
		"permission denied with RESOURCE_QUOTA_EXCEEDED is retryable quota": {
			mustStatusWithDetails(t, codes.PermissionDenied, "quota exceeded", &errdetails.ErrorInfo{
				Reason: "RESOURCE_QUOTA_EXCEEDED",
				Domain: "bigquery.googleapis.com",
			}),
			Retryable, OwnerExporterHelper, LabelQuota, false,
		},
		"permission denied with QuotaFailure and RetryInfo is retryable quota": {
			mustStatusWithDetails(t, codes.PermissionDenied, "quota exhausted",
				&errdetails.QuotaFailure{Violations: []*errdetails.QuotaFailure_Violation{{Subject: "project:123", Description: "rate limit"}}},
				&errdetails.RetryInfo{RetryDelay: durationpb.New(5 * time.Second)},
			),
			Retryable, OwnerExporterHelper, LabelQuota, false,
		},
		"permission denied with QuotaFailure without RetryInfo stays permanent": {
			mustStatusWithDetails(t, codes.PermissionDenied, "quota exhausted",
				&errdetails.QuotaFailure{Violations: []*errdetails.QuotaFailure_Violation{{Subject: "project:123", Description: "hard limit"}}},
			),
			Permanent, OwnerExporter, LabelPermission, false,
		},
		"permission denied with IAM_PERMISSION_DENIED stays permanent": {
			mustStatusWithDetails(t, codes.PermissionDenied, "denied", &errdetails.ErrorInfo{
				Reason: "IAM_PERMISSION_DENIED",
				Domain: "bigquery.googleapis.com",
			}),
			Permanent, OwnerExporter, LabelPermission, false,
		},
		"credential failure is retryable": {
			status.Error(codes.Unauthenticated, "token expired"),
			Retryable, OwnerExporterHelper, LabelAuth, false,
		},
		"invalid stream triggers one recreate": {
			status.Error(codes.FailedPrecondition, "stream is finalized"),
			Permanent, OwnerExporter, LabelInvalidStream, true,
		},
		"schema mismatch triggers recreate": {
			status.Error(codes.InvalidArgument, "Schema mismatch for field foo"),
			Permanent, OwnerExporter, LabelSchemaMismatch, true,
		},
		"uppercase schema mismatch triggers recreate": {
			status.Error(codes.InvalidArgument, "SCHEMA MISMATCH: field bar type changed"),
			Permanent, OwnerExporter, LabelSchemaMismatch, true,
		},
		"incompatible mid-run schema drift triggers recreate": {
			status.Error(codes.InvalidArgument, "Incompatible schema: missing required field foo"),
			Permanent, OwnerExporter, LabelSchemaMismatch, true,
		},
		"table schema changed mid-run triggers recreate": {
			status.Error(codes.InvalidArgument, "writer descriptor does not match table schema"),
			Permanent, OwnerExporter, LabelSchemaMismatch, true,
		},
		"plain invalid argument is permanent": {
			status.Error(codes.InvalidArgument, "malformed row"),
			Permanent, OwnerExporter, LabelInvalidArgument, false,
		},
		"row-level missing required field stays permanent invalid argument": {
			status.Error(codes.InvalidArgument, "missing required field: timestamp"),
			Permanent, OwnerExporter, LabelInvalidArgument, false,
		},
		"structured StorageError SCHEMA_MISMATCH_EXTRA_FIELDS triggers recreate without schema wording": {
			mustStatusWithStorageError(t, codes.InvalidArgument, "extra fields present", storagepb.StorageError_SCHEMA_MISMATCH_EXTRA_FIELDS),
			Permanent, OwnerExporter, LabelSchemaMismatch, true,
		},
		"structured StorageError INVALID_STREAM_STATE triggers recreate": {
			mustStatusWithStorageError(t, codes.FailedPrecondition, "bad state", storagepb.StorageError_INVALID_STREAM_STATE),
			Permanent, OwnerExporter, LabelInvalidStream, true,
		},
		"structured StorageError STREAM_NOT_FOUND triggers recreate": {
			mustStatusWithStorageError(t, codes.NotFound, "entity not found", storagepb.StorageError_STREAM_NOT_FOUND),
			Permanent, OwnerExporter, LabelInvalidStream, true,
		},
		"structured StorageError STREAM_FINALIZED triggers recreate": {
			mustStatusWithStorageError(t, codes.FailedPrecondition, "closed", storagepb.StorageError_STREAM_FINALIZED),
			Permanent, OwnerExporter, LabelInvalidStream, true,
		},
		"structured StorageError TABLE_NOT_FOUND triggers recreate": {
			mustStatusWithStorageError(t, codes.NotFound, "table missing", storagepb.StorageError_TABLE_NOT_FOUND),
			Permanent, OwnerExporter, LabelInvalidStream, true,
		},
		"structured StorageError OFFSET_OUT_OF_RANGE overrides Schema mismatch message": {
			mustStatusWithStorageError(t, codes.InvalidArgument, "Schema mismatch for field foo", storagepb.StorageError_OFFSET_OUT_OF_RANGE),
			Permanent, OwnerExporter, LabelInvalidArgument, false,
		},
		"structured StorageError STREAM_NOT_FOUND overrides Internal status code": {
			mustStatusWithStorageError(t, codes.Internal, "internal stream failure", storagepb.StorageError_STREAM_NOT_FOUND),
			Permanent, OwnerExporter, LabelInvalidStream, true,
		},
		"structured StorageError STORAGE_ERROR_CODE_UNSPECIFIED falls through to message/code heuristic": {
			mustStatusWithStorageError(t, codes.InvalidArgument, "Schema mismatch for field foo", storagepb.StorageError_STORAGE_ERROR_CODE_UNSPECIFIED),
			Permanent, OwnerExporter, LabelSchemaMismatch, true,
		},
		"structured StorageError CMEK_NOT_PROVIDED is permanent invalid argument": {
			mustStatusWithStorageError(t, codes.InvalidArgument, "cmek missing", storagepb.StorageError_CMEK_NOT_PROVIDED),
			Permanent, OwnerExporter, LabelInvalidArgument, false,
		},
		"structured StorageError KMS_PERMISSION_DENIED is permanent permission": {
			mustStatusWithStorageError(t, codes.PermissionDenied, "kms denied", storagepb.StorageError_KMS_PERMISSION_DENIED),
			Permanent, OwnerExporter, LabelPermission, false,
		},
		"structured StorageError KMS_PERMISSION_DENIED with QuotaFailure and RetryInfo stays permanent permission": {
			mustStatusWithDetails(t, codes.PermissionDenied, "kms denied",
				&storagepb.StorageError{Code: storagepb.StorageError_KMS_PERMISSION_DENIED},
				&errdetails.QuotaFailure{Violations: []*errdetails.QuotaFailure_Violation{{Subject: "project:123", Description: "rate limit"}}},
				&errdetails.RetryInfo{RetryDelay: durationpb.New(5 * time.Second)},
			),
			Permanent, OwnerExporter, LabelPermission, false,
		},
		"structured StorageError KMS_SERVICE_ERROR is retryable unavailable": {
			mustStatusWithStorageError(t, codes.Internal, "kms transient", storagepb.StorageError_KMS_SERVICE_ERROR),
			Retryable, OwnerExporterHelper, LabelUnavailable, false,
		},
		"connection close is retryable": {
			io.EOF, Retryable, OwnerExporterHelper, LabelConnection, false,
		},
		"context deadline is uncertain": {
			context.DeadlineExceeded, Uncertain, OwnerExporterHelper, LabelUncertainAck, false,
		},
		"runtime context cancellation is not mislabeled as shutdown": {
			context.Canceled, Retryable, OwnerExporterHelper, LabelCanceled, false,
		},
		"unknown error is permanent": {
			errors.New("boom"), Permanent, OwnerExporter, LabelUnknown, false,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := Classify(tc.err)
			if got.Class != tc.class {
				t.Errorf("class = %s, want %s", got.Class, tc.class)
			}
			if got.Owner != tc.owner {
				t.Errorf("owner = %s, want %s", got.Owner, tc.owner)
			}
			if got.Label != tc.label {
				t.Errorf("label = %s, want %s", got.Label, tc.label)
			}
			if got.StreamRecreate != tc.recreate {
				t.Errorf("stream recreate = %v, want %v", got.StreamRecreate, tc.recreate)
			}
		})
	}
}

// Every retryable failure must be owned by exporterhelper and every permanent
// one by the exporter. A retryable failure owned in-process would retry
// underneath exporterhelper's own retry and multiply attempts.
func TestRetryOwnershipIsConsistent(t *testing.T) {
	errs := []error{
		status.Error(codes.Unavailable, ""),
		status.Error(codes.Internal, ""),
		status.Error(codes.DeadlineExceeded, ""),
		status.Error(codes.PermissionDenied, ""),
		status.Error(codes.InvalidArgument, ""),
		status.Error(codes.ResourceExhausted, throughputQuotaPrefix),
		status.Error(codes.ResourceExhausted, "Exceeds 'Concurrent connections' quota"),
		status.Error(codes.ResourceExhausted, "grpc: received message larger than max"),
		io.EOF,
		errors.New("x"),
	}
	for _, err := range errs {
		v := Classify(err)
		switch v.Class {
		case Retryable, Uncertain:
			if v.Owner != OwnerExporterHelper {
				t.Errorf("%v is %s but owned by %s; replay must have exactly one owner",
					err, v.Class, v.Owner)
			}
		case Permanent:
			if v.Owner != OwnerExporter {
				t.Errorf("%v is permanent but owned by %s", err, v.Owner)
			}
		}
	}
}

// The hint has to name the permission an operator must grant. "Permission
// denied" alone sends people to the wrong place.
func TestPermissionHintNamesThePermission(t *testing.T) {
	got := PermissionHint("p.d.t")
	for _, want := range []string{"p.d.t", "bigquery.tables.updateData"} {
		if !contains(got, want) {
			t.Errorf("permission hint %q should mention %q", got, want)
		}
	}
}

func TestClassifySubRequestOversizeWithBackpressure(t *testing.T) {
	oversizeErr := status.Error(codes.ResourceExhausted, "Request payload size exceeds the limit: 10485760 bytes.")

	t.Run("multi-row oversize when split can still shrink is retryable", func(t *testing.T) {
		v := ClassifySubRequest(oversizeErr, 4, true)
		if v.Class != Retryable || v.Owner != OwnerExporterHelper || v.Label != LabelOversizeRequest {
			t.Fatalf("ClassifySubRequest(multi-row, canSplitSmaller=true) = %+v, want {Retryable, OwnerExporterHelper, oversize_request}", v)
		}
	})

	t.Run("single-row oversize when split can still shrink stays permanent", func(t *testing.T) {
		v := ClassifySubRequest(oversizeErr, 1, true)
		if v.Class != Permanent || v.Owner != OwnerExporter || v.Label != LabelQuota {
			t.Fatalf("ClassifySubRequest(single-row, canSplitSmaller=true) = %+v, want {Permanent, OwnerExporter, quota_exhausted}", v)
		}
	})

	t.Run("multi-row oversize at floor or with backpressure disabled stays permanent", func(t *testing.T) {
		v := ClassifySubRequest(oversizeErr, 4, false)
		if v.Class != Permanent || v.Owner != OwnerExporter || v.Label != LabelQuota {
			t.Fatalf("ClassifySubRequest(multi-row, canSplitSmaller=false) = %+v, want {Permanent, OwnerExporter, quota_exhausted}", v)
		}
	})

	t.Run("throughput quota exhaustion with backpressure enabled stays quota_exhausted", func(t *testing.T) {
		quotaErr := status.Error(codes.ResourceExhausted, throughputQuotaPrefix+" for project x")
		v := ClassifySubRequest(quotaErr, 4, true)
		if v.Class != Retryable || v.Owner != OwnerExporterHelper || v.Label != LabelQuota {
			t.Fatalf("ClassifySubRequest(throughput quota, enabled) = %+v, want {Retryable, OwnerExporterHelper, quota_exhausted}", v)
		}
	})
}

func TestClassifyUnexpectedEOFAsRetryableConnection(t *testing.T) {
	v := Classify(fmt.Errorf("stream read: %w", io.ErrUnexpectedEOF))
	want := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	if v != want {
		t.Fatalf("Classify(io.ErrUnexpectedEOF) = %+v, want %+v", v, want)
	}
}

// A bare FailedPrecondition names no culprit: it can be the stream, or a
// project, dataset, or encryption-key precondition that no fresh stream can
// satisfy. It earns one fresh stream per failure streak. A stream-scoped
// StorageError detail names the stream, which keeps the ordinary recreate
// verdict however long the streak runs.
func TestClassifyMarksGenericFailedPreconditionSingleRecreate(t *testing.T) {
	tests := map[string]struct {
		err    error
		single bool
	}{
		"bare failed precondition": {
			status.Error(codes.FailedPrecondition, "precondition failed"), true,
		},
		"failed precondition with an unspecified storage error": {
			mustStatusWithStorageError(t, codes.FailedPrecondition, "precondition failed", storagepb.StorageError_STORAGE_ERROR_CODE_UNSPECIFIED), true,
		},
		"stream finalized": {
			mustStatusWithStorageError(t, codes.FailedPrecondition, "closed", storagepb.StorageError_STREAM_FINALIZED), false,
		},
		"invalid stream state": {
			mustStatusWithStorageError(t, codes.FailedPrecondition, "bad state", storagepb.StorageError_INVALID_STREAM_STATE), false,
		},
		"table not found": {
			mustStatusWithStorageError(t, codes.NotFound, "table missing", storagepb.StorageError_TABLE_NOT_FOUND), false,
		},
		"bare not found": {
			status.Error(codes.NotFound, "not found"), false,
		},
		"schema mismatch extra fields": {
			mustStatusWithStorageError(t, codes.InvalidArgument, "extra fields present", storagepb.StorageError_SCHEMA_MISMATCH_EXTRA_FIELDS), false,
		},
		"schema mismatch message": {
			status.Error(codes.InvalidArgument, "Schema mismatch for field foo"), false,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := Classify(tc.err)
			if !got.StreamRecreate {
				t.Fatalf("stream recreate = false, want true")
			}
			if got.SingleRecreate != tc.single {
				t.Fatalf("single recreate = %v, want %v", got.SingleRecreate, tc.single)
			}
		})
	}

	// The single-recreate cap only ever narrows a recreate verdict.
	for _, err := range []error{
		status.Error(codes.PermissionDenied, "nope"),
		status.Error(codes.Unavailable, "down"),
		status.Error(codes.InvalidArgument, "malformed row"),
		mustStatusWithStorageError(t, codes.FailedPrecondition, "cmek missing", storagepb.StorageError_CMEK_NOT_PROVIDED),
		io.EOF,
	} {
		if v := Classify(err); v.SingleRecreate {
			t.Errorf("Classify(%v) = %+v; single recreate without a stream recreation", err, v)
		}
	}
}

func TestClassifyClientErrorHTTP3xxPermanent(t *testing.T) {
	want3xx := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}
	codes3xx := []int{
		http.StatusMultipleChoices,
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusNotModified,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
		399,
	}

	for _, code := range codes3xx {
		parsedAPIErr, ok := apierror.ParseError(&googleapi.Error{
			Code:    code,
			Message: http.StatusText(code),
		}, false)
		if !ok {
			t.Fatalf("apierror.ParseError(HTTP %d) = false, want true", code)
		}

		carriers := []struct {
			name string
			err  error
		}{
			{
				name: "googleapi_error",
				err:  &googleapi.Error{Code: code, Message: http.StatusText(code)},
			},
			{
				name: "wrapped_googleapi_error",
				err:  fmt.Errorf("creating BigQuery Storage Write client: %w", &googleapi.Error{Code: code, Message: http.StatusText(code)}),
			},
			{
				name: "url_error_wrapped_googleapi_error",
				err: &url.Error{
					Op:  "Post",
					URL: "https://bigquery.googleapis.com/upload",
					Err: &googleapi.Error{Code: code, Message: http.StatusText(code)},
				},
			},
			{
				name: "apierror_APIError",
				err:  parsedAPIErr,
			},
			{
				name: "oauth2_RetrieveError",
				err:  &oauth2.RetrieveError{Response: &http.Response{StatusCode: code}},
			},
			{
				name: "auth_Error",
				err:  &auth.Error{Response: &http.Response{StatusCode: code}},
			},
			{
				name: "compute_metadata_text_error",
				err:  fmt.Errorf("compute: Received %d `%s`", code, http.StatusText(code)),
			},
		}

		for _, carrier := range carriers {
			t.Run(fmt.Sprintf("http_%d/%s", code, carrier.name), func(t *testing.T) {
				got := ClassifyClientError(carrier.err)
				if got != want3xx {
					t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", carrier.err, got, want3xx)
				}
			})
		}
	}

	boundaries := []struct {
		name string
		err  error
		want Verdict
	}{
		{
			name: "http_299_below_3xx_stays_retryable_unknown",
			err:  &googleapi.Error{Code: 299, Message: "Non-redirect 2xx"},
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown},
		},
		{
			name: "http_400_bad_request_permanent_invalid_argument",
			err:  &googleapi.Error{Code: http.StatusBadRequest, Message: "Bad Request"},
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument},
		},
		{
			name: "http_503_service_unavailable_retryable_unavailable",
			err:  &googleapi.Error{Code: http.StatusServiceUnavailable, Message: "Service Unavailable"},
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable},
		},
		{
			name: "http_307_joined_with_grpc_unavailable_transient_dominates",
			err: errors.Join(
				&googleapi.Error{Code: http.StatusTemporaryRedirect, Message: "Temporary Redirect"},
				status.Error(codes.Unavailable, "transient"),
			),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable},
		},
		{
			name: "http_307_joined_with_temporary_auth_error_transient_dominates",
			err: errors.Join(
				&googleapi.Error{Code: http.StatusTemporaryRedirect, Message: "Temporary Redirect"},
				&auth.Error{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}},
			),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable},
		},
		{
			name: "http_307_joined_with_permanent_403_stays_permanent_3xx",
			err: errors.Join(
				&googleapi.Error{Code: http.StatusTemporaryRedirect, Message: "Temporary Redirect"},
				&googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"},
			),
			want: want3xx,
		},
	}

	for _, tc := range boundaries {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyClientError(tc.err)
			if got != tc.want {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, tc.want)
			}
		})
	}
}

func TestClassifyClientErrorGoogleHTTPCredentialsBounds(t *testing.T) {
	want := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	const maxCredentialsBytes = 1 << 20

	setupOversized := func(t *testing.T) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "oversized-adc.json")
		if err := os.WriteFile(path, bytes.Repeat([]byte{' '}, maxCredentialsBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	cases := []struct {
		name       string
		makePath   func(t *testing.T) string
		wantSubstr string
	}{
		{
			name:       "directory_credentials_path",
			makePath:   func(t *testing.T) string { return t.TempDir() },
			wantSubstr: "not a regular file",
		},
		{
			name:       "oversized_credentials_file",
			makePath:   setupOversized,
			wantSubstr: "exceeds maximum size",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.makePath(t)
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)
			t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "")
			t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", "")
			t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

			creds, cleanup, err := googlehttp.Credentials(
				credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
				nil,
			)
			if err != nil {
				t.Fatalf("googlehttp.Credentials() unexpected init error: %v", err)
			}
			defer cleanup()

			_, credErr := creds.QuotaProjectID(context.Background())
			if credErr == nil || !contains(credErr.Error(), tc.wantSubstr) {
				t.Fatalf("QuotaProjectID() error = %v, want substring %q", credErr, tc.wantSubstr)
			}
			got := ClassifyClientError(credErr)
			if got != want {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", credErr, got, want)
			}
			var pathErr *fs.PathError
			if !errors.As(credErr, &pathErr) || pathErr == nil || pathErr.Path != path {
				t.Fatalf("QuotaProjectID() error = %v, want *fs.PathError with Path %q", credErr, path)
			}
		})
	}

	t.Run("credentials_file_changed_while_opening", func(t *testing.T) {
		wantRetryable := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
		path := filepath.Join(t.TempDir(), "rotated-adc.json")
		fileChangedErr := fmt.Errorf("reading credentials file: %w", &fs.PathError{
			Op:   "open",
			Path: path,
			Err:  errors.New("file changed while opening"),
		})
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "direct", err: fileChangedErr},
			{
				name: "url_error_wrapped",
				err: &url.Error{
					Op:  "Post",
					URL: "https://oauth2.googleapis.com/token",
					Err: fileChangedErr,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := ClassifyClientError(tc.err)
				if got != wantRetryable {
					t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, wantRetryable)
				}
				var pathErr *fs.PathError
				if !errors.As(tc.err, &pathErr) || pathErr == nil || pathErr.Path != path {
					t.Fatalf("err = %v, want *fs.PathError with Path %q", tc.err, path)
				}
			})
		}
	})
}

func TestSharedErrorClassificationHelpers(t *testing.T) {
	t.Run("ExtractAuthHTTPStatus", func(t *testing.T) {
		code, temp := ExtractAuthHTTPStatus(nil)
		if code != 0 || temp {
			t.Fatalf("ExtractAuthHTTPStatus(nil) = (%d, %v), want (0, false)", code, temp)
		}
		code, temp = ExtractAuthHTTPStatus(&auth.Error{Response: &http.Response{StatusCode: http.StatusForbidden}})
		if code != http.StatusForbidden || temp {
			t.Fatalf("ExtractAuthHTTPStatus(auth 403) = (%d, %v), want (403, false)", code, temp)
		}
		code, temp = ExtractAuthHTTPStatus(&auth.Error{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}})
		if code != http.StatusServiceUnavailable || !temp {
			t.Fatalf("ExtractAuthHTTPStatus(auth 503) = (%d, %v), want (503, true)", code, temp)
		}
		code, temp = ExtractAuthHTTPStatus(&oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusBadRequest}})
		if code != http.StatusBadRequest || temp {
			t.Fatalf("ExtractAuthHTTPStatus(oauth2 400) = (%d, %v), want (400, false)", code, temp)
		}
		code, temp = ExtractAuthHTTPStatus(fmt.Errorf("compute: Received 403 `Forbidden`"))
		if code != http.StatusForbidden || temp {
			t.Fatalf("ExtractAuthHTTPStatus(metadata 403) = (%d, %v), want (403, false)", code, temp)
		}
		code, temp = ExtractAuthHTTPStatus(errors.New(`impersonate: status code 403: {"error":{"code":403,"status":"PERMISSION_DENIED"}}`))
		if code != http.StatusForbidden || temp {
			t.Fatalf("ExtractAuthHTTPStatus(impersonate 403) = (%d, %v), want (403, false)", code, temp)
		}
		code, temp = ExtractAuthHTTPStatus(errors.New(`Get "https://bigquery.googleapis.com/x": credentials: status code 400: {"error":"invalid_grant"}`))
		if code != http.StatusBadRequest || temp {
			t.Fatalf("ExtractAuthHTTPStatus(credentials 400) = (%d, %v), want (400, false)", code, temp)
		}
		code, temp = ExtractAuthHTTPStatus(errors.New(`credentials: status code 503: upstream unavailable`))
		if code != http.StatusServiceUnavailable || temp {
			t.Fatalf("ExtractAuthHTTPStatus(credentials 503) = (%d, %v), want (503, false)", code, temp)
		}
		// Earliest boundary-aligned prefix wins when an outer auth error quotes an inner one.
		code, temp = ExtractAuthHTTPStatus(errors.New(`credentials: status code 503: upstream proxy said "impersonate: status code 403: denied"`))
		if code != http.StatusServiceUnavailable || temp {
			t.Fatalf("ExtractAuthHTTPStatus(outer credentials 503 quoting impersonate 403) = (%d, %v), want (503, false)", code, temp)
		}
		code, temp = ExtractAuthHTTPStatus(errors.New(`impersonate: status code 503: upstream said "credentials: status code 403: denied"`))
		if code != http.StatusServiceUnavailable || temp {
			t.Fatalf("ExtractAuthHTTPStatus(outer impersonate 503 quoting credentials 403) = (%d, %v), want (503, false)", code, temp)
		}
		code, temp = ExtractAuthHTTPStatus(errors.New("Get \"http://metadata.google.internal\": compute: Received 403 `Forbidden`"))
		if code != http.StatusForbidden || temp {
			t.Fatalf("ExtractAuthHTTPStatus(wrapped metadata 403) = (%d, %v), want (403, false)", code, temp)
		}
		code, temp = ExtractAuthHTTPStatus(errors.New(`oauth2/google: status code 403: {"error":{"code":403,"status":"PERMISSION_DENIED"}}`))
		if code != http.StatusForbidden || temp {
			t.Fatalf("ExtractAuthHTTPStatus(oauth2/google 403) = (%d, %v), want (403, false)", code, temp)
		}
		code, temp = ExtractAuthHTTPStatus(errors.New(`oauth2/google/externalaccount: status code 503: upstream unavailable`))
		if code != http.StatusServiceUnavailable || temp {
			t.Fatalf("ExtractAuthHTTPStatus(oauth2/google/externalaccount 503) = (%d, %v), want (503, false)", code, temp)
		}
		// Malformed or boundary-violating text must not false-match.
		for _, bad := range []string{
			`my_credentials: status code 403: denied`,
			`my_impersonate: status code 403: denied`,
			`myoauth2/google: status code 403: denied`,
			`myoauth2/google/externalaccount: status code 403: denied`,
			`impersonate: status code 4030: bad`,
			`impersonate: status code 403 missing colon`,
			`credentials: status code 040: bad`,
			`credentials: status code 600: bad`,
			`credentials: status code 999: bad`,
			`credentials: status code abc: bad`,
			`pipeline compute: Received 403 rows`,
			"mycompute: Received 403 `Forbidden`",
		} {
			if c, tmp := ExtractAuthHTTPStatus(errors.New(bad)); c != 0 || tmp {
				t.Errorf("ExtractAuthHTTPStatus(%q) = (%d, %v), want (0, false)", bad, c, tmp)
			}
		}
	})

	t.Run("HasRetryableAuthQuotaBody", func(t *testing.T) {
		if HasRetryableAuthQuotaBody(nil) {
			t.Fatal("HasRetryableAuthQuotaBody(nil) = true, want false")
		}
		quotaBodies := []string{
			`{"error":{"code":403,"status":"RESOURCE_EXHAUSTED","message":"quota exceeded"}}`,
			`{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED","domain":"iamcredentials.googleapis.com"}]}}`,
			`{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RESOURCE_QUOTA_EXCEEDED","domain":"iamcredentials.googleapis.com"}]}}`,
			`{"error":{"code":403,"errors":[{"domain":"usageLimits","reason":"rateLimitExceeded","message":"Rate Limit Exceeded"}]}}`,
			`{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure"},{"@type":"type.googleapis.com/google.rpc.RetryInfo"}]}}`,
		}
		for _, body := range quotaBodies {
			for _, err := range []error{
				fmt.Errorf("impersonate: status code 403: %s", body),
				fmt.Errorf("credentials: status code 403: %s", body),
				fmt.Errorf("oauth2/google: status code 403: %s", body),
				fmt.Errorf("oauth2/google/externalaccount: status code 403: %s", body),
				fmt.Errorf("compute: Received 403 `%s`", body),
				&url.Error{
					Op:  "Get",
					URL: "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
					Err: fmt.Errorf("compute: Received 403 `%s`", body),
				},
				&auth.Error{Response: &http.Response{StatusCode: http.StatusForbidden}, Body: []byte(body)},
				&oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusForbidden}, Body: []byte(body)},
			} {
				if !HasRetryableAuthQuotaBody(err) {
					t.Errorf("HasRetryableAuthQuotaBody(%v) = false, want true", err)
				}
			}
		}
		nonQuotaBodies := []string{
			`{"error":{"code":403,"status":"PERMISSION_DENIED","message":"Permission 'iam.serviceAccounts.getAccessToken' denied","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"IAM_PERMISSION_DENIED"}]}}`,
			`{"error":{"code":403,"status":"PERMISSION_DENIED","message":"{\"error\":{\"code\":403,\"status\":\"RESOURCE_EXHAUSTED\"}}"}}`,
			`{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure"}]}}`,
			`{"error":"invalid_grant","error_description":"rejected"}`,
			`<html>403 Forbidden</html>`,
			`Forbidden`,
		}
		for _, body := range nonQuotaBodies {
			for _, err := range []error{
				fmt.Errorf("impersonate: status code 403: %s", body),
				fmt.Errorf("compute: Received 403 `%s`", body),
				&auth.Error{Response: &http.Response{StatusCode: http.StatusForbidden}, Body: []byte(body)},
			} {
				if HasRetryableAuthQuotaBody(err) {
					t.Errorf("HasRetryableAuthQuotaBody(%v) = true, want false", err)
				}
			}
		}
		// Compute metadata non-JSON prose prefix or trailing garbage after JSON
		// must fail closed to permanent permission denial.
		for _, badMeta := range []error{
			errors.New("compute: Received 403 `upstream: {\"error\":{\"status\":\"RESOURCE_EXHAUSTED\"}}`"),
			errors.New("compute: Received 403 `{\"error\":{\"status\":\"RESOURCE_EXHAUSTED\"}} trailing`"),
			errors.New("compute: Received 400 `{\"error\":{\"status\":\"RESOURCE_EXHAUSTED\"}}`"),
		} {
			if HasRetryableAuthQuotaBody(badMeta) {
				t.Errorf("HasRetryableAuthQuotaBody(%v) = true, want false", badMeta)
			}
		}
		// Verify typed compute metadata.Error reflection handles value,
		// pointer, typed-nil, and *url.Error-wrapped carriers.
		matchStubMeta := func(rt reflect.Type) bool {
			return rt == reflect.TypeOf(stubComputeMetadataErr{})
		}
		quotaJSON := quotaBodies[0]
		for _, tc := range []struct {
			name     string
			err      error
			wantOK   bool
			wantCode int
			wantMsg  string
		}{
			{
				name:     "value_metadata_error",
				err:      stubComputeMetadataErr{Code: http.StatusForbidden, Message: quotaJSON},
				wantOK:   true,
				wantCode: http.StatusForbidden,
				wantMsg:  quotaJSON,
			},
			{
				name:     "pointer_metadata_error",
				err:      &stubComputeMetadataErr{Code: http.StatusForbidden, Message: quotaJSON},
				wantOK:   true,
				wantCode: http.StatusForbidden,
				wantMsg:  quotaJSON,
			},
			{
				name: "url_wrapped_pointer_metadata_error",
				err: &url.Error{
					Op:  "Get",
					URL: "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
					Err: &stubComputeMetadataErr{Code: http.StatusForbidden, Message: quotaJSON},
				},
				wantOK:   true,
				wantCode: http.StatusForbidden,
				wantMsg:  quotaJSON,
			},
			{
				name:   "typed_nil_metadata_error",
				err:    (*stubComputeMetadataErr)(nil),
				wantOK: false,
			},
		} {
			t.Run("typed_metadata_"+tc.name, func(t *testing.T) {
				gotCode, gotMsg, gotOK := extractTypedMetadataErrorMatching(tc.err, matchStubMeta)
				if gotOK != tc.wantOK || gotCode != tc.wantCode || gotMsg != tc.wantMsg {
					t.Fatalf("extractTypedMetadataErrorMatching(%v) = (%d, %q, %v), want (%d, %q, %v)",
						tc.err, gotCode, gotMsg, gotOK, tc.wantCode, tc.wantMsg, tc.wantOK)
				}
				if tc.wantOK && !authBodyHasRetryableQuotaStrictJSON([]byte(gotMsg)) {
					t.Fatalf("authBodyHasRetryableQuotaStrictJSON(%q) = false, want true", gotMsg)
				}
			})
		}
	})

	t.Run("IsPermanentCredentialConfigMessage", func(t *testing.T) {
		if IsPermanentCredentialConfigMessage(nil) {
			t.Fatal("IsPermanentCredentialConfigMessage(nil) = true, want false")
		}
		for _, err := range []error{
			errors.New(`parsing credentials file "/etc/creds.json": unexpected end of JSON input`),
			errors.New(`loading credentials file "/etc/creds.json": credentials: could not parse key`),
			errors.New(`loading credentials.json: credentials: could not parse key`),
			errors.New(`gdch_service_account private_key must not be empty`),
			errors.New(`the configured universe domain ("a") does not match the universe domain found in the credentials ("b")`),
			errors.New(`credentials.universe_domain "bad/dom" must be a bare host domain`),
			errors.New(`google: could not find default credentials`),
		} {
			if !IsPermanentCredentialConfigMessage(err) {
				t.Errorf("IsPermanentCredentialConfigMessage(%v) = false, want true", err)
			}
		}
		for _, nonMatch := range []error{
			errors.New("invalid character '<' looking for beginning of value"),
			errors.New("reading destination table metadata for tenant-a-proj.otel_a.universe_domain_logs: invalid character '<'"),
			errors.New("reading destination table metadata for tenant-a-proj.otel_a.gdch_service_account_audit: invalid character '<'"),
			errors.New(`loading credentials file "/etc/creds.json": upstream transient backend timeout`),
			errors.New(`loading credentials.json: upstream transient backend timeout`),
		} {
			if IsPermanentCredentialConfigMessage(nonMatch) {
				t.Errorf("IsPermanentCredentialConfigMessage(%v) = true, want false", nonMatch)
			}
		}
	})
}

func TestClassifyClientErrorAuthImpersonateSTSAndOuterURLErrorWrapping(t *testing.T) {
	iamDeniedBody := `{"error":{"code":403,"message":"Permission 'iam.serviceAccounts.getAccessToken' denied","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"IAM_PERMISSION_DENIED","domain":"iam.googleapis.com"}]}}`
	iamQuotaBody := `{"error":{"code":403,"message":"Quota exceeded","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED","domain":"iamcredentials.googleapis.com"}]}}`
	stsInvalidGrantBody := `{"error":"invalid_grant","error_description":"The given credential is rejected"}`

	cases := []struct {
		name string
		err  error
		want Verdict
	}{
		{
			name: "impersonate_403_iam_denied_permanent_permission",
			err:  fmt.Errorf("impersonate: status code 403: %s", iamDeniedBody),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
		},
		{
			name: "credentials_403_impersonated_sa_denied_permanent_permission",
			err: &url.Error{
				Op:  "Get",
				URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
				Err: fmt.Errorf("credentials: status code 403: %s", iamDeniedBody),
			},
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
		},
		{
			name: "impersonate_403_quota_rate_limit_stays_retryable_quota",
			err:  fmt.Errorf("impersonate: status code 403: %s", iamQuotaBody),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota},
		},
		{
			name: "credentials_400_sts_invalid_grant_permanent_invalid_argument",
			err:  fmt.Errorf("credentials: status code 400: %s", stsInvalidGrantBody),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument},
		},
		{
			name: "credentials_401_permanent_auth_on_client_creation",
			err:  errors.New(`credentials: status code 401: {"error":"unauthorized_client"}`),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth},
		},
		{
			name: "credentials_429_retryable_quota",
			err:  errors.New(`credentials: status code 429: too many requests`),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota},
		},
		{
			name: "credentials_503_retryable_unavailable",
			err:  errors.New(`credentials: status code 503: service unavailable`),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable},
		},
		{
			name: "impersonate_500_retryable_internal",
			err:  errors.New(`impersonate: status code 500: internal server error`),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelInternal},
		},
		{
			name: "outer_auth_error_403_wrapping_url_error_permanent_permission",
			err: &auth.Error{
				Response: &http.Response{StatusCode: http.StatusForbidden},
				Err: &url.Error{
					Op:  "Post",
					URL: "https://oauth2.googleapis.com/token",
					Err: errors.New("access denied"),
				},
			},
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
		},
		{
			name: "outer_auth_error_403_quota_body_wrapping_url_error_retryable_quota",
			err: &auth.Error{
				Response: &http.Response{StatusCode: http.StatusForbidden},
				Body:     []byte(iamQuotaBody),
				Err: &url.Error{
					Op:  "Post",
					URL: "https://oauth2.googleapis.com/token",
					Err: errors.New("quota"),
				},
			},
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota},
		},
		{
			name: "outer_googleapi_error_403_joined_with_unknown_url_error_transient_dominates",
			err: errors.Join(
				&googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"},
				&url.Error{Op: "Post", URL: "https://bigquery.googleapis.com", Err: errors.New("inner")},
			),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown},
		},
		{
			name: "outer_loading_credentials_file_wrapping_url_parse_error_permanent_auth",
			err: fmt.Errorf("loading credentials file %q: %w", "/etc/creds.json", &url.Error{
				Op:  "parse",
				URL: "://bad-token-uri",
				Err: errors.New("missing protocol scheme"),
			}),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth},
		},
		{
			name: "outer_loading_credentials_file_wrapping_transient_dial_error_stays_retryable_connection",
			err: fmt.Errorf("loading credentials file %q: %w", "/etc/creds.json", &url.Error{
				Op:  "Get",
				URL: "https://sts.example.com/token",
				Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
			}),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection},
		},
		{
			name: "compute_metadata_403_quota_body_retryable_quota",
			err:  fmt.Errorf("compute: Received 403 `%s`", iamQuotaBody),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota},
		},
		{
			name: "compute_metadata_403_url_wrapped_quota_body_retryable_quota",
			err: &url.Error{
				Op:  "Get",
				URL: "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
				Err: fmt.Errorf("compute: Received 403 `%s`", iamQuotaBody),
			},
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota},
		},
		{
			name: "compute_metadata_403_permission_denied_permanent_permission",
			err:  fmt.Errorf("compute: Received 403 `%s`", iamDeniedBody),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
		},
		{
			name: "compute_metadata_403_nested_quota_string_in_message_permanent_permission",
			err:  errors.New("compute: Received 403 `{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"{\\\"error\\\":{\\\"status\\\":\\\"RESOURCE_EXHAUSTED\\\"}}\"}}`"),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
		},
		{
			name: "oauth2_google_403_denied_permanent_permission",
			err:  fmt.Errorf("oauth2/google: status code 403: %s", iamDeniedBody),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
		},
		{
			name: "oauth2_google_403_quota_retryable_quota",
			err:  fmt.Errorf("oauth2/google: status code 403: %s", iamQuotaBody),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota},
		},
		{
			name: "oauth2_google_400_slow_down_retryable_quota",
			err:  errors.New(`oauth2/google: status code 400: {"error":"slow_down"}`),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota},
		},
		{
			name: "oauth2_google_externalaccount_404_permanent_auth",
			err:  errors.New(`oauth2/google/externalaccount: status code 404: {"error":"not_found"}`),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth},
		},
		{
			name: "impersonate_404_permanent_auth",
			err:  errors.New(`impersonate: status code 404: {"error":{"code":404,"message":"Not found"}}`),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth},
		},
		{
			name: "googleapi_404_stays_permanent_invalid_argument",
			err:  &googleapi.Error{Code: http.StatusNotFound, Message: "Not found"},
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument},
		},
		{
			name: "oauth2_google_externalaccount_503_retryable_unavailable",
			err:  errors.New(`oauth2/google/externalaccount: status code 503: upstream unavailable`),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable},
		},
		{
			name: "typed_auth_403_quoting_impersonate_quota_json_stays_permanent_permission",
			err: &auth.Error{
				Response: &http.Response{StatusCode: http.StatusForbidden},
				Body:     []byte(`Permission denied: impersonate: status code 403: {"error":{"status":"RESOURCE_EXHAUSTED"}}`),
			},
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
		},
		{
			name: "typed_auth_400_quoting_credentials_slow_down_stays_permanent_invalid_argument",
			err: &auth.Error{
				Response: &http.Response{StatusCode: http.StatusBadRequest},
				Body:     []byte(`invalid_grant: credentials: status code 400: {"error":"slow_down"}`),
			},
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument},
		},
		{
			name: "path_error_file_changed_in_path_name_stays_permanent_auth",
			err: &fs.PathError{
				Op:   "open",
				Path: "/tmp/file changed while opening/creds.json",
				Err:  os.ErrNotExist,
			},
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth},
		},
		{
			name: "oauth2_400_form_urlencoded_semicolon_in_error_description_retryable_unavailable",
			err: &oauth2.RetrieveError{
				Response: &http.Response{StatusCode: http.StatusBadRequest},
				Body:     []byte("error=temporarily_unavailable&error_description=upstream;retry"),
			},
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable},
		},
		{
			name: "oauth2_400_form_urlencoded_semicolon_description_first_retryable_unavailable",
			err: &oauth2.RetrieveError{
				Response: &http.Response{StatusCode: http.StatusBadRequest},
				Body:     []byte("error_description=upstream;retry&error=temporarily_unavailable"),
			},
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable},
		},
		{
			name: "oauth2_400_form_urlencoded_semicolon_in_error_code_stays_permanent",
			err: &oauth2.RetrieveError{
				Response: &http.Response{StatusCode: http.StatusBadRequest},
				Body:     []byte("error=temporarily_unavailable;extra&error_description=bad"),
			},
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument},
		},
		{
			name: "credentials_400_form_urlencoded_semicolon_in_description_retryable_unavailable",
			err:  errors.New("credentials: status code 400: error=temporarily_unavailable&error_description=upstream;retry"),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable},
		},
		{
			name: "credentials_file_json_field_type_mismatch_permanent_auth",
			err:  errors.New(`loading credentials file "/etc/otel/bq-sa.json": json: cannot unmarshal number into Go struct field credentialsFile.private_key of type string`),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth},
		},
		{
			name: "service_account_file_json_field_type_mismatch_permanent_auth",
			err:  errors.New(`json: cannot unmarshal number into Go struct field ServiceAccountFile.private_key of type string`),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth},
		},
		{
			name: "bigquery_rest_table_json_field_type_mismatch_stays_retryable_unknown",
			err:  errors.New(`decoding table metadata: json: cannot unmarshal number into Go struct field Table.type of type string`),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown},
		},
	}

	// Single-chain unwrapped HTTP 403 *apierror.APIError wrapping a quota-403
	// auth error must stay Permanent/LabelPermission (and HTTP 503 APIError
	// wrapping auth 403 must stay Retryable/LabelUnavailable), while joining
	// an HTTP 403 *apierror.APIError with a quota-403 auth error via
	// errors.Join must stay Retryable/LabelQuota in both operand orders.
	apiErr403, ok403 := apierror.ParseError(&googleapi.Error{Code: http.StatusForbidden, Message: "Access Denied"}, false)
	if !ok403 {
		t.Fatal("apierror.ParseError(403) failed")
	}
	apiErr503, ok503 := apierror.ParseError(&googleapi.Error{Code: http.StatusServiceUnavailable, Message: "Backend Unavailable"}, false)
	if !ok503 {
		t.Fatal("apierror.ParseError(503) failed")
	}
	quotaAuth403 := &auth.Error{
		Response: &http.Response{StatusCode: http.StatusForbidden},
		Body:     []byte(iamQuotaBody),
	}
	permAuth403 := &auth.Error{
		Response: &http.Response{StatusCode: http.StatusForbidden},
		Body:     []byte(iamDeniedBody),
	}
	cases = append(cases,
		struct {
			name string
			err  error
			want Verdict
		}{
			name: "single_chain_apierror_403_wrapping_quota_auth_403_stays_permanent_permission",
			err:  &singleChainAPIErrorWrapper{apiErr: apiErr403, inner: quotaAuth403},
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
		},
		struct {
			name string
			err  error
			want Verdict
		}{
			name: "single_chain_apierror_503_wrapping_perm_auth_403_uses_api_503_retryable_unavailable",
			err:  &singleChainAPIErrorWrapper{apiErr: apiErr503, inner: permAuth403},
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable},
		},
		struct {
			name string
			err  error
			want Verdict
		}{
			name: "errors_join_apierror_403_and_quota_auth_403_retryable_quota",
			err:  errors.Join(apiErr403, quotaAuth403),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota},
		},
		struct {
			name string
			err  error
			want Verdict
		}{
			name: "errors_join_quota_auth_403_and_apierror_403_retryable_quota",
			err:  errors.Join(quotaAuth403, apiErr403),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota},
		},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyClientError(tc.err)
			if got != tc.want {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, tc.want)
			}
		})
	}
}

func TestClassifyClientErrorTransientPathErrnosAndSchemeMismatch(t *testing.T) {
	retryableUnavailable := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	retryableConnection := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	permanentAuth := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}

	t.Run("path_error_cross_platform_transient_and_permanent", func(t *testing.T) {
		transErr := &fs.PathError{Op: "read", Path: "/etc/otel/bq-sa.json", Err: os.ErrDeadlineExceeded}
		if got := ClassifyClientError(transErr); got != retryableUnavailable {
			t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", transErr, got, retryableUnavailable)
		}
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "not_exist", err: &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: os.ErrNotExist}},
			{name: "permission", err: &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: os.ErrPermission}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := ClassifyClientError(tc.err); got != permanentAuth {
					t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, permanentAuth)
				}
			})
		}
	})

	t.Run("http_err_scheme_mismatch_permanent_auth", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "direct", err: http.ErrSchemeMismatch},
			{
				name: "url_wrapped",
				err: &url.Error{
					Op:  "Post",
					URL: "https://127.0.0.1:8080/token",
					Err: http.ErrSchemeMismatch,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if !IsTLSCertVerificationError(tc.err) {
					t.Fatalf("IsTLSCertVerificationError(%v) = false, want true", tc.err)
				}
				if got := ClassifyClientError(tc.err); got != permanentAuth {
					t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, permanentAuth)
				}
			})
		}
	})

	t.Run("errors_join_preserves_siblings_alongside_url_error", func(t *testing.T) {
		cases := []struct {
			name string
			err  error
			want Verdict
		}{
			{
				name: "context_canceled_and_url_wrapped_auth_403",
				err: errors.Join(
					context.Canceled,
					&url.Error{
						Op:  "Post",
						URL: "https://oauth2.googleapis.com/token",
						Err: &auth.Error{Response: &http.Response{StatusCode: http.StatusForbidden}},
					},
				),
				want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelCanceled},
			},
			{
				name: "context_deadline_and_url_wrapped_auth_403",
				err: errors.Join(
					context.DeadlineExceeded,
					&url.Error{
						Op:  "Post",
						URL: "https://oauth2.googleapis.com/token",
						Err: &auth.Error{Response: &http.Response{StatusCode: http.StatusForbidden}},
					},
				),
				want: retryableUnavailable,
			},
			{
				name: "unexpected_eof_and_url_wrapped_auth_403",
				err: errors.Join(
					io.ErrUnexpectedEOF,
					&url.Error{
						Op:  "Post",
						URL: "https://oauth2.googleapis.com/token",
						Err: &auth.Error{Response: &http.Response{StatusCode: http.StatusForbidden}},
					},
				),
				want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection},
			},
			{
				name: "path_not_exist_and_url_wrapped_dial_error_transient_dominates",
				err: errors.Join(
					&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: os.ErrNotExist},
					&url.Error{
						Op:  "Get",
						URL: "https://bigquery.googleapis.com",
						Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
					},
				),
				want: retryableConnection,
			},
			{
				name: "path_not_exist_and_path_deadline_exceeded_transient_dominates",
				err: errors.Join(
					&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: os.ErrNotExist},
					&fs.PathError{Op: "read", Path: "/etc/otel/bq-sa.json", Err: os.ErrDeadlineExceeded},
				),
				want: retryableUnavailable,
			},
			{
				name: "path_deadline_exceeded_and_path_not_exist_transient_dominates",
				err: errors.Join(
					&fs.PathError{Op: "read", Path: "/etc/otel/bq-sa.json", Err: os.ErrDeadlineExceeded},
					&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: os.ErrNotExist},
				),
				want: retryableUnavailable,
			},
			{
				name: "oauth2_403_and_auth_503_transient_dominates",
				err: errors.Join(
					&oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusForbidden}},
					&auth.Error{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}},
				),
				want: retryableUnavailable,
			},
			{
				name: "auth_503_and_oauth2_403_transient_dominates",
				err: errors.Join(
					&auth.Error{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}},
					&oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusForbidden}},
				),
				want: retryableUnavailable,
			},
			{
				name: "googleapi_403_and_auth_503_transient_dominates",
				err: errors.Join(
					&googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"},
					&auth.Error{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}},
				),
				want: retryableUnavailable,
			},
			{
				name: "auth_503_and_googleapi_403_transient_dominates",
				err: errors.Join(
					&auth.Error{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}},
					&googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"},
				),
				want: retryableUnavailable,
			},
			{
				name: "scheme_mismatch_and_unexpected_eof_transient_dominates",
				err:  errors.Join(http.ErrSchemeMismatch, io.ErrUnexpectedEOF),
				want: retryableConnection,
			},
			{
				name: "unexpected_eof_and_scheme_mismatch_transient_dominates",
				err:  errors.Join(io.ErrUnexpectedEOF, http.ErrSchemeMismatch),
				want: retryableConnection,
			},
			{
				name: "auth_403_and_grpc_unavailable_transient_dominates",
				err: errors.Join(
					&auth.Error{Response: &http.Response{StatusCode: http.StatusForbidden}},
					status.Error(codes.Unavailable, "transient"),
				),
				want: retryableUnavailable,
			},
			{
				name: "grpc_unavailable_and_auth_403_transient_dominates",
				err: errors.Join(
					status.Error(codes.Unavailable, "transient"),
					&auth.Error{Response: &http.Response{StatusCode: http.StatusForbidden}},
				),
				want: retryableUnavailable,
			},
			{
				name: "fmt_wrapped_mixed_errors_join_transient_dominates",
				err: fmt.Errorf("preparing client: %w", errors.Join(
					&googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"},
					&auth.Error{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}},
				)),
				want: retryableUnavailable,
			},
			{
				name: "url_wrapped_mixed_errors_join_transient_dominates",
				err: &url.Error{
					Op:  "Post",
					URL: "https://oauth2.googleapis.com/token",
					Err: errors.Join(
						http.ErrSchemeMismatch,
						io.ErrUnexpectedEOF,
					),
				},
				want: retryableConnection,
			},
			{
				name: "all_permanent_errors_join_stays_permanent",
				err: errors.Join(
					&googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"},
					http.ErrSchemeMismatch,
				),
				want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := ClassifyClientError(tc.err); got != tc.want {
					t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, tc.want)
				}
			})
		}

		// Cyclic and oversized multi-error trees fail open to retryable.
		cyclicMulti := &cyclicMultiTestErr{
			perm: &googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"},
		}
		cyclicMulti.self = cyclicMulti
		wantRetryUnknown := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}
		if got := ClassifyClientError(cyclicMulti); got != wantRetryUnknown {
			t.Fatalf("ClassifyClientError(cyclicMulti) = %+v, want %+v", got, wantRetryUnknown)
		}
		manyPerm := make([]error, 80)
		for i := range manyPerm {
			manyPerm[i] = &googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"}
		}
		if got := ClassifyClientError(errors.Join(manyPerm...)); got != wantRetryUnknown {
			t.Fatalf("ClassifyClientError(80 permanent branches) = %+v, want %+v", got, wantRetryUnknown)
		}
		var typedNilMulti *cyclicMultiTestErr
		if got := SplitJoinedErrors(typedNilMulti); len(got) != 0 {
			t.Fatalf("SplitJoinedErrors(typedNil) = %v, want empty", got)
		}

		var nilOp *net.OpError
		var nilURL *url.Error
		if HasNonURLNetError(nilOp, true) || HasNonURLNetError(nilURL, false) {
			t.Fatal("HasNonURLNetError on typed-nil pointers must return false")
		}
		// Non-OpError/non-DNSError net.Error wrapped inside *url.Error pins
		// the *url.Error recursion case in HasNonURLNetError.
		urlWrappedCustomNet := &url.Error{
			Op:  "Post",
			URL: "https://oauth2.googleapis.com/token",
			Err: stubNetTimeoutErr{},
		}
		if !HasNonURLNetError(urlWrappedCustomNet, true) {
			t.Fatal("HasNonURLNetError must traverse *url.Error to find custom net.Error")
		}
		if got := ClassifyClientError(urlWrappedCustomNet); got != retryableConnection {
			t.Fatalf("ClassifyClientError(urlWrappedCustomNet) = %+v, want %+v", got, retryableConnection)
		}
		joinedNetTimeout := errors.Join(
			&url.Error{Op: "Post", URL: "https://oauth2.googleapis.com/token", Err: &auth.Error{Response: &http.Response{StatusCode: http.StatusForbidden}}},
			stubNetTimeoutErr{},
		)
		if !HasNonURLNetError(joinedNetTimeout, true) {
			t.Fatal("HasNonURLNetError must find net.Error sibling in errors.Join alongside *url.Error")
		}
		if got := ClassifyClientError(joinedNetTimeout); got != retryableConnection {
			t.Fatalf("ClassifyClientError(joinedNetTimeout) = %+v, want %+v", got, retryableConnection)
		}
	})

	t.Run("oauth2_transient_400_codes_retryable_and_permanent_400_preserved", func(t *testing.T) {
		retryableQuota := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota}
		permanentInvalidArg := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}

		cases := []struct {
			name string
			err  error
			want Verdict
		}{
			{
				name: "oauth2_400_temporarily_unavailable",
				err: &oauth2.RetrieveError{
					Response:  &http.Response{StatusCode: http.StatusBadRequest},
					ErrorCode: "temporarily_unavailable",
					Body:      []byte(`{"error":"temporarily_unavailable"}`),
				},
				want: retryableUnavailable,
			},
			{
				name: "oauth2_400_slow_down",
				err: &oauth2.RetrieveError{
					Response:  &http.Response{StatusCode: http.StatusBadRequest},
					ErrorCode: "slow_down",
					Body:      []byte(`{"error":"slow_down"}`),
				},
				want: retryableQuota,
			},
			{
				name: "oauth2_400_server_error",
				err: &oauth2.RetrieveError{
					Response:  &http.Response{StatusCode: http.StatusBadRequest},
					ErrorCode: "server_error",
					Body:      []byte(`{"error":"server_error"}`),
				},
				want: retryableUnavailable,
			},
			{
				name: "auth_error_400_temporarily_unavailable_body",
				err: &auth.Error{
					Response: &http.Response{StatusCode: http.StatusBadRequest},
					Body:     []byte(`{"error":"temporarily_unavailable"}`),
				},
				want: retryableUnavailable,
			},
			{
				name: "credentials_400_slow_down",
				err:  errors.New(`credentials: status code 400: {"error":"slow_down"}`),
				want: retryableQuota,
			},
			{
				name: "credentials_400_temporarily_unavailable",
				err:  errors.New(`credentials: status code 400: {"error":"temporarily_unavailable"}`),
				want: retryableUnavailable,
			},
			{
				name: "credentials_400_server_error",
				err:  errors.New(`credentials: status code 400: {"error":"server_error"}`),
				want: retryableUnavailable,
			},
			{
				name: "credentials_400_invalid_grant_permanent",
				err:  errors.New(`credentials: status code 400: {"error":"invalid_grant"}`),
				want: permanentInvalidArg,
			},
			{
				name: "oauth2_400_invalid_client_permanent",
				err: &oauth2.RetrieveError{
					Response:  &http.Response{StatusCode: http.StatusBadRequest},
					ErrorCode: "invalid_client",
					Body:      []byte(`{"error":"invalid_client"}`),
				},
				want: permanentInvalidArg,
			},
			{
				name: "outer_credentials_503_quoting_impersonate_403_retryable",
				err:  errors.New(`credentials: status code 503: upstream proxy said "impersonate: status code 403: denied"`),
				want: retryableUnavailable,
			},
			{
				name: "loading_credentials_file_generic_transient_error_retryable",
				err:  fmt.Errorf("loading credentials file %q: upstream transient backend timeout", "/etc/creds.json"),
				want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown},
			},
			{
				name: "oauth2_400_form_urlencoded_temporarily_unavailable",
				err: &oauth2.RetrieveError{
					Response: &http.Response{StatusCode: http.StatusBadRequest},
					Body:     []byte("error=temporarily_unavailable&error_description=transient+blip"),
				},
				want: retryableUnavailable,
			},
			{
				name: "oauth2_400_form_urlencoded_slow_down",
				err: &oauth2.RetrieveError{
					Response: &http.Response{StatusCode: http.StatusBadRequest},
					Body:     []byte("error_description=wait&error=slow_down"),
				},
				want: retryableQuota,
			},
			{
				name: "auth_error_400_form_urlencoded_temporarily_unavailable",
				err: &auth.Error{
					Response: &http.Response{StatusCode: http.StatusBadRequest},
					Body:     []byte("error=temporarily_unavailable&error_description=try+again"),
				},
				want: retryableUnavailable,
			},
			{
				name: "credentials_400_form_urlencoded_temporarily_unavailable",
				err:  errors.New("credentials: status code 400: error=temporarily_unavailable&error_description=transient+upstream+blip"),
				want: retryableUnavailable,
			},
			{
				name: "credentials_400_form_urlencoded_slow_down",
				err:  errors.New("credentials: status code 400: error=slow_down&error_description=back+off"),
				want: retryableQuota,
			},
			{
				name: "credentials_400_form_urlencoded_server_error",
				err:  errors.New("credentials: status code 400: error=server_error"),
				want: retryableUnavailable,
			},
			{
				name: "credentials_400_form_urlencoded_invalid_grant_permanent",
				err:  errors.New("credentials: status code 400: error=invalid_grant&error_description=revoked"),
				want: permanentInvalidArg,
			},
			{
				name: "credentials_400_html_mentioning_error_eq_permanent",
				err:  errors.New("credentials: status code 400: <html>error=temporarily_unavailable</html>"),
				want: permanentInvalidArg,
			},
			{
				name: "credentials_400_prose_mentioning_error_eq_permanent",
				err:  errors.New("credentials: status code 400: failed because error=temporarily_unavailable"),
				want: permanentInvalidArg,
			},
			{
				name: "grpc_unavailable_quoting_credentials_403_stays_retryable_unavailable",
				err:  status.Error(codes.Unavailable, "upstream rpc failed: credentials: status code 403: denied"),
				want: retryableUnavailable,
			},
			{
				name: "grpc_per_rpc_creds_unauthenticated_wrapping_impersonate_403_permanent_permission",
				err:  status.Errorf(codes.Unauthenticated, "transport: per-RPC creds failed due to error: %v", "impersonate: status code 403: denied"),
				want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
			},
			{
				name: "outer_credentials_503_quoting_metadata_403_stays_retryable_unavailable",
				err:  errors.New("credentials: status code 503: upstream metadata error: compute: Received 403 `Forbidden`"),
				want: retryableUnavailable,
			},
			{
				name: "outer_metadata_503_quoting_impersonate_403_stays_retryable_unavailable",
				err:  errors.New("compute: Received 503 `impersonate: status code 403: denied`"),
				want: retryableUnavailable,
			},
			{
				name: "outer_metadata_403_quoting_impersonate_quota_json_stays_permanent_permission",
				err:  errors.New("compute: Received 403 `upstream: impersonate: status code 403: {\"error\":{\"status\":\"RESOURCE_EXHAUSTED\"}}`"),
				want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
			},
			{
				name: "outer_metadata_400_quoting_credentials_slow_down_stays_permanent_invalid_argument",
				err:  errors.New("compute: Received 400 `upstream: credentials: status code 400: {\"error\":\"slow_down\"}`"),
				want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument},
			},
			{
				name: "grpc_unknown_quoting_permanent_cred_config_msg_stays_retryable_unknown",
				err:  status.Error(codes.Unknown, "upstream error: unknown credential type: custom"),
				want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown},
			},
			{
				name: "credentials_403_quota_body_quoting_impersonate_403_retryable_quota",
				err:  errors.New(`credentials: status code 403: {"error":{"code":403,"status":"RESOURCE_EXHAUSTED","message":"impersonate: status code 403: quota"}}`),
				want: retryableQuota,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := ClassifyClientError(tc.err); got != tc.want {
					t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, tc.want)
				}
			})
		}

		// Verify real cloud.google.com/go/auth threelegged.go auth: "<code>"
		// formatting is classified even when Body is cleared.
		tokSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("error=temporarily_unavailable&error_description=try+again"))
		}))
		t.Cleanup(tokSrv.Close)
		creds, credErr := credentials.NewCredentialsFromJSON(credentials.AuthorizedUser, []byte(`{
			"type": "authorized_user",
			"client_id": "test-client",
			"client_secret": "test-secret",
			"refresh_token": "test-refresh"
		}`), &credentials.DetectOptions{
			TokenURL: tokSrv.URL,
			Client:   tokSrv.Client(),
		})
		if credErr != nil {
			t.Fatalf("NewCredentialsFromJSON: %v", credErr)
		}
		_, tokErr := creds.Token(context.Background())
		var authErr *auth.Error
		if !errors.As(tokErr, &authErr) || authErr == nil {
			t.Fatalf("expected *auth.Error from authorized_user 400, got %T: %v", tokErr, tokErr)
		}
		authErr.Body = nil
		if got := ClassifyClientError(authErr); got != retryableUnavailable {
			t.Fatalf("ClassifyClientError(empty-body auth.Error %q) = %+v, want %+v", authErr.Error(), got, retryableUnavailable)
		}
	})

	t.Run("permanent_credential_config_messages_and_url_parse_anchoring", func(t *testing.T) {
		permanentMessages := []string{
			`loading credentials file "/etc/gdch.json": credentials: unsupported gdch_service_account format "2"`,
			"credentials: auth handler must be specified for this credential filetype",
			"missing 'source_credentials' field or 'service_account_impersonation_url' in credentials",
			"auth: refresh token must be provided",
			"auth: client ID must be provided",
			"auth: client secret must be provided",
			"auth: token URL must be provided",
			"auth: email must be provided",
			"auth: private key must be provided",
			"externalaccount: Audience must be set",
			"externalaccount: Subject token type must be set",
			"externalaccount: workforce_pool_user_project should not be set for non-workforce pool credentials",
			"externalaccount: one of CredentialSource, SubjectTokenProvider, or AwsSecurityCredentialsProvider must be set",
			"oauth2/google/externalaccount: Audience must be set",
			"oauth2/google/externalaccount: Workforce pool user project should not be set for non-workforce pool credentials",
			"oauth2/google/externalaccount: missing AccessKeyId credential",
			"oauth2/google/externalaccount: missing `command` field \u2014 executable command must be provided",
			"oauth2/google/externalaccount: unable to parse credential source",
			"oauth2/google/externalaccount: executables need to be explicitly allowed (set GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES to '1') to run",
			"credentials: invalid external_account_authorized_user configuration",
			"credentials: invalid impersonation URL format: https://bad.example.com",
			"credentials: unsupported filetype \"bad\"",
			"credentials: both scopes and audience were provided",
			"credentials: STSAudience must be set for the GDCH auth flows",
			`unknown credential type: "custom"`,
			`oauth2/google: Token should be created with fields to make it valid`,
			`oauth2/google: The credentials do not contain the necessary fields need to refresh the access token.`,
			`mTLS client certificate is not supported for universe domain "apis-tpclp.goog"`,
			`mTLS is not supported for universe domain "apis-tpclp.goog"`,
			`mTLS is not supported in any universe other than googleapis.com`,
			`parsing credential_source JSON: invalid character 'x'`,
			`missing 'certificate' field in credential_source`,
			`parsing certificate JSON: invalid character 'x'`,
			`json: cannot unmarshal string into Go struct field .credential_source of type struct { Certificate json.RawMessage }`,
		}
		for _, msg := range permanentMessages {
			err := errors.New(msg)
			if !IsPermanentCredentialConfigMessage(err) {
				t.Errorf("IsPermanentCredentialConfigMessage(%q) = false, want true", msg)
			}
			if got := ClassifyClientError(err); got != permanentAuth {
				t.Errorf("ClassifyClientError(%q) = %+v, want %+v", msg, got, permanentAuth)
			}
		}

		benignMessages := []string{
			"reading destination table metadata for p.d.universe_domain_logs: unexpected EOF",
			"reading destination table metadata for p.d.gdch_service_account_audit: invalid character '<'",
			"reading destination table metadata for p.d.externalaccount_events: transient timeout",
			"reading destination table metadata for p.d.credentials_audit: backend glitch",
			`loading credentials file "/etc/creds.json": upstream transient backend timeout`,
		}
		for _, msg := range benignMessages {
			if IsPermanentCredentialConfigMessage(errors.New(msg)) {
				t.Errorf("IsPermanentCredentialConfigMessage(%q) = true, want false", msg)
			}
		}

		// Structured non-auth API/gRPC errors must not trigger credential
		// config message scraping, while gRPC codes.Unauthenticated
		// PerRPCCredentials failures remain exempted.
		if IsPermanentCredentialConfigMessage(status.Error(codes.Unknown, "upstream error: unknown credential type: custom")) {
			t.Errorf("IsPermanentCredentialConfigMessage(gRPC Unknown) = true, want false")
		}
		if IsPermanentCredentialConfigMessage(&googleapi.Error{Code: http.StatusInternalServerError, Message: "unknown credential type: custom"}) {
			t.Errorf("IsPermanentCredentialConfigMessage(googleapi 500) = true, want false")
		}
		if !IsPermanentCredentialConfigMessage(status.Errorf(codes.Unauthenticated, "transport: per-RPC creds failed due to error: unknown credential type: %q", "bad")) {
			t.Errorf("IsPermanentCredentialConfigMessage(gRPC Unauthenticated per-RPC creds) = false, want true")
		}

		parseErr := &url.Error{Op: "parse", URL: "://bad", Err: errors.New("missing protocol scheme")}
		positiveParseErrors := []error{
			fmt.Errorf("loading credentials JSON: %w", parseErr),
			fmt.Errorf("credentials: unable to create impersonation request: %w", parseErr),
			fmt.Errorf("impersonate: unable to create request: %w", parseErr),
			fmt.Errorf("oauth2/google: unable to create impersonation request: %w", parseErr),
			fmt.Errorf("oauth2/google: failed to properly build http request: %w", parseErr),
			fmt.Errorf("auth: cannot fetch token: %w", parseErr),
			fmt.Errorf("externalaccount: invalid token URL: %w", parseErr),
			&url.Error{Op: "Get", URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d", Err: fmt.Errorf("credentials: failed to properly build http request: %w", parseErr)},
			fmt.Errorf("reading destination dataset metadata for p.d: %w", &url.Error{Op: "Get", URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d", Err: fmt.Errorf("credentials: HTTP request for URL-sourced credential failed: %w", parseErr)}),
			&url.Error{Op: "Post", URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d/tables", Err: fmt.Errorf("impersonate: unable to create request: %w", parseErr)},
			errors.Join(http.ErrSchemeMismatch, &url.Error{Op: "Get", URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d", Err: fmt.Errorf("auth: cannot fetch token: %w", parseErr)}),
		}
		for _, err := range positiveParseErrors {
			if !IsCredentialURLParseError(err) {
				t.Errorf("IsCredentialURLParseError(%v) = false, want true", err)
			}
			if got := ClassifyClientError(err); got != permanentAuth {
				t.Errorf("ClassifyClientError(%v) = %+v, want %+v", err, got, permanentAuth)
			}
		}
		// Joined with an unknown diagnostic sibling: IsCredentialURLParseError
		// still detects the parse branch, while ClassifyClientError stays
		// retryable under strict transient dominance.
		joinedDiagParse := errors.Join(
			errors.New("unrelated diagnostic"),
			&url.Error{Op: "Get", URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d", Err: fmt.Errorf("auth: cannot fetch token: %w", parseErr)},
		)
		if !IsCredentialURLParseError(joinedDiagParse) {
			t.Errorf("IsCredentialURLParseError(%v) = false, want true", joinedDiagParse)
		}
		wantUnknownRetry := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}
		if got := ClassifyClientError(joinedDiagParse); got != wantUnknownRetry {
			t.Errorf("ClassifyClientError(%v) = %+v, want %+v", joinedDiagParse, got, wantUnknownRetry)
		}

		var typedNilURLErr *url.Error
		spoofedParseErr := &url.Error{Op: "parse", URL: "://credentials: bad", Err: errors.New("missing protocol scheme")}
		cyclic := &cyclicTestErr{}
		cyclic.next = cyclic
		negativeParseErrors := []error{
			parseErr,
			spoofedParseErr,
			fmt.Errorf("reading destination table metadata for p.d.credentials_audit: %w", parseErr),
			fmt.Errorf("reading destination table metadata for p.d.t: %w", spoofedParseErr),
			fmt.Errorf("mycredentials: failed: %w", parseErr),
			errors.Join(errors.New("credentials_audit lookup failed"), parseErr),
			errors.Join(errors.New("credentials: unrelated warning"), parseErr),
			errors.Join(errors.New("impersonate: unrelated warning"), &url.Error{Op: "Get", URL: "https://example.com", Err: parseErr}),
			errors.Join(status.Error(codes.Unknown, "upstream failure"), fmt.Errorf("credentials: failed to properly build http request: %w", parseErr)),
			typedNilURLErr,
			fmt.Errorf("credentials: typed nil url error: %w", typedNilURLErr),
			fmt.Errorf("credentials: cyclic error: %w", cyclic),
			fmt.Errorf("impersonate: unable to create request: %w", &url.Error{Op: "Get", URL: "https://example.com", Err: errors.New("boom")}),
		}
		for _, err := range negativeParseErrors {
			if IsCredentialURLParseError(err) {
				t.Errorf("IsCredentialURLParseError(%v) = true, want false", err)
			}
		}
	})
}

type cyclicTestErr struct {
	next error
}

func (e *cyclicTestErr) Error() string { return "cyclic" }
func (e *cyclicTestErr) Unwrap() error { return e.next }

type cyclicMultiTestErr struct {
	perm error
	self error
}

func (e *cyclicMultiTestErr) Error() string   { return "cyclic multi" }
func (e *cyclicMultiTestErr) Unwrap() []error { return []error{e.perm, e.self} }

type stubComputeMetadataErr struct {
	Code    int
	Message string
}

func (e stubComputeMetadataErr) Error() string {
	return fmt.Sprintf("compute: Received %d `%s`", e.Code, e.Message)
}

type singleChainAPIErrorWrapper struct {
	apiErr *apierror.APIError
	inner  error
}

func (e *singleChainAPIErrorWrapper) Error() string {
	return e.apiErr.Error() + ": " + e.inner.Error()
}

func (e *singleChainAPIErrorWrapper) Unwrap() error { return e.inner }

func (e *singleChainAPIErrorWrapper) As(target any) bool {
	if out, ok := target.(**apierror.APIError); ok {
		*out = e.apiErr
		return true
	}
	return false
}

type stubGRPCStatusWrapper struct {
	code codes.Code
	msg  string
	err  error
}

func (e *stubGRPCStatusWrapper) Error() string {
	return e.msg + ": " + e.err.Error()
}

func (e *stubGRPCStatusWrapper) Unwrap() error { return e.err }

func (e *stubGRPCStatusWrapper) GRPCStatus() *status.Status {
	return status.New(e.code, e.msg)
}

type stubRewrapSplitBranchWrapper struct {
	tag string
	err error
}

func (e *stubRewrapSplitBranchWrapper) Error() string { return e.err.Error() }
func (e *stubRewrapSplitBranchWrapper) Unwrap() error { return e.err }
func (e *stubRewrapSplitBranchWrapper) RewrapSplitBranch(branch error) error {
	return &stubRewrapSplitBranchWrapper{tag: e.tag, err: branch}
}

func TestSplitJoinedErrorsPreservesOuterWrappersAndPrefix(t *testing.T) {
	permanentAuth := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	permanentPerm := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission}
	permanentInvalidArg := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}
	retryableUnavailable := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	retryableConn := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}

	t.Run("fmt_prefix_preserved_across_split_for_credential_url_parse", func(t *testing.T) {
		urlParseErr1 := &url.Error{Op: "parse", URL: "://bad-1", Err: errors.New("missing protocol scheme")}
		urlParseErr2 := &url.Error{Op: "parse", URL: "://bad-2", Err: errors.New("missing protocol scheme")}
		wrapped := fmt.Errorf("loading credentials file %q: %w", "/etc/creds.json", errors.Join(urlParseErr1, urlParseErr2))

		branches := SplitJoinedErrors(wrapped)
		if len(branches) != 2 {
			t.Fatalf("SplitJoinedErrors len = %d, want 2", len(branches))
		}
		for i, b := range branches {
			if !IsCredentialURLParseError(b) {
				t.Fatalf("branch[%d] (%v) lost credential wrapper prefix", i, b)
			}
		}
		if got := ClassifyClientError(wrapped); got != permanentAuth {
			t.Fatalf("ClassifyClientError = %+v, want %+v", got, permanentAuth)
		}
	})

	t.Run("outer_googleapi_error_preserved_across_split", func(t *testing.T) {
		gErrPerm := &googleapi.Error{Code: http.StatusForbidden, Message: "Access Denied"}
		gErrPerm.Wrap(errors.Join(errors.New("detail-a"), errors.New("detail-b")))
		if got := ClassifyClientError(gErrPerm); got != permanentPerm {
			t.Fatalf("ClassifyClientError(googleapi 403 wrapping join) = %+v, want %+v", got, permanentPerm)
		}

		gErrMixed := &googleapi.Error{Code: http.StatusForbidden, Message: "Access Denied"}
		gErrMixed.Wrap(errors.Join(errors.New("detail-a"), context.DeadlineExceeded))
		if got := ClassifyClientError(gErrMixed); got != retryableUnavailable {
			t.Fatalf("ClassifyClientError(googleapi 403 wrapping mixed join) = %+v, want %+v", got, retryableUnavailable)
		}
	})

	t.Run("outer_grpc_status_wrapper_preserved_across_split", func(t *testing.T) {
		grpcPerm := &stubGRPCStatusWrapper{
			code: codes.InvalidArgument,
			msg:  "bad request",
			err:  errors.Join(errors.New("field-a"), errors.New("field-b")),
		}
		if got := ClassifyClientError(grpcPerm); got != permanentInvalidArg {
			t.Fatalf("ClassifyClientError(grpc InvalidArgument wrapping join) = %+v, want %+v", got, permanentInvalidArg)
		}

		grpcMixed := &stubGRPCStatusWrapper{
			code: codes.InvalidArgument,
			msg:  "bad request",
			err:  errors.Join(errors.New("field-a"), io.ErrUnexpectedEOF),
		}
		if got := ClassifyClientError(grpcMixed); got != retryableConn {
			t.Fatalf("ClassifyClientError(grpc InvalidArgument wrapping mixed join) = %+v, want %+v", got, retryableConn)
		}
	})

	t.Run("outer_apierror_and_consumererror_and_custom_rewrapper_preserved", func(t *testing.T) {
		consPerm := consumererror.NewPermanent(errors.Join(errors.New("perm-a"), errors.New("perm-b")))
		branches := SplitJoinedErrors(consPerm)
		if len(branches) != 2 {
			t.Fatalf("SplitJoinedErrors(consumererror.NewPermanent) len = %d, want 2", len(branches))
		}
		for i, b := range branches {
			if !consumererror.IsPermanent(b) {
				t.Fatalf("branch[%d] (%v) lost consumererror.IsPermanent", i, b)
			}
		}

		custom := &stubRewrapSplitBranchWrapper{
			tag: "custom-tag",
			err: errors.Join(errors.New("x"), errors.New("y")),
		}
		cBranches := SplitJoinedErrors(custom)
		if len(cBranches) != 2 {
			t.Fatalf("SplitJoinedErrors(custom rewrapper) len = %d, want 2", len(cBranches))
		}
		for i, b := range cBranches {
			var dst *stubRewrapSplitBranchWrapper
			if !errors.As(b, &dst) || dst.tag != "custom-tag" {
				t.Fatalf("branch[%d] (%v) lost custom RewrapSplitBranch wrapper", i, b)
			}
		}

		gErr403 := &googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"}
		apiErr403, ok := apierror.ParseError(gErr403, false)
		if !ok {
			t.Fatal("apierror.ParseError returned false")
		}
		rewrappedAPI := rewrapSplitBranch(apiErr403, errors.New("child"), errors.New("branch-leaf"))
		gotAPI, hasAPI := ExtractAPIError(rewrappedAPI)
		if !hasAPI || gotAPI.HTTPCode() != http.StatusForbidden {
			t.Fatalf("rewrapped *apierror.APIError lost HTTPCode=403: hasAPI=%v apiErr=%v", hasAPI, gotAPI)
		}
		if got := ClassifyClientError(rewrappedAPI); got != permanentPerm {
			t.Fatalf("ClassifyClientError(rewrapped apierror 403) = %+v, want %+v", got, permanentPerm)
		}
	})
}

func TestOAuthErrorCodeFromBodyRejectsProseAndEmbeddedURLs(t *testing.T) {
	retryableUnavailable := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	retryableQuota := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota}
	permanentInvalidArg := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}

	validCases := []struct {
		name string
		err  error
		want Verdict
	}{
		{
			name: "semicolon_in_error_description_accepted",
			err:  errors.New("credentials: status code 400: error=temporarily_unavailable&error_description=upstream;retry"),
			want: retryableUnavailable,
		},
		{
			name: "description_first_semicolon_accepted",
			err:  errors.New("credentials: status code 400: error_description=upstream;retry&error=temporarily_unavailable"),
			want: retryableUnavailable,
		},
		{
			name: "standard_form_urlencoded_with_uri_accepted",
			err:  errors.New("credentials: status code 400: error=slow_down&error_description=rate+limited&error_uri=https%3A%2F%2Fexample.com%2Fdocs"),
			want: retryableQuota,
		},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyClientError(tc.err); got != tc.want {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, tc.want)
			}
		})
	}

	rejectedCases := []struct {
		name string
		err  error
	}{
		{
			name: "prose_with_embedded_help_url",
			err:  errors.New("credentials: status code 400: Invalid client_id; see https://auth.example.com/help?section=oauth&error=server_error"),
		},
		{
			name: "prose_prefix_with_space_before_amp_error",
			err:  errors.New("credentials: status code 400: Invalid client configuration &error=temporarily_unavailable"),
		},
		{
			name: "bare_url_without_spaces_invalid_key_chars",
			err:  errors.New("credentials: status code 400: https://auth.example.com/help?section=oauth&error=server_error"),
		},
		{
			name: "trailing_non_kv_segment_rejected",
			err:  errors.New("credentials: status code 400: error=temporarily_unavailable&trailing_prose_without_equals"),
		},
		{
			name: "invalid_percent_encoding_in_other_segment_rejected",
			err:  errors.New("credentials: status code 400: error=temporarily_unavailable&error_description=%ZZ"),
		},
		{
			name: "trailing_empty_segment_rejected",
			err:  errors.New("credentials: status code 400: error=temporarily_unavailable&"),
		},
		{
			name: "raw_tab_in_form_body_rejected",
			err:  errors.New("credentials: status code 400: error=temporarily_unavailable\t&x=1"),
		},
	}
	for _, tc := range rejectedCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyClientError(tc.err); got != permanentInvalidArg {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, permanentInvalidArg)
			}
		})
	}
}

func TestIsPermanentCredentialConfigMessageGo127DotFields(t *testing.T) {
	permanentAuth := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	retryableUnknown := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}

	adcPath := filepath.Join(t.TempDir(), "bad_adc.json")
	if err := os.WriteFile(adcPath, []byte(`{"type":"service_account","private_key":12345}`), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)
	_, detectErr := credentials.DetectDefault(&credentials.DetectOptions{
		Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
	})
	if detectErr == nil {
		t.Fatal("credentials.DetectDefault unexpectedly succeeded on bad private_key type")
	}
	if !IsPermanentCredentialConfigMessage(detectErr) {
		t.Fatalf("IsPermanentCredentialConfigMessage(%v) = false, want true", detectErr)
	}
	if got := ClassifyClientError(detectErr); got != permanentAuth {
		t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", detectErr, got, permanentAuth)
	}

	wrappedPerRPC := status.Errorf(codes.Unauthenticated, "transport: per-RPC creds failed due to error: %v", detectErr)
	if !IsPermanentCredentialConfigMessage(wrappedPerRPC) {
		t.Fatalf("IsPermanentCredentialConfigMessage(per-RPC creds failed) = false, want true: %v", wrappedPerRPC)
	}

	gdchFormatErr := errors.New(`loading credentials file "/etc/gdch.json": json: cannot unmarshal number into Go struct field .format_version of type string`)
	if !IsPermanentCredentialConfigMessage(gdchFormatErr) {
		t.Fatalf("IsPermanentCredentialConfigMessage(%v) = false, want true", gdchFormatErr)
	}
	if got := ClassifyClientError(gdchFormatErr); got != permanentAuth {
		t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", gdchFormatErr, got, permanentAuth)
	}

	nestedCredSourceErr := errors.New("json: cannot unmarshal number into Go struct field .credential_source.file of type string")
	if !IsPermanentCredentialConfigMessage(nestedCredSourceErr) {
		t.Fatalf("IsPermanentCredentialConfigMessage(%v) = false, want true", nestedCredSourceErr)
	}

	bqTableDecodeErr := errors.New("reading destination table metadata for p.d.t: json: cannot unmarshal number into Go struct field .type of type string")
	if IsPermanentCredentialConfigMessage(bqTableDecodeErr) {
		t.Fatalf("IsPermanentCredentialConfigMessage(BigQuery REST TableMetadata .type) = true, want false")
	}
	if got := ClassifyClientError(bqTableDecodeErr); got != retryableUnknown {
		t.Fatalf("ClassifyClientError(BigQuery REST TableMetadata .type) = %+v, want %+v", got, retryableUnknown)
	}
}

func TestIsTransientPathErrorMultiErrorAndBoundaryGuards(t *testing.T) {
	permErr := errors.New("no such file or directory")
	fileChangedErr := errors.New("file changed while opening")

	cyclicSingle := &cyclicTestErr{}
	cyclicSingle.next = cyclicSingle

	cyclicMulti := &cyclicMultiTestErr{perm: permErr}
	cyclicMulti.self = cyclicMulti

	manyPermanent := make([]error, 65)
	for i := range manyPermanent {
		manyPermanent[i] = permErr
	}

	var (
		typedNilSyscall *os.SyscallError
		typedNilPath    *fs.PathError
		typedNilURL     *url.Error
	)

	cases := []struct {
		name string
		err  *fs.PathError
		want bool
	}{
		{
			name: "nil_path_error",
			err:  nil,
			want: false,
		},
		{
			name: "nil_inner_err",
			err:  &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: nil},
			want: false,
		},
		{
			name: "typed_nil_inner_err",
			err:  &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: typedNilSyscall},
			want: false,
		},
		{
			name: "joined_only_typed_nil_path_error",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  errors.Join(typedNilPath),
			},
			want: false,
		},
		{
			name: "joined_only_multiple_typed_nils",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  errors.Join(typedNilSyscall, typedNilURL),
			},
			want: false,
		},
		{
			name: "nested_path_with_spoofed_path_and_typed_nil_tail",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err: &fs.PathError{
					Op:   "open",
					Path: "/tmp/file changed while opening/creds.json",
					Err:  typedNilSyscall,
				},
			},
			want: false,
		},
		{
			name: "multi_wrap_fmt_errorf_file_changed_outer_prefix",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  fmt.Errorf("file changed while opening: %w; %w", errors.New("stat1"), errors.New("stat2")),
			},
			want: true,
		},
		{
			name: "multi_wrap_fmt_errorf_spoofed_nested_path_stays_false",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err: fmt.Errorf(
					"outer: %w; %w",
					&fs.PathError{Op: "open", Path: "/tmp/file changed while opening/creds.json", Err: permErr},
					errors.New("permission denied"),
				),
			},
			want: false,
		},
		{
			name: "deep_url_syscall_nested_spoofed_path_stays_false",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err: &url.Error{
					Op:  "Get",
					URL: "https://oauth2.googleapis.com/token",
					Err: &os.SyscallError{
						Syscall: "open",
						Err: &fs.PathError{
							Op:   "open",
							Path: "/etc/otel/inner.json",
							Err: &fs.PathError{
								Op:   "open",
								Path: "/tmp/file changed while opening/creds.json",
								Err:  permErr,
							},
						},
					},
				},
			},
			want: false,
		},
		{
			name: "joined_perm_then_deadline_exceeded",
			err: &fs.PathError{
				Op:   "read",
				Path: "/mnt/nfs/bq-sa.json",
				Err:  errors.Join(permErr, os.ErrDeadlineExceeded),
			},
			want: true,
		},
		{
			name: "joined_deadline_exceeded_then_perm",
			err: &fs.PathError{
				Op:   "read",
				Path: "/mnt/nfs/bq-sa.json",
				Err:  errors.Join(os.ErrDeadlineExceeded, permErr),
			},
			want: true,
		},
		{
			name: "joined_perm_then_file_changed",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  errors.Join(permErr, fileChangedErr),
			},
			want: true,
		},
		{
			name: "joined_file_changed_then_perm",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  errors.Join(fileChangedErr, permErr),
			},
			want: true,
		},
		{
			name: "joined_nested_path_perm_then_deadline_exceeded",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/outer.json",
				Err: errors.Join(
					&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: permErr},
					&fs.PathError{Op: "read", Path: "/mnt/nfs/bq-sa.json", Err: os.ErrDeadlineExceeded},
				),
			},
			want: true,
		},
		{
			name: "joined_nested_path_deadline_exceeded_then_perm",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/outer.json",
				Err: errors.Join(
					&fs.PathError{Op: "read", Path: "/mnt/nfs/bq-sa.json", Err: os.ErrDeadlineExceeded},
					&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: permErr},
				),
			},
			want: true,
		},
		{
			name: "nested_path_with_file_changed_in_path_stays_false",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/outer.json",
				Err: &fs.PathError{
					Op:   "open",
					Path: "/tmp/file changed while opening/creds.json",
					Err:  permErr,
				},
			},
			want: false,
		},
		{
			name: "wrapped_nested_path_with_file_changed_in_path_stays_false",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/outer.json",
				Err: fmt.Errorf("reading credentials: %w", &fs.PathError{
					Op:   "open",
					Path: "/tmp/file changed while opening/creds.json",
					Err:  permErr,
				}),
			},
			want: false,
		},
		{
			name: "nested_path_with_file_changed_in_inner_err_is_true",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/outer.json",
				Err: &fs.PathError{
					Op:   "open",
					Path: "/etc/otel/creds.json",
					Err:  fileChangedErr,
				},
			},
			want: true,
		},
		{
			name: "cyclic_single_child_fails_open",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  cyclicSingle,
			},
			want: true,
		},
		{
			name: "cyclic_multi_child_fails_open",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  cyclicMulti,
			},
			want: true,
		},
		{
			name: "oversized_joined_branches_fails_open",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  errors.Join(manyPermanent...),
			},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsTransientPathError(tc.err); got != tc.want {
				t.Fatalf("IsTransientPathError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}

	t.Run("typed_nil_join_and_wrappers_do_not_panic_in_split_or_classify", func(t *testing.T) {
		retryableUnknown := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}
		permanentInvalidArg := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}

		onlyTypedNilJoin := errors.Join(typedNilPath)
		if got := SplitJoinedErrors(onlyTypedNilJoin); len(got) != 0 {
			t.Fatalf("SplitJoinedErrors(errors.Join(typedNilPath)) = %v, want empty", got)
		}
		if got := ClassifyClientError(onlyTypedNilJoin); got != retryableUnknown {
			t.Fatalf("ClassifyClientError(errors.Join(typedNilPath)) = %+v, want %+v", got, retryableUnknown)
		}

		pathWrappingOnlyTypedNilJoin := &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: onlyTypedNilJoin}
		if got := SplitJoinedErrors(pathWrappingOnlyTypedNilJoin); len(got) != 1 {
			t.Fatalf("SplitJoinedErrors(pathWrappingOnlyTypedNilJoin) = %v, want 1 branch", got)
		}
		permanentAuth := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
		if got := ClassifyClientError(pathWrappingOnlyTypedNilJoin); got != permanentAuth {
			t.Fatalf("ClassifyClientError(pathWrappingOnlyTypedNilJoin) = %+v, want %+v", got, permanentAuth)
		}

		mixedTypedNilJoin := errors.Join(typedNilPath, permErr)
		grpcWrapped := &stubGRPCStatusWrapper{
			code: codes.InvalidArgument,
			msg:  "bad request",
			err:  mixedTypedNilJoin,
		}
		if got := ClassifyClientError(grpcWrapped); got != permanentInvalidArg {
			t.Fatalf("ClassifyClientError(grpcWrapped mixed typed-nil join) = %+v, want %+v", got, permanentInvalidArg)
		}

		delegatingWrapped := &delegatingErrWrapper{err: mixedTypedNilJoin}
		branches := SplitJoinedErrors(delegatingWrapped)
		if len(branches) != 1 || !errors.Is(branches[0], permErr) {
			t.Fatalf("SplitJoinedErrors(delegatingWrapped) = %v, want [permErr]", branches)
		}

		gErr403 := &googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"}
		apiErr403, ok := apierror.ParseError(gErr403, false)
		if !ok {
			t.Fatal("apierror.ParseError returned false")
		}
		rewrappedAPI := rewrapSplitBranch(apiErr403, mixedTypedNilJoin, permErr)
		if got := ClassifyClientError(rewrappedAPI); got.Class != Permanent || got.Label != LabelPermission {
			t.Fatalf("ClassifyClientError(rewrapped apiErr403 on mixed typed-nil join) = %+v, want Permanent/LabelPermission", got)
		}
	})
}

type delegatingErrWrapper struct {
	err error
}

func (w *delegatingErrWrapper) Error() string { return "outer: " + w.err.Error() }
func (w *delegatingErrWrapper) Unwrap() error { return w.err }

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
