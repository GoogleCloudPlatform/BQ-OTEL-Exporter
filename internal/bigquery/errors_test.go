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
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/googleapis/gax-go/v2/apierror"
	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/protoadapt"
	"google.golang.org/protobuf/types/known/durationpb"
)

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
			name: "http_307_joined_with_grpc_unavailable_takes_permanent_3xx",
			err: errors.Join(
				&googleapi.Error{Code: http.StatusTemporaryRedirect, Message: "Temporary Redirect"},
				status.Error(codes.Unavailable, "transient"),
			),
			want: want3xx,
		},
		{
			name: "http_307_joined_with_temporary_auth_error_takes_permanent_3xx",
			err: errors.Join(
				&googleapi.Error{Code: http.StatusTemporaryRedirect, Message: "Temporary Redirect"},
				&auth.Error{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}},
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
				if got != want {
					t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, want)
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
		// Malformed or boundary-violating text must not false-match.
		for _, bad := range []string{
			`my_credentials: status code 403: denied`,
			`my_impersonate: status code 403: denied`,
			`impersonate: status code 4030: bad`,
			`impersonate: status code 403 missing colon`,
			`credentials: status code 040: bad`,
			`credentials: status code 600: bad`,
			`credentials: status code 999: bad`,
			`credentials: status code abc: bad`,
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
			`{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure"}]}}`,
			`{"error":"invalid_grant","error_description":"rejected"}`,
			`<html>403 Forbidden</html>`,
		}
		for _, body := range nonQuotaBodies {
			for _, err := range []error{
				fmt.Errorf("impersonate: status code 403: %s", body),
				&auth.Error{Response: &http.Response{StatusCode: http.StatusForbidden}, Body: []byte(body)},
			} {
				if HasRetryableAuthQuotaBody(err) {
					t.Errorf("HasRetryableAuthQuotaBody(%v) = true, want false", err)
				}
			}
		}
	})

	t.Run("IsPermanentCredentialConfigMessage", func(t *testing.T) {
		if IsPermanentCredentialConfigMessage(nil) {
			t.Fatal("IsPermanentCredentialConfigMessage(nil) = true, want false")
		}
		for _, err := range []error{
			errors.New(`parsing credentials file "/etc/creds.json": unexpected end of JSON input`),
			errors.New(`loading credentials file "/etc/creds.json": bad key`),
			errors.New(`loading credentials.json: bad key`),
			errors.New(`google: could not find default credentials`),
		} {
			if !IsPermanentCredentialConfigMessage(err) {
				t.Errorf("IsPermanentCredentialConfigMessage(%v) = false, want true", err)
			}
		}
		if IsPermanentCredentialConfigMessage(errors.New("invalid character '<' looking for beginning of value")) {
			t.Fatal("bare JSON error message must not match IsPermanentCredentialConfigMessage")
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
			name: "outer_googleapi_error_403_joined_with_url_error_permanent_permission",
			err: errors.Join(
				&googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"},
				&url.Error{Op: "Post", URL: "https://bigquery.googleapis.com", Err: errors.New("inner")},
			),
			want: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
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
				Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
			}),
			want: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyClientError(tc.err)
			if got != tc.want {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, tc.want)
			}
		})
	}
}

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
