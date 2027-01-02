// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"cloud.google.com/go/auth"
	"github.com/googleapis/gax-go/v2/apierror"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"google.golang.org/api/googleapi"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type panickingLeafErr struct{}

func (panickingLeafErr) Error() string {
	panic("panickingLeafErr.Error called")
}

type nilUnwrapSentinelErr struct {
	msg string
}

func (e *nilUnwrapSentinelErr) Error() string { return e.msg }
func (e *nilUnwrapSentinelErr) Unwrap() error { return nil }

type credPrefixErrWrapper struct {
	err error
}

func (w *credPrefixErrWrapper) Error() string { return "loading credentials JSON: " + w.err.Error() }
func (w *credPrefixErrWrapper) Unwrap() error { return w.err }

type panickingUnwrapSingleErr struct {
	msg string
}

func (e panickingUnwrapSingleErr) Error() string { return e.msg }
func (e panickingUnwrapSingleErr) Unwrap() error { panic("Unwrap() error panicked") }

type panickingUnwrapMultiErr struct {
	msg string
}

func (e panickingUnwrapMultiErr) Error() string   { return e.msg }
func (e panickingUnwrapMultiErr) Unwrap() []error { panic("Unwrap() []error panicked") }

type panickingIsErr struct {
	err error
}

func (e *panickingIsErr) Error() string { return "panicking Is wrapper" }
func (e *panickingIsErr) Unwrap() error { return e.err }
func (e *panickingIsErr) Is(error) bool { panic("Is() panicked") }

type panickingAsErr struct {
	err error
}

func (e *panickingAsErr) Error() string { return "panicking As wrapper" }
func (e *panickingAsErr) Unwrap() error { return e.err }
func (e *panickingAsErr) As(any) bool   { panic("As() panicked") }

type panickingGRPCStatusErr struct {
	err error
}

func (e *panickingGRPCStatusErr) Error() string              { return "panicking GRPCStatus wrapper" }
func (e *panickingGRPCStatusErr) Unwrap() error              { return e.err }
func (e *panickingGRPCStatusErr) GRPCStatus() *status.Status { panic("GRPCStatus() panicked") }

type panickingNetTimeoutErr struct{}

func (panickingNetTimeoutErr) Error() string   { return "panicking net timeout" }
func (panickingNetTimeoutErr) Timeout() bool   { panic("Timeout() panicked") }
func (panickingNetTimeoutErr) Temporary() bool { panic("Temporary() panicked") }

type customMultiPrefixErr struct {
	msg  string
	errs []error
}

func (e *customMultiPrefixErr) Error() string   { return e.msg }
func (e *customMultiPrefixErr) Unwrap() []error { return e.errs }

func TestSplitJoinedErrorsAndClassifiersNilSafetyAndOuterWrappers(t *testing.T) {
	retryableUnknown := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}
	retryableConn := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	retryableUnavail := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	permanentAuth := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	permanentPerm := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission}
	permanentInvalidArg := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}

	t.Run("classify_client_error_syscall_error_nil_err", func(t *testing.T) {
		err := &os.SyscallError{Syscall: "open", Err: nil}
		branches := SplitJoinedErrors(err)
		if len(branches) != 1 {
			t.Fatalf("SplitJoinedErrors(SyscallError{Err:nil}) len = %d, want 1", len(branches))
		}
		if got := branches[0].Error(); got == "" {
			t.Fatal("SplitJoinedErrors(SyscallError{Err:nil}) dropped syscall error message")
		}
		var se *os.SyscallError
		if !errors.As(branches[0], &se) || se.Err == nil {
			t.Fatalf("SplitJoinedErrors(SyscallError{Err:nil}) did not rewrap inner nil Err: %#v", branches[0])
		}
		if got := ClassifyClientError(err); got != retryableUnknown {
			t.Fatalf("ClassifyClientError(SyscallError{Err:nil}) = %+v, want %+v", got, retryableUnknown)
		}
	})

	t.Run("is_permanent_cred_msg_net_op_error_nil_err", func(t *testing.T) {
		err := &net.OpError{Op: "dial", Net: "tcp", Err: nil}
		if IsPermanentCredentialConfigMessage(err) {
			t.Fatal("IsPermanentCredentialConfigMessage(NetOpError{Err:nil}) = true, want false")
		}
		branches := SplitJoinedErrors(err)
		if len(branches) != 1 {
			t.Fatalf("SplitJoinedErrors(NetOpError{Err:nil}) len = %d, want 1", len(branches))
		}
		_ = branches[0].Error()
		if got := ClassifyClientError(err); got != retryableConn {
			t.Fatalf("ClassifyClientError(NetOpError{Err:nil}) = %+v, want %+v", got, retryableConn)
		}
	})

	t.Run("classify_client_error_panicking_leaf_err", func(t *testing.T) {
		err := panickingLeafErr{}
		branches := SplitJoinedErrors(err)
		if len(branches) != 1 {
			t.Fatalf("SplitJoinedErrors(panickingLeafErr) len = %d, want 1", len(branches))
		}
		_ = branches[0].Error()
		if got := ClassifyClientError(err); got != retryableUnknown {
			t.Fatalf("ClassifyClientError(panickingLeafErr) = %+v, want %+v", got, retryableUnknown)
		}
	})

	t.Run("classify_client_error_joined_perm_and_panicking_leaf", func(t *testing.T) {
		err := errors.Join(errors.New("unknown credential type: bad"), panickingLeafErr{})
		branches := SplitJoinedErrors(err)
		if len(branches) != 2 {
			t.Fatalf("SplitJoinedErrors(joined perm + panickingLeaf) len = %d, want 2", len(branches))
		}
		for i, b := range branches {
			_ = b.Error()
			if b == nil {
				t.Fatalf("branch %d is nil", i)
			}
		}
		if got := ClassifyClientError(err); got != retryableUnknown {
			t.Fatalf("ClassifyClientError(joined perm + panickingLeaf) = %+v, want %+v", got, retryableUnknown)
		}
	})

	t.Run("is_permanent_cred_msg_path_error_nil_err", func(t *testing.T) {
		err := &fs.PathError{Op: "open", Path: "/etc/sa.json", Err: nil}
		if IsPermanentCredentialConfigMessage(err) {
			t.Fatal("IsPermanentCredentialConfigMessage(PathError{Err:nil}) = true, want false")
		}
	})

	t.Run("extract_auth_http_status_path_error_nil_err", func(t *testing.T) {
		err := &fs.PathError{Op: "open", Path: "/etc/sa.json", Err: nil}
		if code, temp := ExtractAuthHTTPStatus(err); code != 0 || temp {
			t.Fatalf("ExtractAuthHTTPStatus(PathError{Err:nil}) = (%d, %v), want (0, false)", code, temp)
		}
	})

	t.Run("has_retryable_auth_quota_body_path_error_nil_err", func(t *testing.T) {
		err := &fs.PathError{Op: "open", Path: "/etc/sa.json", Err: nil}
		if HasRetryableAuthQuotaBody(err) {
			t.Fatal("HasRetryableAuthQuotaBody(PathError{Err:nil}) = true, want false")
		}
	})

	t.Run("classify_transient_oauth_error_path_error_nil_err", func(t *testing.T) {
		err := &fs.PathError{Op: "open", Path: "/etc/sa.json", Err: nil}
		if lbl, ok := ClassifyTransientOAuthError(err); ok || lbl != "" {
			t.Fatalf("ClassifyTransientOAuthError(PathError{Err:nil}) = (%q, %v), want (\"\", false)", lbl, ok)
		}
	})

	t.Run("extract_api_error_path_error_nil_err", func(t *testing.T) {
		err := &fs.PathError{Op: "open", Path: "/etc/sa.json", Err: nil}
		if apiErr, ok := ExtractAPIError(err); ok || apiErr != nil {
			t.Fatalf("ExtractAPIError(PathError{Err:nil}) = (%v, %v), want (nil, false)", apiErr, ok)
		}
	})

	t.Run("is_credential_url_parse_error_fmt_errorf_typed_nil_url_err", func(t *testing.T) {
		err := fmt.Errorf("loading credentials JSON: %w", &url.Error{
			Op:  "parse",
			URL: "://bad",
			Err: (*os.SyscallError)(nil),
		})
		if !IsCredentialURLParseError(err) {
			t.Fatal("IsCredentialURLParseError(fmt.Errorf wrapping typed-nil url.Error) = false, want true")
		}
	})

	t.Run("is_credential_url_parse_error_custom_wrap_typed_nil_url_err", func(t *testing.T) {
		err := &credPrefixErrWrapper{
			err: &url.Error{
				Op:  "parse",
				URL: "://bad",
				Err: (*os.SyscallError)(nil),
			},
		}
		if !IsCredentialURLParseError(err) {
			t.Fatal("IsCredentialURLParseError(custom wrapper around typed-nil url.Error) = false, want true")
		}
	})

	t.Run("nil_unwrap_sentinel_with_valid_error_preserved_untouched", func(t *testing.T) {
		sentinel := &nilUnwrapSentinelErr{msg: "benign sentinel"}
		branches := SplitJoinedErrors(sentinel)
		//nolint:errorlint // Exact pointer identity verifies the sentinel is returned unwrapped.
		if len(branches) != 1 || branches[0] != sentinel {
			t.Fatalf("SplitJoinedErrors(sentinel) = %v, want exact sentinel untouched", branches)
		}
	})

	onlyTypedNilJoin := errors.Join((*fs.PathError)(nil))

	t.Run("path_error_only_typed_nil_join", func(t *testing.T) {
		err := &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: onlyTypedNilJoin}
		branches := SplitJoinedErrors(err)
		if len(branches) != 1 {
			t.Fatalf("SplitJoinedErrors(path_error_only_typed_nil_join) len = %d, want 1", len(branches))
		}
		_ = branches[0].Error()
		if IsTransientPathError(err) {
			t.Fatal("IsTransientPathError(path_error_only_typed_nil_join) = true, want false")
		}
		if got := ClassifyClientError(err); got != permanentAuth {
			t.Fatalf("ClassifyClientError(path_error_only_typed_nil_join) = %+v, want %+v", got, permanentAuth)
		}
	})

	t.Run("googleapi_403_only_typed_nil_join", func(t *testing.T) {
		g403 := &googleapi.Error{Code: http.StatusForbidden, Message: "Forbidden"}
		g403.Wrap(onlyTypedNilJoin)
		branches := SplitJoinedErrors(g403)
		if len(branches) != 1 {
			t.Fatalf("SplitJoinedErrors(googleapi_403_only_typed_nil_join) len = %d, want 1", len(branches))
		}
		if got := ClassifyClientError(g403); got != permanentPerm {
			t.Fatalf("ClassifyClientError(googleapi_403_only_typed_nil_join) = %+v, want %+v", got, permanentPerm)
		}
	})

	t.Run("grpc_invalid_arg_only_typed_nil_join", func(t *testing.T) {
		gw := &stubGRPCStatusWrapper{
			code: codes.InvalidArgument,
			msg:  "bad request",
			err:  onlyTypedNilJoin,
		}
		branches := SplitJoinedErrors(gw)
		if len(branches) != 1 {
			t.Fatalf("SplitJoinedErrors(grpc_invalid_arg_only_typed_nil_join) len = %d, want 1", len(branches))
		}
		if got := ClassifyClientError(gw); got != permanentInvalidArg {
			t.Fatalf("ClassifyClientError(grpc_invalid_arg_only_typed_nil_join) = %+v, want %+v", got, permanentInvalidArg)
		}
	})

	t.Run("auth_error_401_only_typed_nil_join", func(t *testing.T) {
		ae := &auth.Error{
			Response: &http.Response{StatusCode: http.StatusUnauthorized},
			Err:      onlyTypedNilJoin,
		}
		branches := SplitJoinedErrors(ae)
		if len(branches) != 1 {
			t.Fatalf("SplitJoinedErrors(auth_error_401_only_typed_nil_join) len = %d, want 1", len(branches))
		}
		if got := ClassifyClientError(ae); got != permanentAuth {
			t.Fatalf("ClassifyClientError(auth_error_401_only_typed_nil_join) = %+v, want %+v", got, permanentAuth)
		}
	})

	t.Run("consumer_permanent_only_typed_nil_join", func(t *testing.T) {
		cp := consumererror.NewPermanent(onlyTypedNilJoin)
		branches := SplitJoinedErrors(cp)
		if len(branches) != 1 || !consumererror.IsPermanent(branches[0]) {
			t.Fatalf("SplitJoinedErrors(consumer_permanent_only_typed_nil_join) = %v, want 1 permanent branch", branches)
		}
	})

	t.Run("multi_wrap_fmt_errorf_perm_cred_only_typed_nils", func(t *testing.T) {
		mw := fmt.Errorf("unknown credential type: %w; %w", (*fs.PathError)(nil), (*os.SyscallError)(nil))
		branches := SplitJoinedErrors(mw)
		if len(branches) != 1 {
			t.Fatalf("SplitJoinedErrors(multi_wrap_fmt_errorf_perm_cred_only_typed_nils) len = %d, want 1", len(branches))
		}
		if got := ClassifyClientError(mw); got != permanentAuth {
			t.Fatalf("ClassifyClientError(multi_wrap_fmt_errorf_perm_cred_only_typed_nils) = %+v, want %+v", got, permanentAuth)
		}
	})

	t.Run("multi_wrap_fmt_errorf_file_changed_only_typed_nils", func(t *testing.T) {
		pe := &fs.PathError{
			Op:   "open",
			Path: "/etc/otel/bq-sa.json",
			Err:  fmt.Errorf("file changed while opening: %w; %w", (*fs.PathError)(nil), (*os.SyscallError)(nil)),
		}
		if !IsTransientPathError(pe) {
			t.Fatal("IsTransientPathError(multi_wrap_fmt_errorf_file_changed_only_typed_nils) = false, want true")
		}
		if got := ClassifyClientError(pe); got != retryableUnavail {
			t.Fatalf("ClassifyClientError(multi_wrap_fmt_errorf_file_changed_only_typed_nils) = %+v, want %+v", got, retryableUnavail)
		}
	})
}

func TestClassifiersPanickingMethodsAndMultiWrapperPrefixes(t *testing.T) {
	retryableUnknown := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}
	retryableConn := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	retryableUnavail := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	permanentUnknown := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
	permanentAuth := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	permanentInvalidArg := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}

	uSingle := panickingUnwrapSingleErr{msg: "single unwrap boom"}
	uMulti := panickingUnwrapMultiErr{msg: "multi unwrap boom"}

	t.Run("panicking_unwrap_single_split_joined_errors", func(t *testing.T) {
		branches := SplitJoinedErrors(uSingle)
		if len(branches) != 1 {
			t.Fatalf("SplitJoinedErrors(uSingle) len = %d, want 1", len(branches))
		}
		if got := branches[0].Error(); got != "single unwrap boom" {
			t.Fatalf("branch.Error() = %q, want %q", got, "single unwrap boom")
		}
		if errors.Is(branches[0], io.EOF) {
			t.Fatal("isolated branch unexpectedly matched io.EOF")
		}
		wrapped := fmt.Errorf("outer: %w", uSingle)
		wBranches := SplitJoinedErrors(wrapped)
		if len(wBranches) != 1 || !strings.Contains(wBranches[0].Error(), "outer: single unwrap boom") {
			t.Fatalf("SplitJoinedErrors(wrapped uSingle) = %v", wBranches)
		}
		if errors.Is(wBranches[0], io.EOF) {
			t.Fatal("wrapped isolated branch unexpectedly matched io.EOF")
		}
	})

	t.Run("panicking_unwrap_single_classify_client_error", func(t *testing.T) {
		if got := ClassifyClientError(uSingle); got != retryableUnknown {
			t.Fatalf("ClassifyClientError(uSingle) = %+v, want %+v", got, retryableUnknown)
		}
	})

	t.Run("panicking_unwrap_single_classify", func(t *testing.T) {
		if got := Classify(uSingle); got != permanentUnknown {
			t.Fatalf("Classify(uSingle) = %+v, want %+v", got, permanentUnknown)
		}
	})

	t.Run("panicking_unwrap_single_is_transient_path_error", func(t *testing.T) {
		pe := &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: uSingle}
		if IsTransientPathError(pe) {
			t.Fatal("IsTransientPathError(uSingle) = true, want false")
		}
	})

	t.Run("panicking_unwrap_single_is_credential_url_parse_error", func(t *testing.T) {
		if IsCredentialURLParseError(uSingle) {
			t.Fatal("IsCredentialURLParseError(uSingle) = true, want false")
		}
	})

	t.Run("panicking_unwrap_single_extract_auth_http_status", func(t *testing.T) {
		if code, temp := ExtractAuthHTTPStatus(uSingle); code != 0 || temp {
			t.Fatalf("ExtractAuthHTTPStatus(uSingle) = (%d, %v), want (0, false)", code, temp)
		}
	})

	t.Run("panicking_unwrap_single_has_non_url_net_error", func(t *testing.T) {
		if HasNonURLNetError(uSingle, true) {
			t.Fatal("HasNonURLNetError(uSingle, true) = true, want false")
		}
	})

	t.Run("panicking_unwrap_multi_classifiers", func(t *testing.T) {
		if got := ClassifyClientError(uMulti); got != retryableUnknown {
			t.Fatalf("ClassifyClientError(uMulti) = %+v, want %+v", got, retryableUnknown)
		}
		if got := Classify(uMulti); got != permanentUnknown {
			t.Fatalf("Classify(uMulti) = %+v, want %+v", got, permanentUnknown)
		}
		if IsCredentialURLParseError(uMulti) {
			t.Fatal("IsCredentialURLParseError(uMulti) = true, want false")
		}
		if HasNonURLNetError(uMulti, true) {
			t.Fatal("HasNonURLNetError(uMulti, true) = true, want false")
		}
	})

	t.Run("joined_eof_and_panicking_unwrap_single", func(t *testing.T) {
		if got := Classify(errors.Join(io.EOF, uSingle)); got != retryableConn {
			t.Fatalf("Classify(Join(EOF, uSingle)) = %+v, want %+v", got, retryableConn)
		}
		if got := Classify(errors.Join(uSingle, io.EOF)); got != retryableConn {
			t.Fatalf("Classify(Join(uSingle, EOF)) = %+v, want %+v", got, retryableConn)
		}
	})

	t.Run("joined_path_error_and_panicking_unwrap_single", func(t *testing.T) {
		pe := &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: os.ErrNotExist}
		if got := ClassifyClientError(errors.Join(pe, uSingle)); got != retryableUnknown {
			t.Fatalf("ClassifyClientError(Join(PathError, uSingle)) = %+v, want %+v", got, retryableUnknown)
		}
	})

	t.Run("panicking_is_classify_client_error_and_path_error", func(t *testing.T) {
		if got := ClassifyClientError(&panickingIsErr{}); got != retryableUnknown {
			t.Fatalf("ClassifyClientError(panickingIsErr) = %+v, want %+v", got, retryableUnknown)
		}
		if got := ClassifyClientError(errors.Join(&panickingIsErr{}, io.EOF)); got != retryableConn {
			t.Fatalf("ClassifyClientError(Join(panickingIsErr, EOF)) = %+v, want %+v", got, retryableConn)
		}
		pe := &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: errors.Join(&panickingIsErr{}, os.ErrDeadlineExceeded)}
		if !IsTransientPathError(pe) {
			t.Fatal("IsTransientPathError(Join(panickingIsErr, DeadlineExceeded)) = false, want true")
		}
	})

	t.Run("panicking_as_classify_client_error_and_path_error", func(t *testing.T) {
		if got := ClassifyClientError(&panickingAsErr{}); got != retryableUnknown {
			t.Fatalf("ClassifyClientError(panickingAsErr) = %+v, want %+v", got, retryableUnknown)
		}
		pe := &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: errors.Join(&panickingAsErr{}, os.ErrDeadlineExceeded)}
		if !IsTransientPathError(pe) {
			t.Fatal("IsTransientPathError(Join(panickingAsErr, DeadlineExceeded)) = false, want true")
		}
	})

	t.Run("panicking_net_timeout_and_auth_temporary", func(t *testing.T) {
		if HasNonURLNetError(panickingNetTimeoutErr{}, true) {
			t.Fatal("HasNonURLNetError(panickingNetTimeoutErr, true) = true, want false")
		}
		if safeTemporary(panickingNetTimeoutErr{}) {
			t.Fatal("safeTemporary(panickingNetTimeoutErr) = true, want false")
		}
		if got := ClassifyClientError(panickingNetTimeoutErr{}); got != retryableUnknown {
			t.Fatalf("ClassifyClientError(panickingNetTimeoutErr) = %+v, want %+v", got, retryableUnknown)
		}
		authErr := &auth.Error{
			Response: &http.Response{StatusCode: http.StatusBadRequest},
			Err:      panickingNetTimeoutErr{},
		}
		if code, temp := ExtractAuthHTTPStatus(authErr); code != http.StatusBadRequest || temp {
			t.Fatalf("ExtractAuthHTTPStatus(authErr with panicking net.Error) = (%d, %v), want (400, false)", code, temp)
		}
		if got := ClassifyClientError(authErr); got != permanentInvalidArg {
			t.Fatalf("ClassifyClientError(authErr with panicking net.Error) = %+v, want %+v", got, permanentInvalidArg)
		}
		authErrNoResp := &auth.Error{Err: panickingNetTimeoutErr{}}
		if code, temp := ExtractAuthHTTPStatus(authErrNoResp); code != 0 || temp {
			t.Fatalf("ExtractAuthHTTPStatus(authErr without Response) = (%d, %v), want (0, false)", code, temp)
		}
		if got := ClassifyClientError(authErrNoResp); got != retryableUnknown {
			t.Fatalf("ClassifyClientError(authErr without Response) = %+v, want %+v", got, retryableUnknown)
		}
	})

	t.Run("single_child_panicking_is_preserves_inner_eof", func(t *testing.T) {
		err := &panickingIsErr{err: io.EOF}
		if got := Classify(err); got != retryableConn {
			t.Fatalf("Classify(panickingIsErr{EOF}) = %+v, want %+v", got, retryableConn)
		}
		if got := ClassifyClientError(err); got != retryableConn {
			t.Fatalf("ClassifyClientError(panickingIsErr{EOF}) = %+v, want %+v", got, retryableConn)
		}
	})

	t.Run("single_child_panicking_grpc_status_preserves_inner_unavailable", func(t *testing.T) {
		err := &panickingGRPCStatusErr{err: status.Error(codes.Unavailable, "backend down")}
		if got := Classify(err); got != retryableUnavail {
			t.Fatalf("Classify(panickingGRPCStatusErr{Unavailable}) = %+v, want %+v", got, retryableUnavail)
		}
		if got := ClassifyClientError(err); got != retryableUnavail {
			t.Fatalf("ClassifyClientError(panickingGRPCStatusErr{Unavailable}) = %+v, want %+v", got, retryableUnavail)
		}
	})

	t.Run("single_child_panicking_as_preserves_inner_api_error", func(t *testing.T) {
		stErr := mustStatusWithDetails(t, codes.PermissionDenied, "rate limit", &errdetails.ErrorInfo{
			Reason: "RATE_LIMIT_EXCEEDED",
			Domain: "bigquery.googleapis.com",
		})
		parsed, ok := apierror.FromError(stErr)
		if !ok || parsed == nil {
			t.Fatal("apierror.FromError(stErr) failed in test setup")
		}
		got, ok := ExtractAPIError(&panickingAsErr{err: parsed})
		if !ok || got == nil || got.Reason() != "RATE_LIMIT_EXCEEDED" {
			t.Fatalf("ExtractAPIError(panickingAsErr{APIError}) = (%v, %v), want RATE_LIMIT_EXCEEDED", got, ok)
		}
	})

	t.Run("multi_wrap_newline_unknown_credential_type", func(t *testing.T) {
		err := fmt.Errorf("unknown credential type: %w\n%w", errors.New("foo"), errors.New("bar"))
		if !IsPermanentCredentialConfigMessage(err) {
			t.Fatal("IsPermanentCredentialConfigMessage(newline multi-wrap) = false, want true")
		}
		branches := SplitJoinedErrors(err)
		if len(branches) != 2 {
			t.Fatalf("SplitJoinedErrors(newline multi-wrap) len = %d, want 2", len(branches))
		}
		for i, b := range branches {
			if strings.Contains(b.Error(), "::") {
				t.Fatalf("branch %d corrupted with double colon: %q", i, b.Error())
			}
		}
		if got := ClassifyClientError(err); got != permanentAuth {
			t.Fatalf("ClassifyClientError(newline multi-wrap unknown cred) = %+v, want %+v", got, permanentAuth)
		}
	})

	t.Run("multi_wrap_newline_credentials_url_parse", func(t *testing.T) {
		parseErr := &url.Error{Op: "parse", URL: "://bad", Err: errors.New("missing protocol scheme")}
		errWithTypedNil := fmt.Errorf("credentials: %w\n%w", parseErr, (*fs.PathError)(nil))
		if !IsCredentialURLParseError(errWithTypedNil) {
			t.Fatal("IsCredentialURLParseError(newline multi-wrap with typed-nil) = false, want true")
		}
		if got := ClassifyClientError(errWithTypedNil); got != permanentAuth {
			t.Fatalf("ClassifyClientError(newline multi-wrap cred URL parse) = %+v, want %+v", got, permanentAuth)
		}
		errTwoPerm := fmt.Errorf("credentials: %w\n%w", parseErr, errors.New("unknown credential type: bad"))
		if !IsCredentialURLParseError(errTwoPerm) {
			t.Fatal("IsCredentialURLParseError(newline multi-wrap two permanent) = false, want true")
		}
		if got := ClassifyClientError(errTwoPerm); got != permanentAuth {
			t.Fatalf("ClassifyClientError(newline multi-wrap two permanent) = %+v, want %+v", got, permanentAuth)
		}
		plainJoin := errors.Join(errors.New("credentials: bad"), parseErr)
		if IsCredentialURLParseError(plainJoin) {
			t.Fatal("IsCredentialURLParseError(plain errors.Join) = true, want false")
		}
	})

	t.Run("multi_wrap_space_credentials_missing", func(t *testing.T) {
		err := fmt.Errorf("credentials: missing %w %w", errors.New("client_id"), errors.New("client_secret"))
		if !IsPermanentCredentialConfigMessage(err) {
			t.Fatal("IsPermanentCredentialConfigMessage(space multi-wrap) = false, want true")
		}
		if got := ClassifyClientError(err); got != permanentAuth {
			t.Fatalf("ClassifyClientError(space multi-wrap credentials missing) = %+v, want %+v", got, permanentAuth)
		}
	})

	t.Run("custom_multi_wrapper_trailing_colon_and_space_only_typed_nil", func(t *testing.T) {
		colonErr := &customMultiPrefixErr{
			msg:  "unknown credential type: ",
			errs: []error{(*fs.PathError)(nil)},
		}
		if !IsPermanentCredentialConfigMessage(colonErr) {
			t.Fatal("IsPermanentCredentialConfigMessage(custom multi colon) = false, want true")
		}
		if got := ClassifyClientError(colonErr); got != permanentAuth {
			t.Fatalf("ClassifyClientError(custom multi colon) = %+v, want %+v", got, permanentAuth)
		}
		colonNoSpaceErr := &customMultiPrefixErr{
			msg:  "unknown credential type:",
			errs: []error{errors.New("foo")},
		}
		if got := ClassifyClientError(colonNoSpaceErr); got != permanentAuth {
			t.Fatalf("ClassifyClientError(custom multi trailing colon no space) = %+v, want %+v", got, permanentAuth)
		}
		spaceErr := &customMultiPrefixErr{
			msg:  "credentials: missing ",
			errs: []error{(*fs.PathError)(nil)},
		}
		if !IsPermanentCredentialConfigMessage(spaceErr) {
			t.Fatal("IsPermanentCredentialConfigMessage(custom multi space) = false, want true")
		}
		if got := ClassifyClientError(spaceErr); got != permanentAuth {
			t.Fatalf("ClassifyClientError(custom multi space) = %+v, want %+v", got, permanentAuth)
		}
	})
}

func TestExtractAPIErrorFromGRPCStatusDetails(t *testing.T) {
	stErr := mustStatusWithDetails(t, codes.PermissionDenied, "quota exceeded", &errdetails.ErrorInfo{
		Reason: "RATE_LIMIT_EXCEEDED",
		Domain: "bigquery.googleapis.com",
	})

	t.Run("bare_grpc_status_with_error_info", func(t *testing.T) {
		got, ok := ExtractAPIError(stErr)
		if !ok || got == nil || got.Reason() != "RATE_LIMIT_EXCEEDED" {
			t.Fatalf("ExtractAPIError(stErr) = (%v, %v), want RATE_LIMIT_EXCEEDED", got, ok)
		}
	})

	t.Run("joined_panicking_leaf_and_grpc_status_with_error_info", func(t *testing.T) {
		got, ok := ExtractAPIError(errors.Join(panickingLeafErr{}, stErr))
		if !ok || got == nil || got.Reason() != "RATE_LIMIT_EXCEEDED" {
			t.Fatalf("ExtractAPIError(Join(panickingLeaf, stErr)) = (%v, %v), want RATE_LIMIT_EXCEEDED", got, ok)
		}
	})

	t.Run("single_child_panicking_grpc_wrapper_over_status_with_error_info", func(t *testing.T) {
		got, ok := ExtractAPIError(&panickingGRPCStatusErr{err: stErr})
		if !ok || got == nil || got.Reason() != "RATE_LIMIT_EXCEEDED" {
			t.Fatalf("ExtractAPIError(panickingGRPCStatusErr{stErr}) = (%v, %v), want RATE_LIMIT_EXCEEDED", got, ok)
		}
	})
}
