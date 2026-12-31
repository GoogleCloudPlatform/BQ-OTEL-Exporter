// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"syscall"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"github.com/googleapis/gax-go/v2/apierror"
	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Class is how the exporter must react to a failure.
type Class int

const (
	// Permanent will never succeed on retry. The affected rows or batch are
	// dropped instead of retried. Rows the service rejects one by one are also
	// counted and, when quarantine is enabled, written to the quarantine table.
	Permanent Class = iota
	// Retryable is transient and should be retried with backoff.
	Retryable
	// Uncertain means the append may or may not have been applied. Replaying
	// it can duplicate rows, which the at-least-once contract permits and the
	// dedup SQL cleans up.
	Uncertain
)

func (c Class) String() string {
	switch c {
	case Permanent:
		return "permanent"
	case Retryable:
		return "retryable"
	case Uncertain:
		return "uncertain"
	default:
		return "unknown"
	}
}

// Owner names the component responsible for acting on a failure.
//
// Exactly one owner per class is the whole point: two components retrying the
// same failure multiplies attempts and makes the duplicate bound described in
// docs/schema-rationale.md meaningless.
type Owner int

const (
	// OwnerExporter handles the failure in-process: drop, fail fast, or
	// recreate the stream.
	OwnerExporter Owner = iota
	// OwnerExporterHelper means the exporter returns the error and lets
	// exporterhelper own backoff and replay.
	OwnerExporterHelper
)

func (o Owner) String() string {
	switch o {
	case OwnerExporter:
		return "exporter"
	case OwnerExporterHelper:
		return "exporterhelper"
	default:
		return "unknown"
	}
}

// Verdict is one row of the error matrix that Classify implements.
type Verdict struct {
	Class Class
	Owner Owner
	// Label is the bounded metric label for this failure kind. It must never
	// carry anything derived from telemetry content.
	Label string
	// StreamRecreate indicates the stream is unusable: Writer retires it and
	// the batch is replayed on a fresh stream. Writer paces consecutive
	// recreations with a cooldown and, once a sustained outage outlives
	// WriterOptions.RetryHorizon, fails the batch instead.
	StreamRecreate bool
	// SingleRecreate narrows StreamRecreate for a FailedPrecondition that
	// names no stream-scoped cause. The failed precondition may belong to the
	// project, the dataset, or an encryption key rather than the stream, so
	// Writer grants one fresh stream per failure streak. When that stream
	// fails the same way, Writer keeps it rather than recreating it, and
	// WriterOptions.QuarantineEnabled describes whether the batch then fails
	// permanently or goes back for retry.
	SingleRecreate bool
}

// Metric labels. Bounded by construction: this list is the whole domain.
const (
	LabelQuota           = "quota_exhausted"
	LabelOversizeRequest = "oversize_request"
	LabelUnavailable     = "unavailable"
	LabelInternal        = "internal"
	LabelPermission      = "permission_denied"
	LabelAuth            = "credential"
	LabelInvalidStream   = "invalid_stream"
	LabelSchemaMismatch  = "schema_mismatch"
	LabelInvalidArgument = "invalid_argument"
	LabelUncertainAck    = "uncertain_ack"
	LabelConnection      = "connection"
	LabelCanceled        = "request_canceled"
	LabelShutdown        = "shutdown_timeout"
	LabelUnknown         = "unknown"
)

// throughputQuotaPrefix is the message prefix BigQuery uses for AppendRows
// throughput exhaustion. Kept for tests that reference the canonical message.
const throughputQuotaPrefix = "Exceeds 'AppendRows throughput' quota"

// oversizeResourceExhaustedSubstrings identify ResourceExhausted errors caused
// by a single message or request exceeding a static size limit rather than
// transient quota, concurrent-connection, or rate-limit contention.
var oversizeResourceExhaustedSubstrings = []string{
	"message larger than max",
	"request payload size exceeds",
	"exceeds 'appendrows request size'",
	"request size limit",
}

func isOversizeResourceExhausted(msg string) bool {
	lower := strings.ToLower(msg)
	for _, sub := range oversizeResourceExhaustedSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// schemaMismatchMarkers appear in lowercase INVALID_ARGUMENT messages when
// the row descriptor no longer matches the destination table (for example due
// to mid-run schema drift).
var schemaMismatchMarkers = []string{
	"schema mismatch",
	"schema_mismatch",
	"input schema has more fields than bigquery schema",
	"incompatible schema",
	"does not match table schema",
	"schema has changed",
}

func isSchemaMismatchMessage(msg string) bool {
	lower := strings.ToLower(msg)
	for _, m := range schemaMismatchMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// Classify maps an append error onto the error matrix: the failure class, the
// component that owns the reaction, and a bounded metric label.
func Classify(err error) Verdict {
	if err == nil {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
	}

	s, ok := status.FromError(err)
	if !ok {
		switch {
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			// Connection close is expected under normal operation.
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
		case errors.Is(err, context.DeadlineExceeded):
			// The server may have applied the append before the deadline
			// fired, so a replay can duplicate.
			return Verdict{Class: Uncertain, Owner: OwnerExporterHelper, Label: LabelUncertainAck}
		case errors.Is(err, context.Canceled):
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelCanceled}
		default:
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
		}
	}

	for _, detail := range s.Details() {
		se, ok := detail.(*storagepb.StorageError)
		if !ok || se == nil {
			continue
		}
		switch se.GetCode() {
		case storagepb.StorageError_SCHEMA_MISMATCH_EXTRA_FIELDS:
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelSchemaMismatch, StreamRecreate: true}
		case storagepb.StorageError_STREAM_NOT_FOUND,
			storagepb.StorageError_INVALID_STREAM_STATE,
			storagepb.StorageError_INVALID_STREAM_TYPE,
			storagepb.StorageError_STREAM_ALREADY_COMMITTED,
			storagepb.StorageError_STREAM_FINALIZED,
			storagepb.StorageError_TABLE_NOT_FOUND:
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidStream, StreamRecreate: true}
		case storagepb.StorageError_OFFSET_ALREADY_EXISTS,
			storagepb.StorageError_OFFSET_OUT_OF_RANGE,
			storagepb.StorageError_CMEK_NOT_PROVIDED,
			storagepb.StorageError_INVALID_CMEK_PROVIDED,
			storagepb.StorageError_CMEK_ENCRYPTION_ERROR:
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}
		case storagepb.StorageError_KMS_PERMISSION_DENIED:
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission}
		case storagepb.StorageError_KMS_SERVICE_ERROR:
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
		}
	}

	switch s.Code() {
	case codes.ResourceExhausted:
		// Static message/request size overruns cannot succeed on retry with
		// the same payload. All other ResourceExhausted statuses (throughput
		// quota, concurrent connection quota, rate limits) are transient.
		if isOversizeResourceExhausted(s.Message()) {
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelQuota}
		}
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota}

	case codes.Unavailable:
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}

	case codes.Internal, codes.Aborted:
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelInternal}

	case codes.DeadlineExceeded:
		return Verdict{Class: Uncertain, Owner: OwnerExporterHelper, Label: LabelUncertainAck}

	case codes.Canceled:
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelCanceled}

	case codes.PermissionDenied:
		var googleErr *googleapi.Error
		_ = errors.As(err, &googleErr)
		apiErr, _ := ExtractAPIError(err)
		if HasRetryableQuotaDetail(googleErr, apiErr, s) {
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota}
		}
		// Fail fast and name the permission: an operator cannot fix this by
		// waiting, and burning retries hides the real problem.
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission}

	case codes.Unauthenticated:
		// Credential refresh is bounded-retryable at the auth layer.
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelAuth}

	case codes.NotFound:
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidStream, StreamRecreate: true}

	case codes.FailedPrecondition:
		// Often an invalid or finalized stream, but with no stream-scoped
		// StorageError the precondition may be the project's, the dataset's,
		// or an encryption key's, which no fresh stream fixes. One recreation
		// per failure streak tells the two apart.
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidStream, StreamRecreate: true, SingleRecreate: true}

	case codes.InvalidArgument:
		if isSchemaMismatchMessage(s.Message()) {
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelSchemaMismatch, StreamRecreate: true}
		}
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}

	default:
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
	}
}

// ClassifySubRequest classifies an AppendRows sub-request error. When adaptive
// backpressure can still split the batch smaller (canSplitSmaller is true) and
// a multi-row sub-request hits a request-size ResourceExhausted error, it
// returns a Retryable verdict owned by exporterhelper so the batch is replayed
// at a smaller split threshold. A single-row oversize error, an oversize error
// already at the minimum split threshold, or a disabled backpressure
// configuration keeps the permanent Classify verdict.
func ClassifySubRequest(err error, rowCount int, canSplitSmaller bool) Verdict {
	v := Classify(err)
	if canSplitSmaller && rowCount > 1 && v.Class == Permanent && v.Label == LabelQuota {
		if s, ok := status.FromError(err); ok && s.Code() == codes.ResourceExhausted && isOversizeResourceExhausted(s.Message()) {
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelOversizeRequest}
		}
	}
	return v
}

// PermissionHint renders an actionable message for an authorization failure,
// naming the permission and the identity rather than echoing the raw error.
func PermissionHint(table string) string {
	return "append denied on " + table +
		": the writing identity needs bigquery.tables.updateData on this table" +
		" (the write-only custom role, or roles/bigquery.dataEditor)"
}

func unwrapClientURLErrors(err error) error {
	cur := err
	for {
		var urlErr *url.Error
		if !errors.As(cur, &urlErr) || urlErr == nil || urlErr.Err == nil {
			return cur
		}
		cur = urlErr.Err
	}
}

// IsTLSCertVerificationError reports whether err is a permanent TLS
// certificate verification or non-TLS record-header failure.
func IsTLSCertVerificationError(err error) bool {
	var (
		certVerifyErr    *tls.CertificateVerificationError
		recordHeaderVal  tls.RecordHeaderError
		recordHeaderPtr  *tls.RecordHeaderError
		unknownAuthVal   x509.UnknownAuthorityError
		unknownAuthPtr   *x509.UnknownAuthorityError
		certInvalidVal   x509.CertificateInvalidError
		certInvalidPtr   *x509.CertificateInvalidError
		hostErrVal       x509.HostnameError
		hostErrPtr       *x509.HostnameError
		sysRootsErrVal   x509.SystemRootsError
		sysRootsErrPtr   *x509.SystemRootsError
		insecureAlgVal   x509.InsecureAlgorithmError
		insecureAlgPtr   *x509.InsecureAlgorithmError
		constraintErrVal x509.ConstraintViolationError
		constraintErrPtr *x509.ConstraintViolationError
		unhandledExtVal  x509.UnhandledCriticalExtension
		unhandledExtPtr  *x509.UnhandledCriticalExtension
	)
	return errors.As(err, &certVerifyErr) ||
		errors.As(err, &recordHeaderVal) ||
		errors.As(err, &recordHeaderPtr) ||
		errors.As(err, &unknownAuthVal) ||
		errors.As(err, &unknownAuthPtr) ||
		errors.As(err, &certInvalidVal) ||
		errors.As(err, &certInvalidPtr) ||
		errors.As(err, &hostErrVal) ||
		errors.As(err, &hostErrPtr) ||
		errors.As(err, &sysRootsErrVal) ||
		errors.As(err, &sysRootsErrPtr) ||
		errors.As(err, &insecureAlgVal) ||
		errors.As(err, &insecureAlgPtr) ||
		errors.As(err, &constraintErrVal) ||
		errors.As(err, &constraintErrPtr) ||
		errors.As(err, &unhandledExtVal) ||
		errors.As(err, &unhandledExtPtr)
}

// IsPermanentCredentialConfigMessage reports whether err carries a known
// permanent credential-configuration or ADC-discovery error message. It does not
// match bare JSON syntax/type errors so callers handling BigQuery REST
// responses do not treat transient non-JSON proxy/gateway bodies as permanent.
func IsPermanentCredentialConfigMessage(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "gdch_service_account") ||
		strings.Contains(lower, "does not match the universe domain") ||
		strings.Contains(lower, "universe_domain") ||
		strings.Contains(lower, "unsupported credentials type") ||
		strings.Contains(lower, "missing 'type' field in credentials") ||
		strings.Contains(lower, "parsing credentials json") ||
		strings.Contains(lower, "parsing credentials file") ||
		strings.Contains(lower, "loading credentials file") ||
		strings.Contains(lower, "loading credentials.json") ||
		strings.Contains(lower, "has unsupported type") ||
		strings.Contains(lower, "could not find default credentials")
}

// IsTransientSocketErrno reports whether errno represents a transient socket
// or network condition that should be retried as a connection error.
func IsTransientSocketErrno(errno syscall.Errno) bool {
	return isTransientSocketErrno(errno)
}

func isPermanentClientCredentialError(err error) bool {
	var (
		syntaxErr    *json.SyntaxError
		unmarshalErr *json.UnmarshalTypeError
	)
	if errors.As(err, &syntaxErr) || errors.As(err, &unmarshalErr) {
		return true
	}
	return IsPermanentCredentialConfigMessage(err)
}

// IsQuotaAPIReason reports whether a BigQuery legacy or AIP-193 error reason
// indicates retryable quota or rate-limit throttling.
func IsQuotaAPIReason(reason string) bool {
	r := strings.ToLower(strings.TrimSpace(reason))
	r = strings.ReplaceAll(r, "_", "")
	r = strings.ReplaceAll(r, "-", "")
	switch r {
	case "apilimitexceeded",
		"ratelimitexceeded",
		"userratelimitexceeded",
		"jobratelimitexceeded",
		"quotaexceeded",
		"resourcequotaexceeded",
		"resourceexhausted":
		return true
	default:
		return false
	}
}

// HasRetryableQuotaDetail reports whether an HTTP 403 or gRPC PermissionDenied
// error carries a retryable quota/rate-limit signal: either a known quota
// reason (in googleapi.Error.Errors, apierror.APIError.Reason, or gRPC
// errdetails.ErrorInfo) or a typed google.rpc.QuotaFailure paired with
// google.rpc.RetryInfo. Plain IAM permission denials and QuotaFailure details
// without RetryInfo return false.
func HasRetryableQuotaDetail(
	googleErr *googleapi.Error,
	apiErr *apierror.APIError,
	grpcStatus *status.Status,
) bool {
	if googleErr != nil {
		for _, item := range googleErr.Errors {
			if IsQuotaAPIReason(item.Reason) {
				return true
			}
		}
	}
	hasQuotaFailure := false
	hasRetryInfo := false
	if apiErr != nil {
		if IsQuotaAPIReason(apiErr.Reason()) {
			return true
		}
		details := apiErr.Details()
		if details.QuotaFailure != nil {
			hasQuotaFailure = true
		}
		if details.RetryInfo != nil {
			hasRetryInfo = true
		}
	}
	if grpcStatus != nil {
		for _, detail := range grpcStatus.Details() {
			switch d := detail.(type) {
			case *errdetails.ErrorInfo:
				if d != nil && IsQuotaAPIReason(d.GetReason()) {
					return true
				}
			case *errdetails.QuotaFailure:
				if d != nil {
					hasQuotaFailure = true
				}
			case *errdetails.RetryInfo:
				if d != nil {
					hasRetryInfo = true
				}
			}
		}
	}
	return hasQuotaFailure && hasRetryInfo
}

// extractMetadataHTTPCode reads the HTTP status code from a GCE compute
// metadata error without promoting the indirect cloud.google.com/go/compute/metadata
// dependency to a direct module requirement.
func extractMetadataHTTPCode(err error) int {
	const maxDepth = 32
	var walk func(cur error, depth int) int
	walk = func(cur error, depth int) int {
		if cur == nil || depth >= maxDepth {
			return 0
		}
		rv := reflect.ValueOf(cur)
		if rv.Kind() == reflect.Pointer {
			if !rv.IsNil() {
				rv = rv.Elem()
			}
		}
		if rv.Kind() == reflect.Struct {
			rt := rv.Type()
			if rt.PkgPath() == "cloud.google.com/go/compute/metadata" && rt.Name() == "Error" {
				if f := rv.FieldByName("Code"); f.IsValid() && f.Kind() == reflect.Int {
					if code := int(f.Int()); code >= 100 && code <= 599 {
						return code
					}
				}
			}
		}
		if u, ok := cur.(interface{ Unwrap() error }); ok {
			if code := walk(u.Unwrap(), depth+1); code != 0 {
				return code
			}
		}
		if u, ok := cur.(interface{ Unwrap() []error }); ok {
			for _, child := range u.Unwrap() {
				if code := walk(child, depth+1); code != 0 {
					return code
				}
			}
		}
		return 0
	}
	if code := walk(err, 0); code != 0 {
		return code
	}
	// Fallback for wrapped metadata.Error formatted as "compute: Received <NNN> `...`".
	msg := err.Error()
	const prefix = "compute: Received "
	if idx := strings.Index(msg, prefix); idx >= 0 {
		rest := msg[idx+len(prefix):]
		if len(rest) >= 4 && rest[3] == ' ' {
			if code, parseErr := strconv.Atoi(rest[:3]); parseErr == nil && code >= 100 && code <= 599 {
				return code
			}
		}
	}
	return 0
}

func isAuthPrefixBoundary(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == ':' || b == '"' || b == '\''
}

// extractAuthMessageHTTPStatus parses HTTP status codes formatted by
// cloud.google.com/go/auth impersonation and STS/WIF token providers as
// "impersonate: status code <NNN>: <body>" or
// "credentials: status code <NNN>: <body>". It requires an explicit token
// boundary before the prefix and exactly three ASCII digits in [100, 599]
// followed immediately by ':'.
func extractAuthMessageHTTPStatus(msg string) (code int, body string, ok bool) {
	for _, prefix := range []string{"impersonate: status code ", "credentials: status code "} {
		for off := 0; off < len(msg); {
			rel := strings.Index(msg[off:], prefix)
			if rel < 0 {
				break
			}
			idx := off + rel
			if idx == 0 || isAuthPrefixBoundary(msg[idx-1]) {
				rest := msg[idx+len(prefix):]
				if len(rest) >= 4 &&
					rest[0] >= '1' && rest[0] <= '5' &&
					rest[1] >= '0' && rest[1] <= '9' &&
					rest[2] >= '0' && rest[2] <= '9' &&
					rest[3] == ':' {
					if parsed, err := strconv.Atoi(rest[:3]); err == nil && parsed >= 100 && parsed <= 599 {
						return parsed, strings.TrimSpace(rest[4:]), true
					}
				}
			}
			off = idx + len(prefix)
		}
	}
	return 0, "", false
}

func authBodyHasRetryableQuota(body []byte) bool {
	var envelope struct {
		Error struct {
			Status string `json:"status"`
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
			Details []struct {
				Type   string `json:"@type"`
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&envelope); err != nil {
		return false
	}
	if IsQuotaAPIReason(envelope.Error.Status) {
		return true
	}
	for _, item := range envelope.Error.Errors {
		if IsQuotaAPIReason(item.Reason) {
			return true
		}
	}
	hasQuotaFailure := false
	hasRetryInfo := false
	for _, detail := range envelope.Error.Details {
		if strings.HasSuffix(detail.Type, "/google.rpc.ErrorInfo") && IsQuotaAPIReason(detail.Reason) {
			return true
		}
		if strings.HasSuffix(detail.Type, "/google.rpc.QuotaFailure") {
			hasQuotaFailure = true
		}
		if strings.HasSuffix(detail.Type, "/google.rpc.RetryInfo") {
			hasRetryInfo = true
		}
	}
	return hasQuotaFailure && hasRetryInfo
}

// HasRetryableAuthQuotaBody reports whether an OAuth2, IAM impersonation, or
// STS/WIF HTTP 403 authentication error carries a structured JSON quota or
// rate-limit body (AIP-193 ErrorInfo reason, RESOURCE_EXHAUSTED status, legacy
// errors[].reason, or QuotaFailure paired with RetryInfo) that should be
// retried as quota rather than treated as a permanent permission denial.
func HasRetryableAuthQuotaBody(err error) bool {
	if err == nil {
		return false
	}
	var oauthErr *oauth2.RetrieveError
	if errors.As(err, &oauthErr) && oauthErr != nil && len(oauthErr.Body) > 0 {
		if authBodyHasRetryableQuota(oauthErr.Body) {
			return true
		}
	}
	var authErr *auth.Error
	if errors.As(err, &authErr) && authErr != nil && len(authErr.Body) > 0 {
		if authBodyHasRetryableQuota(authErr.Body) {
			return true
		}
	}
	if _, body, ok := extractAuthMessageHTTPStatus(err.Error()); ok && body != "" {
		return authBodyHasRetryableQuota([]byte(body))
	}
	return false
}

// ExtractAuthHTTPStatus extracts an HTTP status code and temporary flag from
// OAuth2, IAM/STS, and GCE metadata authentication errors
// (*oauth2.RetrieveError, *auth.Error, GCE compute/metadata.Error, and
// cloud.google.com/go/auth impersonate/credentials status-code errors). It
// returns (0, false) when none of those carriers are present.
func ExtractAuthHTTPStatus(err error) (code int, temporary bool) {
	if err == nil {
		return 0, false
	}
	var oauthErr *oauth2.RetrieveError
	if errors.As(err, &oauthErr) && oauthErr != nil && oauthErr.Response != nil {
		code = oauthErr.Response.StatusCode
	}
	var authErr *auth.Error
	if errors.As(err, &authErr) && authErr != nil {
		if code == 0 && authErr.Response != nil {
			code = authErr.Response.StatusCode
		}
		temporary = authErr.Temporary()
	}
	if code == 0 {
		code = extractMetadataHTTPCode(err)
	}
	if code == 0 {
		if parsed, _, ok := extractAuthMessageHTTPStatus(err.Error()); ok {
			code = parsed
		}
	}
	return code, temporary
}

// ExtractAPIError returns a structured *apierror.APIError from err, preferring
// an already-parsed *apierror.APIError in the unwrap chain (such as one
// attached by gensupport.WrapError via googleapi.Error.Wrap) over
// apierror.FromError, which otherwise inspects the wrapped gRPC status first
// and drops HTTP ErrorInfo details.
func ExtractAPIError(err error) (*apierror.APIError, bool) {
	if err == nil {
		return nil, false
	}
	var apiErr *apierror.APIError
	if errors.As(err, &apiErr) && apiErr != nil {
		return apiErr, true
	}
	return apierror.FromError(err)
}

// ClassifyClientError maps a Storage Write client-creation error onto the
// exporter error matrix. Known configuration, local file, TLS verification,
// credential-syntax, non-transient OS errno, HTTP 3xx/4xx/501, and permanent gRPC
// errors (InvalidArgument, FailedPrecondition, NotFound, AlreadyExists,
// OutOfRange, Unimplemented, DataLoss, Unauthenticated, and non-quota
// PermissionDenied) remain permanent, while transient network/DNS/dial/EOF/
// context/HTTP/gRPC errors and unrecognized failures default to retryable so
// novel transient failures never drop telemetry permanently.
func ClassifyClientError(err error) Verdict {
	if err == nil {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
	}

	// Unwrap *url.Error before checking net.Error so *url.Error-wrapped TLS
	// verification, filesystem, or credential errors are not masked as
	// transient network failures.
	inner := unwrapClientURLErrors(err)

	if errors.Is(inner, context.Canceled) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelCanceled}
	}
	if errors.Is(inner, context.DeadlineExceeded) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	}
	if IsTLSCertVerificationError(inner) {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	}
	// Check *fs.PathError before network checks because local filesystem errors
	// (such as ENOENT/EACCES on credential or CA files) wrap syscall.Errno,
	// which satisfies net.Error.
	var pathErr *fs.PathError
	if errors.As(inner, &pathErr) && pathErr != nil {
		if errors.Is(pathErr, os.ErrDeadlineExceeded) {
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
		}
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	}
	if errors.Is(inner, io.EOF) || errors.Is(inner, io.ErrUnexpectedEOF) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	}
	var dnsErr *net.DNSError
	if errors.As(inner, &dnsErr) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	}
	var opErr *net.OpError
	if errors.As(inner, &opErr) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	}
	var errno syscall.Errno
	hasErrno := errors.As(inner, &errno)
	if hasErrno {
		if errno.Timeout() || isTransientSocketErrno(errno) {
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
		}
	} else {
		var netErr net.Error
		if errors.As(inner, &netErr) && netErr.Timeout() {
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
		}
	}

	httpCode := 0
	var googleErr *googleapi.Error
	if errors.As(inner, &googleErr) && googleErr != nil {
		httpCode = googleErr.Code
	} else if errors.As(err, &googleErr) && googleErr != nil {
		httpCode = googleErr.Code
	}
	authCode, authTemp := ExtractAuthHTTPStatus(inner)
	if authCode == 0 || !authTemp {
		outerCode, outerTemp := ExtractAuthHTTPStatus(err)
		if authCode == 0 {
			authCode = outerCode
		}
		authTemp = authTemp || outerTemp
	}
	if httpCode == 0 {
		httpCode = authCode
	}
	grpcStatus, hasGRPC := status.FromError(inner)
	if !hasGRPC {
		grpcStatus, hasGRPC = status.FromError(err)
	}
	apiErr, hasAPIErr := ExtractAPIError(inner)
	if !hasAPIErr {
		apiErr, hasAPIErr = ExtractAPIError(err)
	}
	if hasAPIErr {
		if httpCode == 0 {
			httpCode = apiErr.HTTPCode()
		}
		if !hasGRPC || grpcStatus.Code() == codes.Unknown {
			if st := apiErr.GRPCStatus(); st != nil && st.Code() != codes.Unknown {
				grpcStatus = st
				hasGRPC = true
			}
		}
	}

	switch {
	case httpCode >= http.StatusMultipleChoices && httpCode < http.StatusBadRequest:
		// Refused 3xx redirects from googlehttp (CheckRedirect: refuseRedirects)
		// indicate a misconfigured or intercepting endpoint; fail fast as
		// permanent instead of retrying as unknown.
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}
	case httpCode == http.StatusRequestTimeout,
		httpCode == http.StatusConflict,
		httpCode == http.StatusPreconditionFailed,
		httpCode == http.StatusBadGateway,
		httpCode == http.StatusServiceUnavailable,
		httpCode == http.StatusGatewayTimeout:
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	case httpCode == http.StatusTooManyRequests:
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota}
	case httpCode == http.StatusNotImplemented:
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}
	case httpCode >= 500 && httpCode < 600:
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelInternal}
	case httpCode == http.StatusUnauthorized:
		// Unlike runtime RPCs on an already-constructed client (Classify and
		// destination preparation), NewClient 401 failures occur during fresh
		// credential or token-endpoint initialization (e.g. revoked keys or
		// invalid OAuth client credentials) and fail fast as permanent.
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	case httpCode == http.StatusForbidden:
		var st *status.Status
		if hasGRPC {
			st = grpcStatus
		}
		if HasRetryableQuotaDetail(googleErr, apiErr, st) ||
			(googleErr == nil && authCode == http.StatusForbidden && (HasRetryableAuthQuotaBody(inner) || HasRetryableAuthQuotaBody(err))) {
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota}
		}
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission}
	case httpCode >= 400 && httpCode < 500:
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}
	}
	if authTemp {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	}

	if hasGRPC {
		switch grpcStatus.Code() {
		case codes.Unavailable, codes.DeadlineExceeded:
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
		case codes.ResourceExhausted:
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota}
		case codes.Internal, codes.Aborted:
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelInternal}
		case codes.Canceled:
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelCanceled}
		case codes.PermissionDenied:
			if HasRetryableQuotaDetail(googleErr, apiErr, grpcStatus) {
				return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota}
			}
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission}
		case codes.Unauthenticated:
			// NewClient credential-initialization Unauthenticated fails fast
			// as permanent; runtime AppendRows Unauthenticated stays retryable
			// in Classify for bearer-token refresh.
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
		case codes.InvalidArgument,
			codes.FailedPrecondition,
			codes.NotFound,
			codes.AlreadyExists,
			codes.OutOfRange,
			codes.Unimplemented,
			codes.DataLoss:
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}
		default:
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}
		}
	}

	if isPermanentClientCredentialError(inner) || isPermanentClientCredentialError(err) {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	}
	if hasErrno {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
	}
	return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}
}
