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
	"go.opentelemetry.io/collector/consumer/consumererror"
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

// HasNonURLNetError reports whether err contains a net.Error in its unwrap
// tree other than *url.Error and syscall.Errno. When timeoutOnly is true, only
// non-*url.Error net.Error values whose Timeout() method returns true match.
// Walking the unwrap tree instead of collapsing to a single *url.Error.Err
// preserves sibling branches in errors.Join chains.
func HasNonURLNetError(err error, timeoutOnly bool) bool {
	const maxDepth = 64
	const maxNodes = 256
	visited := 0
	var walk func(cur error, depth int) bool
	walk = func(cur error, depth int) bool {
		if cur == nil || depth >= maxDepth || visited >= maxNodes {
			return false
		}
		if rv := reflect.ValueOf(cur); rv.Kind() == reflect.Pointer && rv.IsNil() {
			return false
		}
		visited++
		//nolint:errorlint // Walk inspects each node directly so *url.Error and syscall.Errno are skipped without dropping errors.Join siblings.
		switch v := cur.(type) {
		case *url.Error:
			if v != nil && v.Err != nil {
				return walk(v.Err, depth+1)
			}
			return false
		case syscall.Errno, *syscall.Errno:
			return false
		}
		//nolint:errorlint // Direct node check inside explicit Unwrap/errors.Join tree walk.
		if ne, ok := cur.(net.Error); ok {
			if !timeoutOnly || ne.Timeout() {
				return true
			}
		}
		if u, ok := cur.(interface{ Unwrap() error }); ok {
			if walk(u.Unwrap(), depth+1) {
				return true
			}
		}
		if u, ok := cur.(interface{ Unwrap() []error }); ok {
			for _, child := range u.Unwrap() {
				if walk(child, depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(err, 0)
}

// IsTLSCertVerificationError reports whether err is a permanent TLS
// certificate verification, non-TLS record-header, or HTTPS-to-HTTP scheme
// mismatch failure.
func IsTLSCertVerificationError(err error) bool {
	if errors.Is(err, http.ErrSchemeMismatch) {
		return true
	}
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
// permanent credential-configuration or ADC-discovery error message. Every
// pattern is anchored to explicit credential-validation phrasing so valid
// BigQuery resource names (such as tables named universe_domain_logs,
// gdch_service_account_audit, externalaccount_events, or credentials_audit)
// and generic wrappers around transient errors never false-match.
func IsPermanentCredentialConfigMessage(err error) bool {
	if err == nil || hasNonAuthStructuredAPIError(err) {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "parsing gdch_service_account credentials") ||
		strings.Contains(lower, "gdch_service_account private_key ") ||
		strings.Contains(lower, "gdch_service_account token_uri ") ||
		strings.Contains(lower, "gdch_service_account ca_cert_path") ||
		strings.Contains(lower, "using gdch_service_account credentials") ||
		strings.Contains(lower, "gdch_service_account credential ") ||
		strings.Contains(lower, "credentials: unsupported gdch_service_account format ") ||
		strings.Contains(lower, "credentials: stsaudience must be set") ||
		strings.Contains(lower, "does not match the universe domain") ||
		strings.Contains(lower, "the configured universe domain (") ||
		strings.Contains(lower, "conflicts with embedded universe_domain ") ||
		strings.Contains(lower, "conflicting universe_domain") ||
		strings.Contains(lower, "credentials.universe_domain ") ||
		strings.Contains(lower, "embedded universe_domain ") ||
		strings.Contains(lower, "google_cloud_universe_domain ") ||
		strings.Contains(lower, "credentials.sts_audience ") ||
		strings.Contains(lower, "mtls client certificate is not supported for universe domain ") ||
		strings.Contains(lower, "mtls is not supported for universe domain ") ||
		strings.Contains(lower, "mtls is not supported in any universe other than googleapis.com") ||
		strings.Contains(lower, "impersonated_service_account source_credentials nesting depth exceeds") ||
		strings.Contains(lower, "unsupported credentials type") ||
		strings.Contains(lower, "unexpected leaf credentials type ") ||
		strings.Contains(lower, "unknown credential type: ") ||
		strings.Contains(lower, "missing 'type' field in credentials") ||
		strings.Contains(lower, "missing 'source_credentials' field or 'service_account_impersonation_url' in credentials") ||
		strings.Contains(lower, "missing 'credential_source' field in external_account credentials") ||
		strings.Contains(lower, "missing 'certificate' field in credential_source") ||
		strings.Contains(lower, "parsing credentials json") ||
		strings.Contains(lower, "parsing credentials file ") ||
		strings.Contains(lower, "parsing source_credentials json") ||
		strings.Contains(lower, "parsing credential_source json") ||
		strings.Contains(lower, "parsing certificate json") ||
		strings.Contains(lower, "into go struct field .credential_source of type ") ||
		isCredentialDotFieldUnmarshalMessage(lower) ||
		strings.Contains(lower, "into go struct field credentialsfile.") ||
		strings.Contains(lower, "into go struct field serviceaccountfile.") ||
		strings.Contains(lower, "into go struct field usercredentialsfile.") ||
		strings.Contains(lower, "into go struct field externalaccountfile.") ||
		strings.Contains(lower, "into go struct field externalaccountauthorizeduserfile.") ||
		strings.Contains(lower, "into go struct field impersonatedserviceaccountfile.") ||
		strings.Contains(lower, "into go struct field gdchserviceaccountfile.") ||
		strings.Contains(lower, "into go struct field clientcredentialsfile.") ||
		strings.Contains(lower, "credentials json has unsupported type ") ||
		(strings.Contains(lower, "credentials file ") && strings.Contains(lower, " has unsupported type ")) ||
		strings.Contains(lower, "credentials: both credentials file and json were provided") ||
		strings.Contains(lower, "credentials: both scopes and audience ") ||
		strings.Contains(lower, "credentials: could not parse ") ||
		strings.Contains(lower, "credentials: missing ") ||
		strings.Contains(lower, "credentials: expected type ") ||
		strings.Contains(lower, "credentials: unsupported filetype ") ||
		strings.Contains(lower, "credentials: unsupported unidentified file type") ||
		strings.Contains(lower, "credentials: auth handler must be specified for this credential filetype") ||
		strings.Contains(lower, "credentials: invalid impersonation url format:") ||
		strings.Contains(lower, "credentials: invalid external_account_authorized_user configuration") ||
		strings.Contains(lower, "credentials: unable to parse credential source") ||
		strings.Contains(lower, "credentials: executables need to be explicitly allowed") ||
		strings.Contains(lower, "credentials: invalid `timeout_millis` field") ||
		strings.Contains(lower, `credentials: "certificate" object`) ||
		strings.Contains(lower, "credentials: invalid credential_source file format type") ||
		strings.Contains(lower, "credentials: provided subject_token_field_name not found in credentials") ||
		strings.Contains(lower, "credentials: improperly formatted subject token") ||
		strings.Contains(lower, "credentials: aws version '") ||
		strings.Contains(lower, "google: missing ") ||
		strings.Contains(lower, "auth: options must be provided") ||
		strings.Contains(lower, "auth: client id must be provided") ||
		strings.Contains(lower, "auth: client secret must be provided") ||
		strings.Contains(lower, "auth: auth url must be provided") ||
		strings.Contains(lower, "auth: token url must be provided") ||
		strings.Contains(lower, "auth: auth style must be provided") ||
		strings.Contains(lower, "auth: refresh token must be provided") ||
		strings.Contains(lower, "auth: email must be provided") ||
		strings.Contains(lower, "auth: private key must be provided") ||
		strings.Contains(lower, "externalaccount: audience must be set") ||
		strings.Contains(lower, "externalaccount: subject token type must be set") ||
		strings.Contains(lower, "externalaccount: workforce_pool_user_project should not be set") ||
		strings.Contains(lower, "externalaccount: one of credentialsource") ||
		strings.Contains(lower, "externalaccount: only one of credentialsource") ||
		strings.Contains(lower, "oauth2/google/externalaccount: workforce pool user project should not be set") ||
		strings.Contains(lower, "oauth2/google/externalaccount: missing ") ||
		strings.Contains(lower, "oauth2/google/externalaccount: unable to parse credential source") ||
		strings.Contains(lower, "oauth2/google/externalaccount: executables need to be explicitly allowed") ||
		strings.Contains(lower, "oauth2/google/externalaccount: invalid `timeout_millis` field") ||
		strings.Contains(lower, "oauth2/google/externalaccount: invalid credential_source file format type") ||
		strings.Contains(lower, "oauth2/google/externalaccount: provided subject_token_field_name not found in credentials") ||
		strings.Contains(lower, "oauth2/google/externalaccount: improperly formatted subject token") ||
		strings.Contains(lower, "oauth2/google/externalaccount: aws version '") ||
		strings.Contains(lower, "oauth2/google: token should be created with fields to make it valid") ||
		strings.Contains(lower, "oauth2/google: the credentials do not contain the necessary fields") ||
		strings.Contains(lower, "could not find default credentials")
}

func isCredentialDotFieldUnmarshalMessage(lower string) bool {
	if !strings.Contains(lower, "into go struct field .") {
		return false
	}
	if hasCredentialURLWrapperPrefix(lower) ||
		strings.Contains(lower, "error getting credentials using ") ||
		strings.Contains(lower, "per-rpc creds failed") {
		return true
	}
	dotFields := [...]string{
		"into go struct field .private_key ",
		"into go struct field .private_key_id ",
		"into go struct field .client_email ",
		"into go struct field .client_id ",
		"into go struct field .client_secret ",
		"into go struct field .refresh_token ",
		"into go struct field .credential_source ",
		"into go struct field .credential_source.",
		"into go struct field .service_account_impersonation ",
		"into go struct field .service_account_impersonation.",
		"into go struct field .service_account_impersonation_url ",
		"into go struct field .source_credentials ",
		"into go struct field .source_credentials.",
		"into go struct field .format_version ",
		"into go struct field .service_account_email ",
		"into go struct field .ca_cert_path ",
		"into go struct field .trust_chain_path ",
		"into go struct field .token_uri ",
		"into go struct field .token_url ",
		"into go struct field .token_info_url ",
		"into go struct field .auth_uri ",
		"into go struct field .revoke_url ",
		"into go struct field .quota_project_id ",
		"into go struct field .workforce_pool_user_project ",
		"into go struct field .subject_token_type ",
		"into go struct field .subject_token_field_name ",
		"into go struct field .universe_domain ",
		"into go struct field .cred_verification_url ",
		"into go struct field .regional_cred_verification_url ",
		"into go struct field .imdsv2_session_token_url ",
		"into go struct field .certificate_config_location ",
		"into go struct field .use_default_certificate_config ",
	}
	for _, field := range dotFields {
		if strings.Contains(lower, field) {
			return true
		}
	}
	return false
}

func hasCredentialURLWrapperPrefix(own string) bool {
	lower := strings.ToLower(own)
	prefixes := [...]string{
		"loading credentials",
		"credentials: ",
		"impersonate: ",
		"oauth2/google:",
		"oauth2/google/externalaccount:",
		"auth: cannot fetch token:",
		"externalaccount: ",
	}
	for _, prefix := range prefixes {
		for off := 0; off < len(lower); {
			rel := strings.Index(lower[off:], prefix)
			if rel < 0 {
				break
			}
			idx := off + rel
			if idx == 0 || isAuthPrefixBoundary(lower[idx-1]) {
				return true
			}
			off = idx + len(prefix)
		}
	}
	return false
}

func wrapperOwnMessage(cur, child error) string {
	full := cur.Error()
	if child == nil {
		return full
	}
	if rv := reflect.ValueOf(child); rv.Kind() == reflect.Pointer && rv.IsNil() {
		return full
	}
	childMsg := child.Error()
	if childMsg == "" {
		return full
	}
	if idx := strings.LastIndex(full, childMsg); idx >= 0 {
		return full[:idx] + " " + full[idx+len(childMsg):]
	}
	return full
}

// IsCredentialURLParseError reports whether err contains a local URL syntax
// parse failure (*url.Error with Op == "parse") produced while loading
// credentials configuration or constructing an auth token request. It walks
// the unwrap tree (including through outer net/http *url.Error wrappers such
// as Op == "Get") while tracking whether an ancestor single-child wrapper
// carries a boundary-aligned credential/auth error prefix. Structured non-auth
// API/gRPC errors, unrelated parse errors (including bad URLs whose text
// mentions "credentials: "), and errors.Join siblings without a credential
// ancestor return false.
func IsCredentialURLParseError(err error) bool {
	if err == nil {
		return false
	}
	const maxDepth = 64
	const maxNodes = 256
	visited := 0
	var walk func(cur error, depth int, underCred bool) bool
	walk = func(cur error, depth int, underCred bool) bool {
		if cur == nil || depth >= maxDepth || visited >= maxNodes {
			return false
		}
		if rv := reflect.ValueOf(cur); rv.Kind() == reflect.Pointer && rv.IsNil() {
			return false
		}
		visited++
		//nolint:errorlint // Walk inspects each node directly so outer *url.Error wrappers (e.g. Op == "Get") traverse into nested credential parse errors without dropping errors.Join siblings.
		if urlErr, ok := cur.(*url.Error); ok {
			if urlErr.Op == "parse" {
				return underCred
			}
			return walk(urlErr.Err, depth+1, underCred)
		}
		if u, ok := cur.(interface{ Unwrap() error }); ok {
			child := u.Unwrap()
			nextUnderCred := underCred || hasCredentialURLWrapperPrefix(wrapperOwnMessage(cur, child))
			if walk(child, depth+1, nextUnderCred) {
				return true
			}
		}
		if u, ok := cur.(interface{ Unwrap() []error }); ok {
			for _, child := range u.Unwrap() {
				if walk(child, depth+1, underCred) {
					return true
				}
			}
		}
		return false
	}
	if !walk(err, 0, false) {
		return false
	}
	return !hasNonAuthStructuredAPIError(err)
}

// IsTransientPathError reports whether pathErr represents a transient
// filesystem condition (deadline exceeded, transient resource/I/O errno,
// network-mount disconnection or socket errno, or a concurrent credential-file
// rotation race) that should remain retryable.
func IsTransientPathError(pathErr *fs.PathError) bool {
	if pathErr == nil {
		return false
	}
	if errors.Is(pathErr, os.ErrDeadlineExceeded) {
		return true
	}
	var pathErrno syscall.Errno
	if errors.As(pathErr, &pathErrno) &&
		(pathErrno.Timeout() || isTransientPathErrno(pathErrno) || isTransientSocketErrno(pathErrno)) {
		return true
	}
	return pathErr.Err != nil && strings.Contains(strings.ToLower(pathErr.Err.Error()), "file changed while opening")
}

// IsTransientSocketErrno reports whether errno represents a transient socket
// or network condition that should be retried as a connection error.
func IsTransientSocketErrno(errno syscall.Errno) bool {
	return isTransientSocketErrno(errno)
}

// IsTransientPathErrno reports whether errno represents a transient local
// resource or I/O condition (such as descriptor exhaustion, interrupted I/O,
// or temporary file locking) that should remain retryable rather than failing
// fast as a permanent credential-file configuration error.
func IsTransientPathErrno(errno syscall.Errno) bool {
	return isTransientPathErrno(errno)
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

func isComputeMetadataErrorType(rt reflect.Type) bool {
	return rt.PkgPath() == "cloud.google.com/go/compute/metadata" && rt.Name() == "Error"
}

// extractTypedMetadataErrorMatching reads the HTTP status code and message from
// a typed GCE compute metadata.Error (value or pointer) without promoting the
// indirect cloud.google.com/go/compute/metadata dependency to a direct
// requirement.
func extractTypedMetadataErrorMatching(err error, matchType func(reflect.Type) bool) (code int, message string, ok bool) {
	const maxDepth = 32
	const maxNodes = 128
	visited := 0
	var walk func(cur error, depth int) (int, string, bool)
	walk = func(cur error, depth int) (int, string, bool) {
		if cur == nil || depth >= maxDepth || visited >= maxNodes {
			return 0, "", false
		}
		rv := reflect.ValueOf(cur)
		if rv.Kind() == reflect.Pointer {
			if rv.IsNil() {
				return 0, "", false
			}
			rv = rv.Elem()
		}
		visited++
		if rv.Kind() == reflect.Struct && matchType(rv.Type()) {
			if f := rv.FieldByName("Code"); f.IsValid() && f.Kind() == reflect.Int {
				if parsed := int(f.Int()); parsed >= 100 && parsed <= 599 {
					var msg string
					if mf := rv.FieldByName("Message"); mf.IsValid() && mf.Kind() == reflect.String {
						msg = mf.String()
					}
					return parsed, msg, true
				}
			}
		}
		if u, ok := cur.(interface{ Unwrap() error }); ok {
			if c, m, found := walk(u.Unwrap(), depth+1); found {
				return c, m, true
			}
		}
		if u, ok := cur.(interface{ Unwrap() []error }); ok {
			for _, child := range u.Unwrap() {
				if c, m, found := walk(child, depth+1); found {
					return c, m, true
				}
			}
		}
		return 0, "", false
	}
	return walk(err, 0)
}

func extractTypedMetadataError(err error) (code int, message string, ok bool) {
	return extractTypedMetadataErrorMatching(err, isComputeMetadataErrorType)
}

// hasStructuredBigQueryError reports whether err wraps a
// cloud.google.com/go/bigquery.Error without adding a direct dependency on the
// high-level bigquery client package.
func hasStructuredBigQueryError(err error) bool {
	const maxDepth = 32
	const maxNodes = 128
	visited := 0
	var walk func(cur error, depth int) bool
	walk = func(cur error, depth int) bool {
		if cur == nil || depth >= maxDepth || visited >= maxNodes {
			return false
		}
		rv := reflect.ValueOf(cur)
		if rv.Kind() == reflect.Pointer {
			if rv.IsNil() {
				return false
			}
			rv = rv.Elem()
		}
		visited++
		if rv.Kind() == reflect.Struct {
			rt := rv.Type()
			if rt.PkgPath() == "cloud.google.com/go/bigquery" && rt.Name() == "Error" {
				return true
			}
		}
		if u, ok := cur.(interface{ Unwrap() error }); ok {
			if walk(u.Unwrap(), depth+1) {
				return true
			}
		}
		if u, ok := cur.(interface{ Unwrap() []error }); ok {
			for _, child := range u.Unwrap() {
				if walk(child, depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(err, 0)
}

// hasNonAuthStructuredAPIError reports whether err carries a structured API or
// gRPC error whose message text must not be scraped for embedded auth HTTP
// status codes. gRPC codes.Unauthenticated without an HTTP API status is
// exempted because grpc-go wraps PerRPCCredentials token-minting failures as
// codes.Unauthenticated.
func hasNonAuthStructuredAPIError(err error) bool {
	if err == nil {
		return false
	}
	if rv := reflect.ValueOf(err); rv.Kind() == reflect.Pointer && rv.IsNil() {
		return false
	}
	var googleErr *googleapi.Error
	if errors.As(err, &googleErr) && googleErr != nil {
		return true
	}
	if hasStructuredBigQueryError(err) {
		return true
	}
	if apiErr, ok := ExtractAPIError(err); ok {
		if apiErr.HTTPCode() > 0 {
			return true
		}
		if st := apiErr.GRPCStatus(); st != nil && st.Code() != codes.Unauthenticated {
			return true
		}
	}
	if st, ok := status.FromError(err); ok && st.Code() != codes.Unauthenticated {
		return true
	}
	return false
}

func isAuthPrefixBoundary(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == ':' || b == '"' || b == '\''
}

// extractAuthMessageHTTPStatusDetailed parses HTTP status codes formatted by
// cloud.google.com/go/auth impersonation, STS/WIF token providers, legacy
// oauth2/google token providers, and GCE compute/metadata errors
// ("impersonate: status code <NNN>: <body>",
// "credentials: status code <NNN>: <body>",
// "oauth2/google: status code <NNN>: <body>",
// "oauth2/google/externalaccount: status code <NNN>: <body>", and
// "compute: Received <NNN> `<message>`"). It requires an explicit token
// boundary before the prefix, exactly three ASCII digits in [100, 599]
// followed by its delimiter, and selects the earliest match by byte offset
// across all prefixes so an inner quoted error cannot shadow the outer status
// code. For "compute: Received ", body stays empty (preserving OAuth 400
// isolation) while computeMsg holds the backtick-delimited metadata payload.
func extractAuthMessageHTTPStatusDetailed(msg string) (code int, body, computeMsg string, ok bool) {
	type authPrefix struct {
		text     string
		delim    byte
		nextByte byte
		hasBody  bool
	}
	prefixes := [...]authPrefix{
		{text: "impersonate: status code ", delim: ':', hasBody: true},
		{text: "credentials: status code ", delim: ':', hasBody: true},
		{text: "oauth2/google: status code ", delim: ':', hasBody: true},
		{text: "oauth2/google/externalaccount: status code ", delim: ':', hasBody: true},
		{text: "compute: Received ", delim: ' ', nextByte: '`', hasBody: false},
	}
	bestIdx := -1
	for _, p := range prefixes {
		minLen := 4
		if p.nextByte != 0 {
			minLen = 5
		}
		for off := 0; off < len(msg); {
			rel := strings.Index(msg[off:], p.text)
			if rel < 0 {
				break
			}
			idx := off + rel
			if bestIdx >= 0 && idx >= bestIdx {
				break
			}
			if idx == 0 || isAuthPrefixBoundary(msg[idx-1]) {
				rest := msg[idx+len(p.text):]
				if len(rest) >= minLen &&
					rest[0] >= '1' && rest[0] <= '5' &&
					rest[1] >= '0' && rest[1] <= '9' &&
					rest[2] >= '0' && rest[2] <= '9' &&
					rest[3] == p.delim &&
					(p.nextByte == 0 || rest[4] == p.nextByte) {
					if parsed, err := strconv.Atoi(rest[:3]); err == nil && parsed >= 100 && parsed <= 599 {
						bestIdx = idx
						code = parsed
						if p.hasBody {
							body = strings.TrimSpace(rest[4:])
							computeMsg = ""
						} else {
							body = ""
							computeMsg = ""
							if end := strings.IndexByte(rest[5:], '`'); end >= 0 {
								computeMsg = strings.TrimSpace(rest[5 : 5+end])
							}
						}
						ok = true
						break
					}
				}
			}
			off = idx + len(p.text)
		}
	}
	return code, body, computeMsg, ok
}

func classifyOAuthErrorCode(code string) (label string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "slow_down":
		return LabelQuota, true
	case "temporarily_unavailable", "server_error":
		return LabelUnavailable, true
	default:
		return "", false
	}
}

func oauthErrorCodeFromBody(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	var envelope struct {
		Error string `json:"error"`
	}
	if err := json.NewDecoder(bytes.NewReader(trimmed)).Decode(&envelope); err == nil && envelope.Error != "" {
		return envelope.Error
	}
	// RFC 6749 token endpoints may also respond with
	// application/x-www-form-urlencoded or text/plain query payloads.
	const maxFormBodyBytes = 4096
	if len(trimmed) > maxFormBodyBytes || trimmed[0] == '{' || trimmed[0] == '[' || trimmed[0] == '<' {
		return ""
	}
	if bytes.ContainsAny(trimmed, " \t\r\n\v\f") || !bytes.Contains(trimmed, []byte("error=")) {
		return ""
	}
	var errorVal string
	hasError := false
	for _, seg := range strings.Split(string(trimmed), "&") {
		if seg == "" {
			return ""
		}
		k, v, found := strings.Cut(seg, "=")
		if !found || k == "" {
			return ""
		}
		key, err := url.QueryUnescape(k)
		if err != nil || !isValidFormParamKey(key) {
			return ""
		}
		val, err := url.QueryUnescape(v)
		if err != nil {
			return ""
		}
		if key == "error" && !hasError {
			errorVal = val
			hasError = true
		}
	}
	return errorVal
}

func isValidFormParamKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		b := key[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-' {
			continue
		}
		return false
	}
	return true
}

func oauthErrorCodeFromAuthErrorMessage(msg string) string {
	const prefix = `auth: "`
	if !strings.HasPrefix(msg, prefix) {
		return ""
	}
	rest := msg[len(prefix):]
	end := strings.IndexByte(rest, '"')
	if end <= 0 {
		return ""
	}
	return rest[:end]
}

// ClassifyTransientOAuthError reports whether err carries an RFC 6749 / OAuth2
// transient error code ("slow_down", "temporarily_unavailable", or
// "server_error") that token or STS endpoints may return with HTTP 400.
func ClassifyTransientOAuthError(err error) (label string, ok bool) {
	if err == nil {
		return "", false
	}
	hasTypedAuth := false
	var oauthErr *oauth2.RetrieveError
	if errors.As(err, &oauthErr) && oauthErr != nil {
		hasTypedAuth = true
		if lbl, matched := classifyOAuthErrorCode(oauthErr.ErrorCode); matched {
			return lbl, true
		}
		if len(oauthErr.Body) > 0 {
			if lbl, matched := classifyOAuthErrorCode(oauthErrorCodeFromBody(oauthErr.Body)); matched {
				return lbl, true
			}
		}
	}
	var authErr *auth.Error
	if errors.As(err, &authErr) && authErr != nil {
		hasTypedAuth = true
		if len(authErr.Body) > 0 {
			if lbl, matched := classifyOAuthErrorCode(oauthErrorCodeFromBody(authErr.Body)); matched {
				return lbl, true
			}
		}
		if lbl, matched := classifyOAuthErrorCode(oauthErrorCodeFromAuthErrorMessage(authErr.Error())); matched {
			return lbl, true
		}
	}
	if _, _, matched := extractTypedMetadataError(err); matched {
		hasTypedAuth = true
	}
	if !hasTypedAuth && !hasNonAuthStructuredAPIError(err) {
		if _, body, _, matched := extractAuthMessageHTTPStatusDetailed(err.Error()); matched && body != "" {
			if lbl, ok := classifyOAuthErrorCode(oauthErrorCodeFromBody([]byte(body))); ok {
				return lbl, true
			}
		}
	}
	return "", false
}

type authQuotaEnvelope struct {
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

func authQuotaEnvelopeHasRetryableQuota(envelope authQuotaEnvelope) bool {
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

func authBodyHasRetryableQuota(body []byte) bool {
	var envelope authQuotaEnvelope
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&envelope); err != nil {
		return false
	}
	return authQuotaEnvelopeHasRetryableQuota(envelope)
}

func authBodyHasRetryableQuotaStrictJSON(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var envelope authQuotaEnvelope
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return false
	}
	return authQuotaEnvelopeHasRetryableQuota(envelope)
}

// HasRetryableAuthQuotaBody reports whether an OAuth2, IAM impersonation,
// STS/WIF, or GCE compute/metadata HTTP 403 authentication error carries a
// structured JSON quota or rate-limit body (AIP-193 ErrorInfo reason,
// RESOURCE_EXHAUSTED status, legacy errors[].reason, or QuotaFailure paired
// with RetryInfo) that should be retried as quota rather than treated as a
// permanent permission denial.
func HasRetryableAuthQuotaBody(err error) bool {
	if err == nil {
		return false
	}
	hasTypedAuth := false
	var oauthErr *oauth2.RetrieveError
	if errors.As(err, &oauthErr) && oauthErr != nil {
		hasTypedAuth = true
		if len(oauthErr.Body) > 0 && authBodyHasRetryableQuota(oauthErr.Body) {
			return true
		}
	}
	var authErr *auth.Error
	if errors.As(err, &authErr) && authErr != nil {
		hasTypedAuth = true
		if len(authErr.Body) > 0 && authBodyHasRetryableQuota(authErr.Body) {
			return true
		}
	}
	if metaCode, metaMsg, ok := extractTypedMetadataError(err); ok {
		hasTypedAuth = true
		if metaCode == http.StatusForbidden && metaMsg != "" && authBodyHasRetryableQuotaStrictJSON([]byte(metaMsg)) {
			return true
		}
	}
	if !hasTypedAuth && !hasNonAuthStructuredAPIError(err) {
		if code, body, computeMsg, ok := extractAuthMessageHTTPStatusDetailed(err.Error()); ok {
			if body != "" && authBodyHasRetryableQuota([]byte(body)) {
				return true
			}
			if code == http.StatusForbidden && computeMsg != "" && authBodyHasRetryableQuotaStrictJSON([]byte(computeMsg)) {
				return true
			}
		}
	}
	return false
}

// ExtractAuthHTTPStatus extracts an HTTP status code and temporary flag from
// OAuth2, IAM/STS, and GCE metadata authentication errors
// (*oauth2.RetrieveError, *auth.Error, GCE compute/metadata.Error, and
// cloud.google.com/go/auth impersonate/credentials status-code errors).
// Message-text fallback is skipped when err carries a structured API or
// non-Unauthenticated gRPC error so quoted auth text inside API error messages
// cannot override the outer API status.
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
		if metaCode, _, ok := extractTypedMetadataError(err); ok {
			code = metaCode
		}
	}
	if code == 0 && !hasNonAuthStructuredAPIError(err) {
		if parsed, _, _, ok := extractAuthMessageHTTPStatusDetailed(err.Error()); ok {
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

func isNilError(err error) bool {
	if err == nil {
		return true
	}
	rv := reflect.ValueOf(err)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

type splitBranchRewrapper interface {
	RewrapSplitBranch(error) error
}

type splitBranchWrapper struct {
	prefix string
	suffix string
	err    error
}

func (w *splitBranchWrapper) Error() string {
	return w.prefix + w.err.Error() + w.suffix
}

func (w *splitBranchWrapper) Unwrap() error {
	return w.err
}

type grpcSplitBranchWrapper struct {
	splitBranchWrapper
	st *status.Status
}

func (w *grpcSplitBranchWrapper) GRPCStatus() *status.Status {
	return w.st
}

type apiSplitBranchWrapper struct {
	splitBranchWrapper
	apiErr *apierror.APIError
}

func (w *apiSplitBranchWrapper) GRPCStatus() *status.Status {
	return w.apiErr.GRPCStatus()
}

func (w *apiSplitBranchWrapper) As(target any) bool {
	if dst, ok := target.(**apierror.APIError); ok && dst != nil {
		*dst = w.apiErr
		return true
	}
	return false
}

func splitWrapperAffixes(cur, child error) (prefix, suffix string) {
	full := cur.Error()
	if isNilError(child) {
		return full, ""
	}
	childMsg := child.Error()
	if childMsg == "" {
		return full, ""
	}
	if idx := strings.LastIndex(full, childMsg); idx >= 0 {
		return full[:idx], full[idx+len(childMsg):]
	}
	return full, ""
}

func rewrapSplitBranch(wrapper, child, branch error) error {
	//nolint:errorlint // Direct node check preserves the exact outer single-child wrapper type when splitting an errors.Join subtree.
	switch w := wrapper.(type) {
	case splitBranchRewrapper:
		return w.RewrapSplitBranch(branch)
	case *url.Error:
		cp := *w
		cp.Err = branch
		return &cp
	case *fs.PathError:
		cp := *w
		cp.Err = branch
		return &cp
	case *os.SyscallError:
		cp := *w
		cp.Err = branch
		return &cp
	case *net.OpError:
		cp := *w
		cp.Err = branch
		return &cp
	case *auth.Error:
		cp := *w
		cp.Err = branch
		return &cp
	case *googleapi.Error:
		cp := *w
		cp.Wrap(branch)
		return &cp
	case *apierror.APIError:
		prefix, suffix := splitWrapperAffixes(wrapper, child)
		return &apiSplitBranchWrapper{
			splitBranchWrapper: splitBranchWrapper{
				prefix: prefix,
				suffix: suffix,
				err:    branch,
			},
			apiErr: w,
		}
	case interface{ GRPCStatus() *status.Status }:
		if st := w.GRPCStatus(); st != nil {
			prefix, suffix := splitWrapperAffixes(wrapper, child)
			return &grpcSplitBranchWrapper{
				splitBranchWrapper: splitBranchWrapper{
					prefix: prefix,
					suffix: suffix,
					err:    branch,
				},
				st: st,
			}
		}
	}
	if rt := reflect.TypeOf(wrapper); rt != nil &&
		rt.PkgPath() == "go.opentelemetry.io/collector/consumer/consumererror" &&
		rt.Name() == "permanent" {
		return consumererror.NewPermanent(branch)
	}
	prefix, suffix := splitWrapperAffixes(wrapper, child)
	if prefix == "" && suffix == "" {
		return branch
	}
	return &splitBranchWrapper{
		prefix: prefix,
		suffix: suffix,
		err:    branch,
	}
}

var errSplitTruncated = errors.New("error unwrap tree truncated")

// SplitJoinedErrors flattens errors.Join / Unwrap() []error trees into
// individual non-nil branches while preserving single-child outer wrappers
// (*url.Error, *fs.PathError, *os.SyscallError, *net.OpError, *auth.Error, and
// fmt.Errorf message prefixes). Trees with no multi-error nodes return
// []error{err} unchanged. Cyclic or oversized trees append a retryable sentinel
// branch so callers using transient-dominant classification fail open.
func SplitJoinedErrors(err error) []error {
	if isNilError(err) {
		return nil
	}
	const (
		maxDepth    = 32
		maxBranches = 64
		maxNodes    = 256
	)
	visited := 0
	leafCount := 0
	truncated := false

	var walk func(cur error, depth int) (branches []error, split bool)
	walk = func(cur error, depth int) ([]error, bool) {
		if isNilError(cur) {
			return nil, false
		}
		if depth >= maxDepth || visited >= maxNodes {
			truncated = true
			return nil, false
		}
		visited++

		if multi, ok := cur.(interface{ Unwrap() []error }); ok {
			children := multi.Unwrap()
			var out []error
			for _, child := range children {
				if isNilError(child) {
					continue
				}
				if leafCount >= maxBranches {
					truncated = true
					break
				}
				sub, _ := walk(child, depth+1)
				out = append(out, sub...)
			}
			if len(out) == 0 && !truncated {
				if leafCount >= maxBranches {
					truncated = true
					return nil, false
				}
				leafCount++
				return []error{cur}, false
			}
			return out, true
		}

		if single, ok := cur.(interface{ Unwrap() error }); ok {
			child := single.Unwrap()
			if !isNilError(child) {
				sub, childSplit := walk(child, depth+1)
				if childSplit {
					wrapped := make([]error, 0, len(sub))
					for _, branch := range sub {
						wrapped = append(wrapped, rewrapSplitBranch(cur, child, branch))
					}
					return wrapped, true
				}
				if truncated {
					return nil, false
				}
				return []error{cur}, false
			}
		}

		if leafCount >= maxBranches {
			truncated = true
			return nil, false
		}
		leafCount++
		return []error{cur}, false
	}

	branches, _ := walk(err, 0)
	if truncated {
		branches = append(branches, errSplitTruncated)
	}
	if len(branches) == 0 {
		return []error{err}
	}
	return branches
}

// ClassifyClientError maps a Storage Write client-creation error onto the
// exporter error matrix. Known configuration, local file, TLS verification,
// credential-syntax, non-transient OS errno, HTTP 3xx/4xx/501, and permanent gRPC
// errors (InvalidArgument, FailedPrecondition, NotFound, AlreadyExists,
// OutOfRange, Unimplemented, DataLoss, Unauthenticated, and non-quota
// PermissionDenied) remain permanent, while transient network/DNS/dial/EOF/
// context/HTTP/gRPC errors and unrecognized failures default to retryable so
// novel transient failures never drop telemetry permanently. Joined multi-error
// trees use strict transient dominance: they classify Permanent only when every
// non-nil branch is permanent.
func ClassifyClientError(err error) Verdict {
	if isNilError(err) {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
	}
	branches := SplitJoinedErrors(err)
	if len(branches) == 0 {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}
	}
	if len(branches) == 1 {
		return classifySingleClientError(branches[0])
	}
	var (
		retryableVerdict Verdict
		hasRetryable     bool
		permVerdict      Verdict
		hasPerm          bool
	)
	for _, branch := range branches {
		v := classifySingleClientError(branch)
		if v.Class == Retryable {
			if !hasRetryable || (retryableVerdict.Label == LabelUnknown && v.Label != LabelUnknown) {
				retryableVerdict = v
				hasRetryable = true
			}
			continue
		}
		if !hasPerm {
			permVerdict = v
			hasPerm = true
		}
	}
	if hasRetryable {
		return retryableVerdict
	}
	if hasPerm {
		return permVerdict
	}
	return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}
}

func classifySingleClientError(err error) Verdict {
	if err == nil {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
	}

	if errors.Is(err, context.Canceled) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelCanceled}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	}
	if IsTLSCertVerificationError(err) {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	}
	// Check *fs.PathError before network checks because local filesystem errors
	// (such as ENOENT/EACCES on credential or CA files) wrap syscall.Errno,
	// which satisfies net.Error.
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) && pathErr != nil {
		if IsTransientPathError(pathErr) {
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
		}
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	}
	var errno syscall.Errno
	hasErrno := errors.As(err, &errno)
	if hasErrno {
		if errno.Timeout() || isTransientSocketErrno(errno) {
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
		}
		if isTransientPathErrno(errno) {
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
		}
	}
	if HasNonURLNetError(err, true) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	}

	httpCode := 0
	var googleErr *googleapi.Error
	if errors.As(err, &googleErr) && googleErr != nil {
		httpCode = googleErr.Code
	}
	grpcStatus, hasGRPC := status.FromError(err)
	apiErr, hasAPIErr := ExtractAPIError(err)
	if hasAPIErr {
		if httpCode == 0 && apiErr.HTTPCode() > 0 {
			httpCode = apiErr.HTTPCode()
		}
		if !hasGRPC || grpcStatus.Code() == codes.Unknown {
			if st := apiErr.GRPCStatus(); st != nil && st.Code() != codes.Unknown {
				grpcStatus = st
				hasGRPC = true
			}
		}
	}

	hasHTTPAPIErr := googleErr != nil || (hasAPIErr && apiErr.HTTPCode() > 0)
	authCode, authTemp := ExtractAuthHTTPStatus(err)
	if httpCode == 0 {
		httpCode = authCode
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
			(!hasHTTPAPIErr && authCode == http.StatusForbidden && HasRetryableAuthQuotaBody(err)) {
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota}
		}
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission}
	case httpCode == http.StatusNotFound:
		if !hasHTTPAPIErr && authCode == http.StatusNotFound {
			if authTemp {
				return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
			}
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
		}
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}
	case httpCode == http.StatusBadRequest:
		if !hasHTTPAPIErr {
			if lbl, ok := ClassifyTransientOAuthError(err); ok {
				return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: lbl}
			}
			if authTemp {
				return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
			}
		}
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}
	case httpCode >= 400 && httpCode < 500:
		if !hasHTTPAPIErr && authTemp {
			return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
		}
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

	if isPermanentClientCredentialError(err) || IsCredentialURLParseError(err) {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	}
	if hasErrno {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
	}
	return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}
}
