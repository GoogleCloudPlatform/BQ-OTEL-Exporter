// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"github.com/googleapis/gax-go/v2/apierror"
	"google.golang.org/api/googleapi"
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

func isClientTLSCertVerificationError(err error) bool {
	var (
		certVerifyErr *tls.CertificateVerificationError
		unknownAuth   x509.UnknownAuthorityError
		certInvalid   x509.CertificateInvalidError
		hostErr       x509.HostnameError
		sysRootsErr   x509.SystemRootsError
		insecureAlg   x509.InsecureAlgorithmError
		constraintErr x509.ConstraintViolationError
		unhandledExt  x509.UnhandledCriticalExtension
	)
	return errors.As(err, &certVerifyErr) ||
		errors.As(err, &unknownAuth) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &sysRootsErr) ||
		errors.As(err, &insecureAlg) ||
		errors.As(err, &constraintErr) ||
		errors.As(err, &unhandledExt)
}

func isPermanentClientCredentialError(err error) bool {
	var (
		syntaxErr    *json.SyntaxError
		unmarshalErr *json.UnmarshalTypeError
	)
	if errors.As(err, &syntaxErr) || errors.As(err, &unmarshalErr) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "gdch_service_account") ||
		strings.Contains(lower, "does not match the universe domain") ||
		strings.Contains(lower, "universe_domain") ||
		strings.Contains(lower, "unsupported credentials type") ||
		strings.Contains(lower, "missing 'type' field in credentials") ||
		strings.Contains(lower, "parsing credentials json") ||
		strings.Contains(lower, "has unsupported type") ||
		strings.Contains(lower, "could not find default credentials")
}

// ClassifyClientError maps a Storage Write client-creation error onto the
// exporter error matrix. Transient network, DNS, dial, EOF, context timeout/
// cancellation, and retryable gRPC/HTTP status errors stay retryable so a
// temporary dial outage never drops telemetry permanently, while configuration,
// TLS verification, credential-syntax, InvalidArgument, PermissionDenied, and
// Unauthenticated errors remain permanent.
func ClassifyClientError(err error) Verdict {
	if err == nil {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
	}

	// Unwrap *url.Error before checking net.Error so *url.Error-wrapped TLS
	// verification or credential errors are not masked as transient network
	// failures.
	inner := unwrapClientURLErrors(err)

	if errors.Is(inner, context.Canceled) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelCanceled}
	}
	if errors.Is(inner, context.DeadlineExceeded) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	}
	if isClientTLSCertVerificationError(inner) {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	}
	if errors.Is(inner, io.EOF) || errors.Is(inner, io.ErrUnexpectedEOF) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	}
	var netErr net.Error
	if errors.As(inner, &netErr) {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	}

	httpCode := 0
	var googleErr *googleapi.Error
	if errors.As(inner, &googleErr) && googleErr != nil {
		httpCode = googleErr.Code
	}
	grpcStatus, hasGRPC := status.FromError(inner)
	if !hasGRPC {
		grpcStatus, hasGRPC = status.FromError(err)
	}
	if apiErr, ok := apierror.FromError(inner); ok {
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
	case httpCode == http.StatusRequestTimeout,
		httpCode == http.StatusConflict,
		httpCode == http.StatusPreconditionFailed,
		httpCode == http.StatusBadGateway,
		httpCode == http.StatusServiceUnavailable,
		httpCode == http.StatusGatewayTimeout:
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	case httpCode == http.StatusTooManyRequests:
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelQuota}
	case httpCode >= 500:
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelInternal}
	case httpCode == http.StatusUnauthorized:
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	case httpCode == http.StatusForbidden:
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission}
	case httpCode == http.StatusBadRequest,
		httpCode == http.StatusNotFound,
		httpCode == http.StatusNotImplemented:
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}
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
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission}
		case codes.Unauthenticated:
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
		case codes.InvalidArgument, codes.FailedPrecondition, codes.NotFound, codes.Unimplemented:
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidArgument}
		default:
			return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
		}
	}

	if isPermanentClientCredentialError(inner) {
		return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}
	}
	return Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelUnknown}
}
