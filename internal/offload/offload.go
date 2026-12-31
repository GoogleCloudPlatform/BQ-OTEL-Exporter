// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package offload implements optional large-payload offloading to cloud object
// storage, emitting BigQuery ObjectRef metadata for the object_refs and
// quarantine payload_ref columns.
package offload // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"

import (
	"bytes"
	"container/list"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const (
	defaultPrefix              = "otel-offload"
	defaultTimeout             = 10 * time.Second
	defaultMaxConcurrency      = 8
	defaultGCSEndpoint         = "https://storage.googleapis.com"
	defaultGCSEndpointTemplate = "https://storage.UNIVERSE_DOMAIN"
	gcsReadWriteScope          = "https://www.googleapis.com/auth/devstorage.read_write"
	storageModeGCS             = "gcs_object_ref"
	gcsObjectMetadataFields    = "generation,updated,md5Hash,size,contentType"
	maxGCSResponseBytes        = 64 * 1024
	maxGCSDrainBytes           = 64 * 1024
)

var (
	errObjectContentTypeMismatch = errors.New("existing object content type does not match upload")
	errObjectMD5Mismatch         = errors.New("existing object md5 does not match upload")
	errObjectSizeMismatch        = errors.New("existing object size does not match upload")
	errInvalidObjectMD5          = errors.New("GCS object metadata contains invalid md5Hash")
	errInvalidOffloadBucket      = errors.New("invalid offload bucket name")
	errGCSBlobStoreClosed        = errors.New("GCS blob store is closed")
)

type invalidArgumentError struct {
	operation ErrorOperation
	cause     error
}

func (e *invalidArgumentError) Error() string {
	if e == nil || e.cause == nil {
		return "invalid offload argument"
	}
	return e.cause.Error()
}

func (e *invalidArgumentError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// ObjectContentTypeMismatchError is returned when the content type reported by
// the object store does not match the uploaded payload content type.
//
// Error() stays content-free so normal logs never emit object keys or raw
// header values; programmatic callers can inspect Object and Operation via
// errors.As.
type ObjectContentTypeMismatchError struct {
	Object    string
	Operation ErrorOperation
}

func (e *ObjectContentTypeMismatchError) Error() string {
	return errObjectContentTypeMismatch.Error()
}

func (e *ObjectContentTypeMismatchError) Unwrap() error {
	if e == nil {
		return nil
	}
	return errObjectContentTypeMismatch
}

// ObjectMD5MismatchError is returned when the MD5 reported by the object store
// does not match the local payload MD5. Because uploads use ifGenerationMatch=0,
// a mismatched object at a content-addressed key cannot be overwritten on retry
// and is classified as a permanent offload error.
//
// Error() stays content-free so normal logs never emit object keys or payload
// digests; programmatic callers can inspect Object, StoreMD5, LocalMD5, and
// Operation via errors.As.
type ObjectMD5MismatchError struct {
	Object    string
	StoreMD5  string
	LocalMD5  string
	Operation ErrorOperation
}

func (e *ObjectMD5MismatchError) Error() string {
	return errObjectMD5Mismatch.Error()
}

func (e *ObjectMD5MismatchError) Unwrap() error {
	if e == nil {
		return nil
	}
	return errObjectMD5Mismatch
}

// ObjectSizeMismatchError is returned when the byte size reported by the object
// store for an existing object does not match the local payload size. Because
// uploads use ifGenerationMatch=0, a mismatched object at a content-addressed
// key cannot be overwritten on retry and is classified as a permanent offload
// error.
//
// Error() stays content-free so normal logs never emit object keys or payload
// sizes; programmatic callers can inspect Object, StoreSize, LocalSize, and
// Operation via errors.As.
type ObjectSizeMismatchError struct {
	Object    string
	StoreSize int64
	LocalSize int64
	Operation ErrorOperation
}

func (e *ObjectSizeMismatchError) Error() string {
	return errObjectSizeMismatch.Error()
}

func (e *ObjectSizeMismatchError) Unwrap() error {
	if e == nil {
		return nil
	}
	return errObjectSizeMismatch
}

func contentTypesCompatible(existing, requested string) bool {
	if strings.TrimSpace(existing) == "" || strings.TrimSpace(requested) == "" {
		return true
	}
	existingMedia, existingParams, errExisting := mime.ParseMediaType(existing)
	requestedMedia, requestedParams, errRequested := mime.ParseMediaType(requested)
	if errExisting != nil || errRequested != nil {
		return strings.EqualFold(strings.TrimSpace(existing), strings.TrimSpace(requested))
	}
	if !strings.EqualFold(existingMedia, requestedMedia) {
		return false
	}
	if c1, c2 := existingParams["charset"], requestedParams["charset"]; c1 != "" && c2 != "" && !strings.EqualFold(c1, c2) {
		return false
	}
	return true
}

// ErrorOperation identifies the object-store operation that failed.
type ErrorOperation string

// ErrorOperation values identifying which object-store operation failed.
const (
	OpUnknown     ErrorOperation = ""
	OpUpload      ErrorOperation = "upload"
	OpMetadataGet ErrorOperation = "metadata_get"
)

// GCSHTTPError is returned by GCSBlobStore when a GCS HTTP request returns a
// non-2xx status code.
//
// Error() reports only the status code, standard HTTP status text, and
// operation so untrusted server response bodies or status reasons that echo
// request URIs, query tokens, or object keys are never emitted in error text.
type GCSHTTPError struct {
	StatusCode int
	Status     string
	Body       string
	Operation  ErrorOperation
}

func (e *GCSHTTPError) Error() string {
	if e == nil {
		return "GCS HTTP error"
	}
	opDesc := "request"
	switch e.Operation {
	case OpUpload:
		opDesc = "upload"
	case OpMetadataGet:
		opDesc = "metadata lookup"
	}
	if statusText := http.StatusText(e.StatusCode); statusText != "" {
		return fmt.Sprintf("GCS %s failed with HTTP %d (%s)", opDesc, e.StatusCode, statusText)
	}
	return fmt.Sprintf("GCS %s failed with HTTP %d", opDesc, e.StatusCode)
}

// ClassifyOffloadFailure maps an offload upload error to a bounded telemetry
// error class label, reports whether the failure is permanent, and reports
// which object-store operation failed.
func ClassifyOffloadFailure(err error) (errorCode string, permanent bool, op ErrorOperation) {
	if err == nil {
		return "", false, OpUnknown
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "request_canceled", false, OpUnknown
	}
	var ctErr *ObjectContentTypeMismatchError
	if errors.As(err, &ctErr) && ctErr != nil {
		op = ctErr.Operation
		if op == OpUnknown {
			op = OpMetadataGet
		}
		return "content_type_mismatch", true, op
	}
	if errors.Is(err, errObjectContentTypeMismatch) {
		return "content_type_mismatch", true, OpMetadataGet
	}
	var md5Err *ObjectMD5MismatchError
	if errors.As(err, &md5Err) && md5Err != nil {
		op = md5Err.Operation
		if op == OpUnknown {
			op = OpUpload
		}
		return "md5_mismatch", true, op
	}
	if errors.Is(err, errObjectMD5Mismatch) {
		return "md5_mismatch", true, OpUpload
	}
	var sizeErr *ObjectSizeMismatchError
	if errors.As(err, &sizeErr) && sizeErr != nil {
		op = sizeErr.Operation
		if op == OpUnknown {
			op = OpMetadataGet
		}
		return "size_mismatch", true, op
	}
	if errors.Is(err, errObjectSizeMismatch) {
		return "size_mismatch", true, OpMetadataGet
	}
	var invalidArgErr *invalidArgumentError
	if errors.As(err, &invalidArgErr) && invalidArgErr != nil {
		op = invalidArgErr.operation
		if op == OpUnknown {
			op = OpUpload
		}
		return "invalid_argument", true, op
	}
	if errors.Is(err, errInvalidOffloadBucket) {
		return "invalid_argument", true, OpUpload
	}
	var httpErr *GCSHTTPError
	if errors.As(err, &httpErr) && httpErr != nil {
		op = httpErr.Operation
		if op == OpUnknown {
			op = OpUpload
		}
		switch httpErr.StatusCode {
		case http.StatusBadRequest:
			return "http_400", true, op
		case http.StatusUnauthorized:
			// Transient OAuth2 or Workload Identity token rotation races are
			// retryable (matching BigQuery Storage Write API codes.Unauthenticated),
			// whereas HTTP 403 Forbidden stays fail-fast permanent.
			return "http_401", false, op
		case http.StatusForbidden:
			return "http_403", true, op
		case http.StatusNotFound:
			return "http_404", true, op
		case http.StatusRequestTimeout:
			return "http_408", false, op
		case http.StatusTooManyRequests:
			return "http_429", false, op
		default:
			if httpErr.StatusCode >= http.StatusMultipleChoices && httpErr.StatusCode < http.StatusBadRequest {
				// Refused 3xx redirects from googlehttp (CheckRedirect: refuseRedirects)
				// indicate a misconfigured or intercepting endpoint; fail fast as
				// permanent so affected rows quarantine instead of retrying as unknown.
				return "invalid_argument", true, op
			}
			if httpErr.StatusCode >= 400 && httpErr.StatusCode < 500 {
				return "http_4xx", true, op
			}
			if httpErr.StatusCode >= 500 && httpErr.StatusCode < 600 {
				return "http_5xx", false, op
			}
		}
	}
	return "unknown", false, OpUnknown
}

// ClassifyOffloadError maps an offload upload error to a bounded telemetry
// error class label and reports whether the failure is permanent (meaning
// retrying the same upload will deterministically fail and the record should
// be routed to quarantine rather than retried).
func ClassifyOffloadError(err error) (errorCode string, permanent bool) {
	errorCode, permanent, _ = ClassifyOffloadFailure(err)
	return errorCode, permanent
}

// IsPermanentOffloadError reports whether err is a permanent offload failure
// that should route the affected record to quarantine rather than retry.
func IsPermanentOffloadError(err error) bool {
	if err == nil {
		return false
	}
	_, permanent := ClassifyOffloadError(err)
	return permanent
}

// BlobStore writes an object to cloud object storage and returns its storage
// version/generation identifier (if any).
type BlobStore interface {
	WriteObject(ctx context.Context, bucket, object string, contentType string, data []byte) (version string, err error)
}

// ObjectMetadata carries verified object metadata returned by a MetadataBlobStore
// on upload or precondition lookup.
type ObjectMetadata struct {
	Version       string
	UpdatedMicros int64
	MD5Hex        string
}

// MetadataBlobStore is an optional BlobStore extension that returns verified
// object metadata (generation, updated timestamp, MD5) from the store.
type MetadataBlobStore interface {
	BlobStore
	WriteObjectWithMetadata(ctx context.Context, bucket, object string, contentType string, data []byte) (ObjectMetadata, error)
}

// KMSKeySetter is an optional BlobStore extension for stores that support
// customer-managed encryption keys (CMEK) on uploaded objects.
type KMSKeySetter interface {
	SetKMSKeyName(kmsKeyName string)
}

// GCSBlobStoreConfig holds GCS-specific upload settings for GCSBlobStore.
type GCSBlobStoreConfig struct {
	// KMSKeyName is the optional Cloud KMS CryptoKey resource name sent as the
	// kmsKeyName query parameter on GCS JSON media uploads.
	KMSKeyName string
}

// GCSBlobStore implements BlobStore over the Google Cloud Storage JSON upload
// API using standard Google API HTTP transport options.
type GCSBlobStore struct {
	client  *http.Client
	baseURL string
	cleanup func()

	mu         sync.RWMutex
	kmsKeyName string
	closed     bool
	inFlight   int
	cleanedUp  bool
}

// SetKMSKeyName configures the Cloud KMS CryptoKey resource name sent as the
// kmsKeyName query parameter on subsequent GCS JSON media uploads. Passing an
// empty string clears the override and restores bucket-default encryption.
func (s *GCSBlobStore) SetKMSKeyName(kmsKeyName string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.kmsKeyName = kmsKeyName
	s.mu.Unlock()
}

// KMSKeyName returns the configured Cloud KMS CryptoKey resource name.
func (s *GCSBlobStore) KMSKeyName() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.kmsKeyName
}

var newGoogleHTTPClient = googlehttp.NewClient

func hasEndpointScheme(endpoint string) bool {
	schemeIdx := strings.Index(endpoint, "://")
	if schemeIdx < 0 {
		return false
	}
	return !strings.ContainsAny(endpoint[:schemeIdx], "/?#")
}

// hasBareSchemeColon reports whether a schemeless endpoint candidate has a
// host-like prefix ending in a bare colon before any "/", "?", or "#"
// delimiter (such as a mistyped "https:/gateway.example.test/..." or
// "ftp:/..."). Prepending "https://" to such inputs would misparse the scheme
// token as a hostname with an empty port. Valid host:port, user:pass@host:port,
// and bracketed IPv6 endpoints never end their host portion with a bare colon.
func hasBareSchemeColon(endpoint string) bool {
	authority := endpoint
	if idx := strings.IndexAny(authority, "/?#"); idx >= 0 {
		authority = authority[:idx]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
	}
	return strings.HasSuffix(authority, ":")
}

func redactedScheme(base, parsedScheme string) string {
	scheme := strings.ToLower(parsedScheme)
	if scheme == "" || len(scheme) > 16 || strings.Contains(scheme, ".") {
		return ""
	}
	if !strings.HasPrefix(strings.ToLower(base), scheme+"://") {
		return ""
	}
	return scheme
}

// NewGCSBlobStore creates a GCSBlobStore configured with the provided client
// options.
func NewGCSBlobStore(ctx context.Context, opts ...option.ClientOption) (*GCSBlobStore, error) {
	return NewGCSBlobStoreWithConfig(ctx, GCSBlobStoreConfig{}, opts...)
}

// NewGCSBlobStoreWithConfig creates a GCSBlobStore configured with the provided
// GCS upload settings and Google API client options.
func NewGCSBlobStoreWithConfig(ctx context.Context, cfg GCSBlobStoreConfig, opts ...option.ClientOption) (*GCSBlobStore, error) {
	allOpts := make([]option.ClientOption, 0, len(opts)+1)
	allOpts = append(allOpts, internaloption.WithDefaultEndpointTemplate(defaultGCSEndpointTemplate))
	allOpts = append(allOpts, opts...)
	client, endpoint, cleanup, err := newGoogleHTTPClient(ctx, []string{gcsReadWriteScope}, allOpts...)
	if err != nil {
		return nil, fmt.Errorf("creating GCS HTTP client: %w", redactURLError(err))
	}
	base := endpoint
	if base == "" {
		base = defaultGCSEndpoint
	} else if !hasEndpointScheme(base) && !hasBareSchemeColon(base) {
		base = "https://" + base
	}
	// Validate after normalizing scheme-less endpoints so host:port values
	// like "storage.googleapis.com:443" are not misparsed as a URL scheme.
	// Omit raw input and *url.Error so credentials or query tokens in
	// custom endpoints are never echoed in construction errors.
	parsed, err := url.Parse(base)
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, errors.New("parsing GCS endpoint: malformed endpoint URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		if cleanup != nil {
			cleanup()
		}
		if scheme := redactedScheme(base, parsed.Scheme); scheme != "" {
			return nil, fmt.Errorf(
				"invalid GCS endpoint: unsupported scheme %q (scheme must be http:// or https://)",
				scheme,
			)
		}
		return nil, errors.New("invalid GCS endpoint: scheme must be http:// or https://")
	}
	if strings.HasSuffix(parsed.Host, ":") {
		if cleanup != nil {
			cleanup()
		}
		return nil, errors.New("invalid GCS endpoint: empty host or malformed scheme (scheme must be http:// or https://)")
	}
	if parsed.Hostname() == "" {
		if cleanup != nil {
			cleanup()
		}
		if scheme := redactedScheme(base, parsed.Scheme); scheme != "" {
			return nil, fmt.Errorf(
				"invalid GCS endpoint: empty host for scheme %q",
				scheme,
			)
		}
		return nil, errors.New("invalid GCS endpoint: empty host")
	}
	return &GCSBlobStore{
		client:     client,
		baseURL:    parsed.String(),
		kmsKeyName: cfg.KMSKeyName,
		cleanup:    cleanup,
	}, nil
}

// WriteObject uploads data to gs://bucket/object via the GCS JSON media upload
// endpoint and returns the resulting object generation.
//
// Because offload keys are content-addressed by SHA-256, WriteObject sends
// ifGenerationMatch=0 so a repeated upload of identical content does not
// overwrite the existing object or churn its generation. Permanent HTTP 412
// policy or encryption rejections fail immediately without a metadata lookup;
// other HTTP 412 responses look up the existing object metadata and retry the
// upload once in-flight if that lookup returns HTTP 404 before returning a
// permanent OpUpload HTTP 412 error. See WriteObjectWithMetadata for details.
func (s *GCSBlobStore) WriteObject(
	ctx context.Context, bucket, object string, contentType string, data []byte,
) (string, error) {
	meta, err := s.WriteObjectWithMetadata(ctx, bucket, object, contentType, data)
	return meta.Version, err
}

// trimTrailingBaseSlash removes matching literal trailing "/" separators from
// both u.Path and u.EscapedPath() in lockstep so percent-encoded slashes
// ("%2F") in the endpoint base path do not desync u.Path from u.RawPath.
func trimTrailingBaseSlash(u *url.URL) (basePath, baseEscaped string) {
	basePath = u.Path
	baseEscaped = u.EscapedPath()
	for strings.HasSuffix(baseEscaped, "/") && strings.HasSuffix(basePath, "/") {
		baseEscaped = strings.TrimSuffix(baseEscaped, "/")
		basePath = strings.TrimSuffix(basePath, "/")
	}
	return basePath, baseEscaped
}

const (
	minGCSBucketNameLen       = 3
	maxGCSBucketNameNoDotLen  = 63
	maxGCSBucketNameDottedLen = 222
	maxGCSBucketDotLabelLen   = 63
)

func isLowerASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isIPv4DottedDecimal(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		val := 0
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
			val = val*10 + int(p[i]-'0')
		}
		if val > 255 {
			return false
		}
	}
	return true
}

func hasASCIIControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ValidateBucket verifies that bucket is a bare Google Cloud Storage bucket
// name (3-63 characters without dots, or 3-222 characters with dot-separated
// labels of at most 63 characters; lowercase ASCII letters, digits, '.', '_',
// and '-'; starting and ending with a letter or digit; no "..", scheme, path,
// query, fragment, whitespace, control characters, or IPv4 dotted-decimal
// literals). Error strings stay static so untrusted input is never echoed.
func ValidateBucket(bucket string) error {
	if bucket == "" {
		return fmt.Errorf("%w: offload bucket must not be empty", errInvalidOffloadBucket)
	}
	if strings.HasPrefix(bucket, "gs://") || strings.ContainsAny(bucket, `/\?#`) {
		return fmt.Errorf("%w: offload bucket must be a bare bucket name without scheme, path, query, or fragment delimiters", errInvalidOffloadBucket)
	}
	if len(bucket) < minGCSBucketNameLen || len(bucket) > maxGCSBucketNameDottedLen {
		return fmt.Errorf("%w: offload bucket length must be between 3 and 222 characters", errInvalidOffloadBucket)
	}
	if !isLowerASCIIAlnum(bucket[0]) || !isLowerASCIIAlnum(bucket[len(bucket)-1]) {
		return fmt.Errorf("%w: offload bucket must start and end with a lowercase ASCII letter or digit", errInvalidOffloadBucket)
	}
	for i := 0; i < len(bucket); i++ {
		b := bucket[i]
		if !isLowerASCIIAlnum(b) && b != '.' && b != '_' && b != '-' {
			return fmt.Errorf("%w: offload bucket must contain only lowercase ASCII letters, digits, '.', '_', or '-'", errInvalidOffloadBucket)
		}
	}
	if strings.Contains(bucket, "..") {
		return fmt.Errorf("%w: offload bucket must not contain consecutive dots", errInvalidOffloadBucket)
	}
	if !strings.Contains(bucket, ".") {
		if len(bucket) > maxGCSBucketNameNoDotLen {
			return fmt.Errorf("%w: offload bucket without dots must be at most 63 characters", errInvalidOffloadBucket)
		}
		return nil
	}
	for _, label := range strings.Split(bucket, ".") {
		if len(label) == 0 || len(label) > maxGCSBucketDotLabelLen {
			return fmt.Errorf("%w: each dot-separated bucket label must be between 1 and 63 characters", errInvalidOffloadBucket)
		}
	}
	if isIPv4DottedDecimal(bucket) {
		return fmt.Errorf("%w: offload bucket must not be an IPv4 dotted-decimal address", errInvalidOffloadBucket)
	}
	return nil
}

// ValidatePrefix verifies an optional object-key prefix for offload paths. An
// empty prefix is valid and selects the default prefix; a single "/" selects
// the bucket root. Non-empty prefixes allow ordinary interior ASCII spaces
// (for example, "Team A/logs"), trim leading and trailing slashes, and must
// not contain control characters, non-ASCII-space whitespace, URI schemes,
// backslashes, percent signs, query/fragment delimiters, slash-only
// multi-slash values ("//"), empty interior segments ("a//b"),
// whitespace-only segments, or dot traversal segments ("." or "..").
func ValidatePrefix(prefix string) error {
	if prefix == "" || prefix == "/" {
		return nil
	}
	if strings.Contains(prefix, "://") || strings.ContainsAny(prefix, `\?#%`) {
		return errors.New("offload prefix must not contain URI schemes, backslashes, percent signs, or query/fragment delimiters")
	}
	for _, r := range prefix {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || (unicode.IsSpace(r) && r != ' ') {
			return errors.New("offload prefix must not contain control characters or non-space whitespace")
		}
	}
	trimmed := strings.Trim(prefix, "/")
	if trimmed == "" {
		return errors.New("offload prefix must contain at least one path segment")
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || strings.TrimSpace(seg) == "" || seg == "." || seg == ".." {
			return errors.New("offload prefix must not contain empty, whitespace-only, or dot path segments")
		}
	}
	return nil
}

// ValidateAuthorizer verifies an optional BigQuery connection resource name
// recorded in ObjectRef.authorizer. Empty values are valid; non-empty values
// must not contain ASCII control characters.
func ValidateAuthorizer(authorizer string) error {
	if hasASCIIControlChar(authorizer) {
		return errors.New("offload authorizer must not contain control characters")
	}
	return nil
}

func validateGCSObjectName(object string) error {
	if object == "" {
		return errors.New("offload object name must not be empty")
	}
	if object == "." || object == ".." {
		return errors.New("offload object name must not be a dot segment")
	}
	if hasASCIIControlChar(object) {
		return errors.New("offload object name must not contain control characters")
	}
	return nil
}

// buildGCSUploadURL builds the GCS JSON media upload URL from baseURL. It
// parses and re-encodes valid query parameters (sorting keys via
// url.Values.Encode, where "%20" becomes "+"; invalid pairs are dropped),
// while GCS upload parameters (uploadType, ifGenerationMatch, name, fields,
// and kmsKeyName) override colliding keys. When kmsKeyName is empty, any
// colliding kmsKeyName parameter on baseURL is removed so bucket-default
// encryption applies.
func buildGCSUploadURL(baseURL, bucket, object, kmsKeyName string) (string, error) {
	if err := ValidateBucket(bucket); err != nil {
		return "", &invalidArgumentError{operation: OpUpload, cause: err}
	}
	if err := validateGCSObjectName(object); err != nil {
		return "", &invalidArgumentError{operation: OpUpload, cause: err}
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	basePath, baseEscaped := trimTrailingBaseSlash(u)
	u.Path = basePath + "/upload/storage/v1/b/" + bucket + "/o"
	u.RawPath = baseEscaped + "/upload/storage/v1/b/" + url.PathEscape(bucket) + "/o"

	q := u.Query()
	q.Set("uploadType", "media")
	q.Set("ifGenerationMatch", "0")
	q.Set("name", object)
	q.Set("fields", gcsObjectMetadataFields)
	if kmsKeyName != "" {
		q.Set("kmsKeyName", kmsKeyName)
	} else {
		q.Del("kmsKeyName")
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// buildGCSMetadataURL builds the GCS JSON object metadata GET URL from
// baseURL. It parses and re-encodes valid query parameters (sorting keys via
// url.Values.Encode, where "%20" becomes "+"; invalid pairs are dropped),
// while the fields projection parameter overrides colliding keys.
func buildGCSMetadataURL(baseURL, bucket, object string) (string, error) {
	if err := ValidateBucket(bucket); err != nil {
		return "", &invalidArgumentError{operation: OpMetadataGet, cause: err}
	}
	if err := validateGCSObjectName(object); err != nil {
		return "", &invalidArgumentError{operation: OpMetadataGet, cause: err}
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	basePath, baseEscaped := trimTrailingBaseSlash(u)
	u.Path = basePath + "/storage/v1/b/" + bucket + "/o/" + object
	u.RawPath = baseEscaped + "/storage/v1/b/" + url.PathEscape(bucket) + "/o/" + url.PathEscape(object)

	q := u.Query()
	q.Set("fields", gcsObjectMetadataFields)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// readAndCloseGCSResponseBody reads up to maxGCSResponseBytes from body,
// reports whether the response exceeded that cap, drains up to maxGCSDrainBytes
// of any remaining bytes, and closes body immediately so the underlying HTTP
// transport can return the TCP/TLS connection to its keep-alive pool.
func readAndCloseGCSResponseBody(body io.ReadCloser) ([]byte, bool, error) {
	if body == nil {
		return nil, false, nil
	}
	buf, err := io.ReadAll(io.LimitReader(body, maxGCSResponseBytes+1))
	truncated := len(buf) > maxGCSResponseBytes
	if truncated {
		buf = buf[:maxGCSResponseBytes]
		_, _ = io.CopyN(io.Discard, body, maxGCSDrainBytes)
	}
	_ = body.Close()
	return buf, truncated, err
}

var permanentGCSPreconditionMessageIndicators = []string{
	"org policy",
	"orgpolicy",
	"organization policy",
	"violates constraint",
	"constraints were violated",
	"encryption enforcement",
	"customer-managed encryption key",
	"cloud kms",
}

func hasPermanentGCSPreconditionMessage(msg string) bool {
	lower := strings.ToLower(msg)
	for _, indicator := range permanentGCSPreconditionMessageIndicators {
		if strings.Contains(lower, indicator) {
			return true
		}
	}
	return false
}

// isPermanentGCSPreconditionFailure reports whether a GCS HTTP 412 response
// body indicates a permanent upload rejection (such as an organization policy,
// CMEK, Cloud KMS, or bucket encryption enforcement failure) rather than a
// conditional ifGenerationMatch=0 object-existence conflict.
//
// In the GCS JSON API v1, permanent policy and encryption rejections often
// share reason "conditionNotMet" with conditional upload conflicts and carry
// diagnostic detail in error.message, error.errors[].message, or
// google.rpc.PreconditionFailure entries in error.details. Empty, truncated,
// unreadable, or non-JSON 412 responses return false so callers fall through
// to the existing-object metadata lookup and bounded retry path.
func isPermanentGCSPreconditionFailure(body []byte, truncated bool, readErr error) bool {
	if readErr != nil || truncated || len(body) == 0 {
		return false
	}
	var payload struct {
		Error struct {
			Message string `json:"message"`
			Errors  []struct {
				Reason  string `json:"reason"`
				Message string `json:"message"`
			} `json:"errors"`
			Details []struct {
				Type       string `json:"@type"`
				Violations []struct {
					Type        string `json:"type"`
					Subject     string `json:"subject"`
					Description string `json:"description"`
				} `json:"violations"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return false
	}
	if hasPermanentGCSPreconditionMessage(payload.Error.Message) {
		return true
	}
	for _, detail := range payload.Error.Details {
		if !strings.HasSuffix(strings.TrimSpace(detail.Type), "PreconditionFailure") {
			continue
		}
		for _, v := range detail.Violations {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v.Subject)), "orgpolicy:") ||
				hasPermanentGCSPreconditionMessage(v.Description) {
				return true
			}
		}
	}
	hasReason := false
	sawConditionNotMet := false
	for _, item := range payload.Error.Errors {
		if hasPermanentGCSPreconditionMessage(item.Message) {
			return true
		}
		reason := strings.TrimSpace(item.Reason)
		if reason == "" {
			continue
		}
		hasReason = true
		if strings.EqualFold(reason, "conditionNotMet") {
			sawConditionNotMet = true
		}
	}
	return hasReason && !sawConditionNotMet
}

func isMalformedRedirectLocationError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "failed to parse Location header")
}

func isMalformedHTTPWireError(err error) bool {
	if err == nil {
		return false
	}
	var protoErr textproto.ProtocolError
	if errors.As(err, &protoErr) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "malformed HTTP ") ||
		strings.Contains(msg, "malformed MIME ") ||
		strings.Contains(msg, "invalid Trailer key") ||
		strings.Contains(msg, "bad trailer key") ||
		strings.Contains(msg, "bad Content-Length") ||
		strings.Contains(msg, "invalid empty Content-Length")
}

// redactedNetError preserves net.Error (and underlying net.OpError/sentinel
// matching via Unwrap) while replacing Error() with a fixed safe description
// so DNS names, addresses, or echoed server details never appear in logs.
type redactedNetError struct {
	msg    string
	netErr net.Error
}

func (e *redactedNetError) Error() string { return e.msg }
func (e *redactedNetError) Timeout() bool { return e.netErr.Timeout() }
func (e *redactedNetError) Temporary() bool {
	return e.netErr.Temporary() //nolint:staticcheck // Required to satisfy net.Error.
}
func (e *redactedNetError) Unwrap() error { return e.netErr }

// redactedLeafError replaces an arbitrary leaf error's string with a fixed
// safe message while retaining identity matching (errors.Is) for callers that
// inspect non-protocol sentinel errors.
type redactedLeafError struct {
	msg   string
	cause error
}

func (e *redactedLeafError) Error() string { return e.msg }
func (e *redactedLeafError) Unwrap() error { return e.cause }

func sanitizeTransportMultiError(parts []error) error {
	redacted := make([]error, 0, len(parts))
	for _, p := range parts {
		if r := sanitizeTransportCause(p); r != nil {
			redacted = append(redacted, r)
		}
	}
	if len(redacted) == 0 {
		return errors.New("HTTP request failed")
	}
	return errors.Join(redacted...)
}

// sanitizeTransportCause applies an allowlist to HTTP client/transport errors:
// *url.Error wrappers are stripped, single and multi-error wrappers are
// unwrapped so cancellation and timeout causes survive, allowlisted causes
// (context.Canceled, context.DeadlineExceeded, io.EOF, io.ErrUnexpectedEOF,
// *tls.CertificateVerificationError, and non-*url.Error net.Error
// implementations) are preserved with safe error text, and all other transport
// or wire protocol errors (including textproto.ProtocolError, malformed HTTP
// status lines, and malformed redirect Location headers) are replaced with
// fixed safe messages.
func sanitizeTransportCause(err error) error {
	for err != nil {
		if multi, ok := err.(interface{ Unwrap() []error }); ok {
			return sanitizeTransportMultiError(multi.Unwrap())
		}
		// Guard a directly typed-nil *url.Error before calling Unwrap() or
		// checking net.Error, because (*url.Error).Unwrap dereferences e.Err
		// and *url.Error implements net.Error.
		if direct, ok := err.(*url.Error); ok { //nolint:errorlint // Inspecting current unwrapped layer explicitly in walk loop.
			if direct == nil || direct.Err == nil {
				return errors.New("HTTP request failed")
			}
			err = direct.Err
			continue
		}
		if err == context.Canceled || err == context.DeadlineExceeded || err == io.EOF || err == io.ErrUnexpectedEOF { //nolint:errorlint // Inspecting current unwrapped layer explicitly in walk loop.
			return err
		}
		// Preserve *tls.CertificateVerificationError (including OS-verifier
		// untyped x509 errors on macOS/Windows) behind a fixed outer Error()
		// string ("TLS certificate verification failed") so default log strings
		// omit cert subjects, DNS names, and request URLs while Unwrap() still
		// exposes *tls.CertificateVerificationError for errors.As callers.
		if certErr, ok := err.(*tls.CertificateVerificationError); ok { //nolint:errorlint // Inspecting current unwrapped layer explicitly in walk loop.
			if certErr == nil {
				return errors.New("TLS certificate verification failed")
			}
			var nestedURL *url.Error
			if !errors.As(certErr, &nestedURL) {
				return &redactedLeafError{msg: "TLS certificate verification failed", cause: certErr}
			}
		}
		if ne, ok := err.(net.Error); ok { //nolint:errorlint // Inspecting current unwrapped layer explicitly in walk loop.
			// Ensure a nested *url.Error cannot hide inside a custom net.Error.
			var nestedURL *url.Error
			if !errors.As(err, &nestedURL) {
				msg := "HTTP transport error"
				if ne.Timeout() {
					msg = "HTTP transport timeout"
				}
				return &redactedNetError{msg: msg, netErr: ne}
			}
		}
		if single, ok := err.(interface{ Unwrap() error }); ok {
			next := single.Unwrap()
			if next == nil {
				return errors.New("HTTP request failed")
			}
			err = next
			continue
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			if urlErr == nil || urlErr.Err == nil {
				return errors.New("HTTP request failed")
			}
			err = urlErr.Err
			continue
		}
		if isMalformedRedirectLocationError(err) {
			return errors.New("malformed HTTP redirect Location header")
		}
		if isMalformedHTTPWireError(err) {
			return errors.New("HTTP protocol error")
		}
		return &redactedLeafError{msg: "HTTP request failed", cause: err}
	}
	return nil
}

// redactTransportError unconditionally applies the transport error allowlist to
// errors returned by HTTP client round-trips and response body reads.
func redactTransportError(err error) error {
	if err == nil {
		return nil
	}
	return sanitizeTransportCause(err)
}

// redactURLError strips *url.Error wrappers (which embed the request URL,
// including path, query, and userinfo) and malformed HTTP/redirect wire errors
// while preserving allowlisted causes (context cancellation/deadlines,
// net.Error timeouts, and non-URL client construction errors).
func redactURLError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) || isMalformedRedirectLocationError(err) || isMalformedHTTPWireError(err) {
		return sanitizeTransportCause(err)
	}
	return err
}

// WriteObjectWithMetadata uploads data to gs://bucket/object via the GCS JSON
// media upload endpoint and returns verified object generation, update
// timestamp (Unix microseconds), and lowercase-hex MD5 when provided by GCS.
//
// When a content-addressed ifGenerationMatch=0 upload returns HTTP 412
// indicating a permanent policy or encryption rejection (via error.message /
// error.errors[].message indicators, google.rpc.PreconditionFailure entries in
// error.details, or explicit non-"conditionNotMet" JSON error reasons),
// WriteObjectWithMetadata returns a permanent OpUpload HTTP 412 error
// immediately without performing a metadata lookup or retry. Otherwise, it
// performs a follow-up metadata GET (OpMetadataGet); if that lookup returns
// HTTP 404 (for example, when the pre-existing object expired or was deleted
// between the two calls), WriteObjectWithMetadata retries the upload once
// in-flight and returns a permanent OpUpload HTTP 412 error if the retry also
// sees HTTP 412 followed by HTTP 404.
func (s *GCSBlobStore) WriteObjectWithMetadata(
	ctx context.Context, bucket, object string, contentType string, data []byte,
) (ObjectMetadata, error) {
	if s == nil || s.client == nil {
		return ObjectMetadata{}, errors.New("GCS blob store is not initialized")
	}
	if err := s.beginOp(); err != nil {
		return ObjectMetadata{}, err
	}
	defer s.endOp()
	uploadURL, err := buildGCSUploadURL(s.baseURL, bucket, object, s.KMSKeyName())
	if err != nil {
		return ObjectMetadata{}, fmt.Errorf("building GCS upload URL: %w", redactURLError(err))
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, bytes.NewReader(data))
		if err != nil {
			return ObjectMetadata{}, fmt.Errorf("building GCS upload request: %w", redactURLError(err))
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.ContentLength = int64(len(data))

		resp, err := s.client.Do(req)
		if err != nil {
			return ObjectMetadata{}, fmt.Errorf("uploading object to GCS: %w", redactTransportError(err))
		}
		body, truncated, readErr := readAndCloseGCSResponseBody(resp.Body)

		if resp.StatusCode == http.StatusPreconditionFailed {
			if isPermanentGCSPreconditionFailure(body, truncated, readErr) {
				return ObjectMetadata{}, &GCSHTTPError{
					StatusCode: resp.StatusCode,
					Status:     http.StatusText(resp.StatusCode),
					Operation:  OpUpload,
				}
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ObjectMetadata{}, fmt.Errorf("uploading object to GCS: %w", ctxErr)
			}
			md5Sum := md5.Sum(data)
			meta, merr := s.fetchExistingMetadata(ctx, bucket, object, contentType, int64(len(data)), hex.EncodeToString(md5Sum[:]))
			if merr == nil {
				return meta, nil
			}
			var httpErr *GCSHTTPError
			if errors.As(merr, &httpErr) && httpErr != nil &&
				httpErr.StatusCode == http.StatusNotFound && httpErr.Operation == OpMetadataGet {
				if attempt == 0 {
					if ctxErr := ctx.Err(); ctxErr != nil {
						return ObjectMetadata{}, fmt.Errorf("uploading object to GCS: %w", ctxErr)
					}
					if s.isClosed() {
						return ObjectMetadata{}, errGCSBlobStoreClosed
					}
					continue
				}
				return ObjectMetadata{}, &GCSHTTPError{
					StatusCode: http.StatusPreconditionFailed,
					Status:     http.StatusText(http.StatusPreconditionFailed),
					Operation:  OpUpload,
				}
			}
			return ObjectMetadata{}, merr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return ObjectMetadata{}, &GCSHTTPError{
				StatusCode: resp.StatusCode,
				Status:     http.StatusText(resp.StatusCode),
				Operation:  OpUpload,
			}
		}
		if readErr != nil {
			return ObjectMetadata{}, fmt.Errorf("reading GCS upload response: %w", redactTransportError(readErr))
		}
		if truncated {
			return ObjectMetadata{}, fmt.Errorf("GCS upload response exceeded %d-byte limit", maxGCSResponseBytes)
		}

		var meta gcsObjectMetadataResponse
		if err := json.Unmarshal(body, &meta); err != nil {
			return ObjectMetadata{}, fmt.Errorf("decoding GCS upload response: %w", err)
		}
		var wantMD5Hex string
		if meta.MD5Hash != "" {
			md5Sum := md5.Sum(data)
			wantMD5Hex = hex.EncodeToString(md5Sum[:])
		}
		return validateGCSObjectMetadata(meta, object, contentType, int64(len(data)), wantMD5Hex, OpUpload)
	}
}

type gcsObjectMetadataResponse struct {
	Generation  string `json:"generation"`
	Size        string `json:"size"`
	ContentType string `json:"contentType"`
	Updated     string `json:"updated"`
	MD5Hash     string `json:"md5Hash"`
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validateGCSObjectMetadata(
	meta gcsObjectMetadataResponse,
	object, wantContentType string,
	wantSize int64,
	wantMD5Hex string,
	op ErrorOperation,
) (ObjectMetadata, error) {
	gen := strings.TrimSpace(meta.Generation)
	if gen == "" {
		if op == OpMetadataGet {
			return ObjectMetadata{}, errors.New("decoding existing GCS object metadata: missing generation")
		}
		return ObjectMetadata{}, errors.New("decoding GCS upload response: missing generation")
	}
	if meta.Size != "" {
		if !isASCIIDigits(meta.Size) {
			if op == OpMetadataGet {
				return ObjectMetadata{}, errors.New("parsing existing GCS object size: invalid integer")
			}
			return ObjectMetadata{}, errors.New("parsing GCS upload response size: invalid integer")
		}
		gotSize, perr := strconv.ParseInt(meta.Size, 10, 64)
		if perr != nil {
			if op == OpMetadataGet {
				return ObjectMetadata{}, errors.New("parsing existing GCS object size: invalid integer")
			}
			return ObjectMetadata{}, errors.New("parsing GCS upload response size: invalid integer")
		}
		if gotSize != wantSize {
			return ObjectMetadata{}, &ObjectSizeMismatchError{
				Object:    object,
				StoreSize: gotSize,
				LocalSize: wantSize,
				Operation: op,
			}
		}
	}
	if !contentTypesCompatible(meta.ContentType, wantContentType) {
		return ObjectMetadata{}, &ObjectContentTypeMismatchError{
			Object:    object,
			Operation: op,
		}
	}
	parsed, err := parseGCSObjectMetadata(gen, meta.Updated, meta.MD5Hash)
	if err != nil {
		return ObjectMetadata{}, &ObjectMD5MismatchError{
			Object:    object,
			LocalMD5:  wantMD5Hex,
			Operation: op,
		}
	}
	if parsed.MD5Hex != "" && wantMD5Hex != "" && parsed.MD5Hex != wantMD5Hex {
		return ObjectMetadata{}, &ObjectMD5MismatchError{
			Object:    object,
			StoreMD5:  parsed.MD5Hex,
			LocalMD5:  wantMD5Hex,
			Operation: op,
		}
	}
	return parsed, nil
}

func (s *GCSBlobStore) fetchExistingMetadata(
	ctx context.Context, bucket, object, wantContentType string, wantSize int64, wantMD5Hex string,
) (ObjectMetadata, error) {
	if err := s.beginOp(); err != nil {
		return ObjectMetadata{}, err
	}
	defer s.endOp()
	metaURL, err := buildGCSMetadataURL(s.baseURL, bucket, object)
	if err != nil {
		return ObjectMetadata{}, fmt.Errorf("building GCS metadata URL: %w", redactURLError(err))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
	if err != nil {
		return ObjectMetadata{}, fmt.Errorf("building GCS metadata request: %w", redactURLError(err))
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return ObjectMetadata{}, fmt.Errorf("fetching existing GCS object metadata: %w", redactTransportError(err))
	}
	body, truncated, readErr := readAndCloseGCSResponseBody(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ObjectMetadata{}, fmt.Errorf("GCS metadata lookup after HTTP 412: %w", &GCSHTTPError{
			StatusCode: resp.StatusCode,
			Status:     http.StatusText(resp.StatusCode),
			Operation:  OpMetadataGet,
		})
	}
	if readErr != nil {
		return ObjectMetadata{}, fmt.Errorf("reading existing GCS object metadata: %w", redactTransportError(readErr))
	}
	if truncated {
		return ObjectMetadata{}, fmt.Errorf("existing GCS object metadata response exceeded %d-byte limit", maxGCSResponseBytes)
	}
	var meta gcsObjectMetadataResponse
	if err := json.Unmarshal(body, &meta); err != nil {
		return ObjectMetadata{}, fmt.Errorf("decoding existing GCS object metadata: %w", err)
	}
	return validateGCSObjectMetadata(meta, object, wantContentType, wantSize, wantMD5Hex, OpMetadataGet)
}

func parseGCSObjectMetadata(generation, updated, md5HashB64 string) (ObjectMetadata, error) {
	out := ObjectMetadata{Version: strings.TrimSpace(generation)}
	if updated != "" {
		if ts, err := time.Parse(time.RFC3339Nano, updated); err == nil {
			if micros := ts.UnixMicro(); micros > 0 {
				out.UpdatedMicros = micros
			}
		}
	}
	if md5HashB64 != "" {
		if strings.ContainsAny(md5HashB64, "\r\n") {
			return ObjectMetadata{}, errInvalidObjectMD5
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(md5HashB64)
		if err != nil || len(raw) != md5.Size {
			return ObjectMetadata{}, errInvalidObjectMD5
		}
		out.MD5Hex = hex.EncodeToString(raw)
	}
	return out, nil
}

func (s *GCSBlobStore) beginOp() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errGCSBlobStoreClosed
	}
	s.inFlight++
	return nil
}

func (s *GCSBlobStore) isClosed() bool {
	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()
	return closed
}

func (s *GCSBlobStore) endOp() {
	var runCleanup func()
	var closeIdle bool
	s.mu.Lock()
	if s.inFlight > 0 {
		s.inFlight--
	}
	if s.closed && s.inFlight == 0 && !s.cleanedUp {
		s.cleanedUp = true
		if s.cleanup != nil {
			runCleanup = s.cleanup
		} else if s.client != nil {
			closeIdle = true
		}
	}
	s.mu.Unlock()
	if runCleanup != nil {
		runCleanup()
	} else if closeIdle {
		s.client.CloseIdleConnections()
	}
}

// Close marks the store closed so new operations fail immediately, and releases
// idle HTTP connections and transport resources. If operations are currently in
// flight, Close closes currently idle connections without blocking and defers
// final cleanup until the last in-flight operation returns.
func (s *GCSBlobStore) Close() error {
	if s == nil {
		return nil
	}
	var runCleanup func()
	var closeIdle bool
	s.mu.Lock()
	s.closed = true
	if s.inFlight == 0 && !s.cleanedUp {
		s.cleanedUp = true
		if s.cleanup != nil {
			runCleanup = s.cleanup
		} else if s.client != nil {
			closeIdle = true
		}
	} else if s.inFlight > 0 && s.client != nil {
		closeIdle = true
	}
	s.mu.Unlock()
	if runCleanup != nil {
		runCleanup()
	} else if closeIdle {
		s.client.CloseIdleConnections()
	}
	return nil
}

// MemoryObject is one object stored in a MemoryBlobStore.
type MemoryObject struct {
	Bucket      string
	Object      string
	ContentType string
	Data        []byte
	Version     string
	KMSKeyName  string
}

// MemoryBlobStore is a thread-safe in-memory BlobStore for hermetic tests.
type MemoryBlobStore struct {
	mu         sync.Mutex
	objects    map[string]MemoryObject
	seq        int64
	failErr    error
	kmsKeyName string
}

// NewMemoryBlobStore returns an empty MemoryBlobStore.
func NewMemoryBlobStore() *MemoryBlobStore {
	return &MemoryBlobStore{
		objects: make(map[string]MemoryObject),
	}
}

// SetKMSKeyName records the Cloud KMS CryptoKey resource name applied to
// subsequently stored objects.
func (m *MemoryBlobStore) SetKMSKeyName(kmsKeyName string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kmsKeyName = kmsKeyName
}

// KMSKeyName returns the configured Cloud KMS CryptoKey resource name.
func (m *MemoryBlobStore) KMSKeyName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.kmsKeyName
}

// SetError configures the store to fail every subsequent WriteObject with err.
func (m *MemoryBlobStore) SetError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failErr = err
}

// WriteObject stores data in memory under bucket/object, preserving the
// existing generation when the same content-addressed key is written again.
func (m *MemoryBlobStore) WriteObject(
	ctx context.Context, bucket, object string, contentType string, data []byte,
) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failErr != nil {
		return "", m.failErr
	}
	key := bucket + "/" + object
	if existing, ok := m.objects[key]; ok {
		if !bytes.Equal(existing.Data, data) {
			return "", fmt.Errorf("existing memory object %q content mismatch", key)
		}
		if !contentTypesCompatible(existing.ContentType, contentType) {
			return "", fmt.Errorf("%w: existing=%q requested=%q",
				errObjectContentTypeMismatch, existing.ContentType, contentType)
		}
		return existing.Version, nil
	}
	m.seq++
	ver := strconv.FormatInt(m.seq, 10)
	m.objects[key] = MemoryObject{
		Bucket:      bucket,
		Object:      object,
		ContentType: contentType,
		Data:        append([]byte(nil), data...),
		Version:     ver,
		KMSKeyName:  m.kmsKeyName,
	}
	return ver, nil
}

// Get retrieves an object previously written to the store.
func (m *MemoryBlobStore) Get(bucket, object string) (MemoryObject, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	obj, ok := m.objects[bucket+"/"+object]
	return obj, ok
}

// Count returns the number of objects currently stored.
func (m *MemoryBlobStore) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.objects)
}

type lruItem struct {
	key           string
	generation    string
	updatedMicros int64
}

type generationCache struct {
	mu    sync.Mutex
	cap   int
	ll    *list.List
	items map[string]*list.Element
}

func newGenerationCache(capacity int) *generationCache {
	if capacity <= 0 {
		return nil
	}
	return &generationCache{
		cap:   capacity,
		ll:    list.New(),
		items: make(map[string]*list.Element, min(capacity, 256)),
	}
}

func (c *generationCache) get(key string) (string, int64, bool) {
	if c == nil {
		return "", 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		item := el.Value.(lruItem)
		return item.generation, item.updatedMicros, true
	}
	return "", 0, false
}

func (c *generationCache) put(key, generation string, updatedMicros int64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		el.Value = lruItem{key: key, generation: generation, updatedMicros: updatedMicros}
		return
	}
	if c.ll.Len() >= c.cap {
		if tail := c.ll.Back(); tail != nil {
			c.ll.Remove(tail)
			delete(c.items, tail.Value.(lruItem).key)
		}
	}
	el := c.ll.PushFront(lruItem{key: key, generation: generation, updatedMicros: updatedMicros})
	c.items[key] = el
}

func (c *generationCache) clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	clear(c.items)
}

// Options configures an Offloader.
type Options struct {
	Bucket         string
	Prefix         string
	Authorizer     string
	MinBytes       int
	MaxObjectBytes int
	MaxConcurrency int
	CacheSize      int
	Timeout        time.Duration
	Now            func() time.Time
	OnOffload      func(payloads int, bytes int64, errClass string)
	OnDedupHit     func()
}

// Offloader offloads large span/log attributes, log bodies, and quarantine
// payloads to a BlobStore and emits BigQuery ObjectRef metadata.
type Offloader struct {
	mu             sync.RWMutex
	store          BlobStore
	storeEpoch     uint64
	bucket         string
	prefix         string
	authorizer     string
	minBytes       int
	maxObjectBytes int
	maxConcurrency int
	cache          *generationCache
	sem            chan struct{}
	timeout        time.Duration
	now            func() time.Time
	onOffload      func(payloads int, bytes int64, errClass string)
	onDedupHit     func()
}

// New constructs an Offloader for the given BlobStore and options.
func New(store BlobStore, opts Options) (*Offloader, error) {
	bucket := strings.TrimSpace(opts.Bucket)
	if err := ValidateBucket(bucket); err != nil {
		return nil, err
	}
	if err := ValidatePrefix(opts.Prefix); err != nil {
		return nil, err
	}
	if err := ValidateAuthorizer(opts.Authorizer); err != nil {
		return nil, err
	}
	if opts.MinBytes <= 0 {
		return nil, fmt.Errorf("offload min_bytes must be positive, got %d", opts.MinBytes)
	}
	if opts.MaxObjectBytes < opts.MinBytes {
		return nil, fmt.Errorf("offload max_object_bytes (%d) must be at least min_bytes (%d)",
			opts.MaxObjectBytes, opts.MinBytes)
	}
	if opts.CacheSize < 0 {
		return nil, fmt.Errorf("offload cache_size must be non-negative, got %d", opts.CacheSize)
	}
	prefix := strings.Trim(opts.Prefix, "/")
	if opts.Prefix == "" {
		prefix = defaultPrefix
	}
	maxConcurrency := opts.MaxConcurrency
	if maxConcurrency <= 0 {
		maxConcurrency = defaultMaxConcurrency
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Offloader{
		store:          normalizeBlobStore(store),
		bucket:         bucket,
		prefix:         prefix,
		authorizer:     opts.Authorizer,
		minBytes:       opts.MinBytes,
		maxObjectBytes: opts.MaxObjectBytes,
		maxConcurrency: maxConcurrency,
		cache:          newGenerationCache(opts.CacheSize),
		sem:            make(chan struct{}, maxConcurrency),
		timeout:        timeout,
		now:            nowFn,
		onOffload:      opts.OnOffload,
		onDedupHit:     opts.OnDedupHit,
	}, nil
}

// MaxConcurrency returns the maximum number of concurrent object-store uploads
// permitted by this Offloader.
func (o *Offloader) MaxConcurrency() int {
	return o.maxConcurrency
}

func normalizeBlobStore(store BlobStore) BlobStore {
	if store == nil {
		return nil
	}
	v := reflect.ValueOf(store)
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return nil
		}
	}
	return store
}

// SetStore replaces the underlying BlobStore in a thread-safe manner and clears
// any cached object generations from the previous store. SetStore does not
// close the previously installed store because callers may wrap and retain it
// (for example, installing a decorator around Store()); callers that discard a
// replaced store are responsible for closing it. Offloader.Close closes the
// currently active store.
func (o *Offloader) SetStore(store BlobStore) {
	if o == nil {
		return
	}
	store = normalizeBlobStore(store)
	o.mu.Lock()
	o.store = store
	o.storeEpoch++
	o.cache.clear()
	o.mu.Unlock()
}

// Store returns the currently configured BlobStore.
func (o *Offloader) Store() BlobStore {
	if o == nil {
		return nil
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.store
}

func (o *Offloader) storeAndEpoch() (BlobStore, uint64) {
	if o == nil {
		return nil, 0
	}
	o.mu.RLock()
	store, epoch := o.store, o.storeEpoch
	o.mu.RUnlock()
	return store, epoch
}

// Close detaches and closes the currently active BlobStore if it implements
// io.Closer, clearing cached object generations so subsequent Close calls do
// not close the same store twice or reuse stale cache entries.
func (o *Offloader) Close() error {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	store := o.store
	o.store = nil
	o.storeEpoch++
	o.cache.clear()
	o.mu.Unlock()
	if closer, ok := store.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

type offloadCandidate struct {
	value       pcommon.Value
	attrPath    string
	contentType string
	ext         string
	data        []byte
}

var (
	_ transform.EnvelopePayloadOffloader      = (*Offloader)(nil)
	_ transform.PostOffloadValueSizePredictor = (*Offloader)(nil)
)

// PredictOffloadedValueLen reports, without performing storage I/O or mutating
// v, whether v is a scalar string or bytes value within [minBytes, maxObjectBytes]
// and the exact byte length of the "<offloaded:gs://...>" placeholder string
// that uploadCandidates would write for signal.
func (o *Offloader) PredictOffloadedValueLen(signal string, v pcommon.Value) (int, bool) {
	if o == nil {
		return 0, false
	}
	var n, extLen int
	switch v.Type() {
	case pcommon.ValueTypeStr:
		n = len(v.Str())
	case pcommon.ValueTypeBytes:
		n = v.Bytes().Len()
		extLen = len(".bin")
	default:
		return 0, false
	}
	if n < o.minBytes || n > o.maxObjectBytes {
		return 0, false
	}
	nowFn := o.now
	if nowFn == nil {
		nowFn = time.Now
	}
	var dateBuf [32]byte
	dateLen := len(nowFn().UTC().AppendFormat(dateBuf[:0], "2006-01-02"))
	prefixLen := 0
	if o.prefix != "" {
		prefixLen = len(o.prefix) + 1 // "<prefix>/"
	}
	// Placeholder format:
	//   "<offloaded:gs://<bucket>/[<prefix>/]<signal>/<datePart>/<64-hex><ext>>"
	placeholderLen := len("<offloaded:gs://") + len(o.bucket) + 1 + prefixLen + len(signal) + 1 + dateLen + 1 + sha256.Size*2 + extLen + len(">")
	return placeholderLen, true
}

// HasEligibleResource reports whether resource contains any string or bytes
// value within [minBytes, maxObjectBytes] that would be offloaded.
func (o *Offloader) HasEligibleResource(resource pcommon.Resource) bool {
	return o.hasEligibleMap(resource.Attributes())
}

// HasEligibleScope reports whether scope contains any string or bytes value
// within [minBytes, maxObjectBytes] that would be offloaded.
func (o *Offloader) HasEligibleScope(scope pcommon.InstrumentationScope) bool {
	return o.hasEligibleMap(scope.Attributes())
}

// HasEligibleSpanRecord reports whether span itself (excluding resource and
// scope) contains any string or bytes value within [minBytes, maxObjectBytes].
func (o *Offloader) HasEligibleSpanRecord(span ptrace.Span) bool {
	if o.hasEligibleMap(span.Attributes()) {
		return true
	}
	for i := 0; i < span.Events().Len(); i++ {
		if o.hasEligibleMap(span.Events().At(i).Attributes()) {
			return true
		}
	}
	for i := 0; i < span.Links().Len(); i++ {
		if o.hasEligibleMap(span.Links().At(i).Attributes()) {
			return true
		}
	}
	return false
}

// HasEligibleLogRecord reports whether lr itself (excluding resource and scope)
// contains any string or bytes value within [minBytes, maxObjectBytes].
func (o *Offloader) HasEligibleLogRecord(lr plog.LogRecord) bool {
	return o.hasEligibleValue(lr.Body()) || o.hasEligibleMap(lr.Attributes())
}

// OffloadResource inspects a working resource, offloading eligible large
// values to object storage under signal and replacing them with URI
// placeholders.
func (o *Offloader) OffloadResource(ctx context.Context, signal string, resource pcommon.Resource) ([]transform.PayloadRef, bool, error) {
	var candidates []offloadCandidate
	o.collectMap(resource.Attributes(), "resource.attributes", &candidates)
	if len(candidates) == 0 {
		return nil, false, nil
	}
	if len(candidates) > 1 {
		var releaseCache func()
		ctx, releaseCache = transform.WithScopedBatchUploadCache(ctx)
		defer releaseCache()
	}
	refs, err := o.uploadCandidates(ctx, signal, candidates)
	if err != nil || len(refs) == 0 {
		return nil, false, err
	}
	return refs, true, nil
}

// OffloadScope inspects a working instrumentation scope, offloading eligible
// large values to object storage under signal and replacing them with URI
// placeholders.
func (o *Offloader) OffloadScope(ctx context.Context, signal string, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, bool, error) {
	var candidates []offloadCandidate
	o.collectMap(scope.Attributes(), "instrumentation_scope.attributes", &candidates)
	if len(candidates) == 0 {
		return nil, false, nil
	}
	if len(candidates) > 1 {
		var releaseCache func()
		ctx, releaseCache = transform.WithScopedBatchUploadCache(ctx)
		defer releaseCache()
	}
	refs, err := o.uploadCandidates(ctx, signal, candidates)
	if err != nil || len(refs) == 0 {
		return nil, false, err
	}
	return refs, true, nil
}

// OffloadSpanRecordTracked offloads eligible values on span (excluding resource
// and scope).
func (o *Offloader) OffloadSpanRecordTracked(ctx context.Context, span ptrace.Span) (transform.OffloadReport, error) {
	var candidates []offloadCandidate
	o.collectMap(span.Attributes(), "attributes", &candidates)
	for i := 0; i < span.Events().Len(); i++ {
		if attrs := span.Events().At(i).Attributes(); attrs.Len() > 0 {
			o.collectMap(attrs, fmt.Sprintf("events[%d].attributes", i), &candidates)
		}
	}
	for i := 0; i < span.Links().Len(); i++ {
		if attrs := span.Links().At(i).Attributes(); attrs.Len() > 0 {
			o.collectMap(attrs, fmt.Sprintf("links[%d].attributes", i), &candidates)
		}
	}
	if len(candidates) == 0 {
		return transform.OffloadReport{}, nil
	}
	if len(candidates) > 1 {
		var releaseCache func()
		ctx, releaseCache = transform.WithScopedBatchUploadCache(ctx)
		defer releaseCache()
	}
	refs, err := o.uploadCandidates(ctx, schema.SignalSpans, candidates)
	if err != nil || len(refs) == 0 {
		return transform.OffloadReport{}, err
	}
	return transform.OffloadReport{
		Refs:    refs,
		Mutated: true,
	}, nil
}

// OffloadLogRecordTracked offloads eligible values on lr (excluding resource
// and scope) and populates BodyRefCount with the prefix length of Refs
// originating from lr.Body().
func (o *Offloader) OffloadLogRecordTracked(ctx context.Context, lr plog.LogRecord) (transform.OffloadReport, error) {
	var candidates []offloadCandidate
	o.collectValue(lr.Body(), "body", &candidates)
	bodyCount := len(candidates)
	o.collectMap(lr.Attributes(), "attributes", &candidates)
	if len(candidates) == 0 {
		return transform.OffloadReport{}, nil
	}
	if len(candidates) > 1 {
		var releaseCache func()
		ctx, releaseCache = transform.WithScopedBatchUploadCache(ctx)
		defer releaseCache()
	}
	refs, err := o.uploadCandidates(ctx, schema.SignalLogs, candidates)
	if err != nil || len(refs) == 0 {
		return transform.OffloadReport{}, err
	}
	return transform.OffloadReport{
		Refs:         refs,
		BodyRefCount: bodyCount,
		Mutated:      true,
	}, nil
}

// HasEligibleSpan reports whether span, resource, or scope contains any string
// or bytes value within [minBytes, maxObjectBytes] that would be offloaded.
func (o *Offloader) HasEligibleSpan(span ptrace.Span, resource pcommon.Resource, scope pcommon.InstrumentationScope) bool {
	return o.HasEligibleResource(resource) || o.HasEligibleScope(scope) || o.HasEligibleSpanRecord(span)
}

// HasEligibleLog reports whether lr, resource, or scope contains any string or
// bytes value within [minBytes, maxObjectBytes] that would be offloaded.
func (o *Offloader) HasEligibleLog(lr plog.LogRecord, resource pcommon.Resource, scope pcommon.InstrumentationScope) bool {
	return o.HasEligibleResource(resource) || o.HasEligibleScope(scope) || o.HasEligibleLogRecord(lr)
}

func (o *Offloader) hasEligibleMap(m pcommon.Map) bool {
	if m.Len() == 0 {
		return false
	}
	found := false
	m.Range(func(_ string, v pcommon.Value) bool {
		if o.hasEligibleValue(v) {
			found = true
			return false
		}
		return true
	})
	return found
}

func (o *Offloader) hasEligibleValue(v pcommon.Value) bool {
	switch v.Type() {
	case pcommon.ValueTypeStr:
		n := len(v.Str())
		return n >= o.minBytes && n <= o.maxObjectBytes
	case pcommon.ValueTypeBytes:
		n := v.Bytes().Len()
		return n >= o.minBytes && n <= o.maxObjectBytes
	case pcommon.ValueTypeMap:
		return o.hasEligibleMap(v.Map())
	case pcommon.ValueTypeSlice:
		sl := v.Slice()
		for i := 0; i < sl.Len(); i++ {
			if o.hasEligibleValue(sl.At(i)) {
				return true
			}
		}
	}
	return false
}

// OffloadSpan inspects a working span, resource, and instrumentation scope,
// offloading eligible large values to object storage and replacing them with
// URI placeholders. Any upload failure is returned immediately so the caller
// can surface the span as retryable rather than rejecting it.
func (o *Offloader) OffloadSpan(
	ctx context.Context, span ptrace.Span, resource pcommon.Resource, scope pcommon.InstrumentationScope,
) ([]transform.PayloadRef, error) {
	report, err := o.OffloadSpanTracked(ctx, span, resource, scope)
	return report.Refs, err
}

// OffloadSpanTracked is like OffloadSpan and also reports whether any part of
// the span, resource, or scope was mutated.
func (o *Offloader) OffloadSpanTracked(
	ctx context.Context, span ptrace.Span, resource pcommon.Resource, scope pcommon.InstrumentationScope,
) (transform.OffloadReport, error) {
	var candidates []offloadCandidate
	o.collectMap(resource.Attributes(), "resource.attributes", &candidates)
	resCount := len(candidates)
	o.collectMap(scope.Attributes(), "instrumentation_scope.attributes", &candidates)
	scopeCount := len(candidates) - resCount
	o.collectMap(span.Attributes(), "attributes", &candidates)
	for i := 0; i < span.Events().Len(); i++ {
		if attrs := span.Events().At(i).Attributes(); attrs.Len() > 0 {
			o.collectMap(attrs, fmt.Sprintf("events[%d].attributes", i), &candidates)
		}
	}
	for i := 0; i < span.Links().Len(); i++ {
		if attrs := span.Links().At(i).Attributes(); attrs.Len() > 0 {
			o.collectMap(attrs, fmt.Sprintf("links[%d].attributes", i), &candidates)
		}
	}
	if len(candidates) > 1 {
		var releaseCache func()
		ctx, releaseCache = transform.WithScopedBatchUploadCache(ctx)
		defer releaseCache()
	}
	refs, err := o.uploadCandidates(ctx, schema.SignalSpans, candidates)
	if err != nil || len(refs) == 0 {
		return transform.OffloadReport{}, err
	}
	return transform.OffloadReport{
		Refs:            refs,
		Mutated:         true,
		ResourceMutated: resCount > 0,
		ScopeMutated:    scopeCount > 0,
	}, nil
}

// OffloadLog inspects a working log record, resource, and instrumentation
// scope, offloading an eligible large body or attributes to object storage and
// replacing them with URI placeholders. Any upload failure is returned
// immediately so the caller can surface the log record as retryable rather than
// rejecting it.
func (o *Offloader) OffloadLog(
	ctx context.Context, lr plog.LogRecord, resource pcommon.Resource, scope pcommon.InstrumentationScope,
) ([]transform.PayloadRef, error) {
	report, err := o.OffloadLogTracked(ctx, lr, resource, scope)
	return report.Refs, err
}

// OffloadLogTracked is like OffloadLog and also reports whether any part of the
// log record, resource, or scope was mutated.
func (o *Offloader) OffloadLogTracked(
	ctx context.Context, lr plog.LogRecord, resource pcommon.Resource, scope pcommon.InstrumentationScope,
) (transform.OffloadReport, error) {
	var candidates []offloadCandidate
	o.collectValue(lr.Body(), "body", &candidates)
	beforeRes := len(candidates)
	o.collectMap(resource.Attributes(), "resource.attributes", &candidates)
	resCount := len(candidates) - beforeRes
	o.collectMap(scope.Attributes(), "instrumentation_scope.attributes", &candidates)
	scopeCount := len(candidates) - beforeRes - resCount
	o.collectMap(lr.Attributes(), "attributes", &candidates)
	if len(candidates) > 1 {
		var releaseCache func()
		ctx, releaseCache = transform.WithScopedBatchUploadCache(ctx)
		defer releaseCache()
	}
	refs, err := o.uploadCandidates(ctx, schema.SignalLogs, candidates)
	if err != nil || len(refs) == 0 {
		return transform.OffloadReport{}, err
	}
	return transform.OffloadReport{
		Refs:            refs,
		BodyRefCount:    beforeRes,
		Mutated:         true,
		ResourceMutated: resCount > 0,
		ScopeMutated:    scopeCount > 0,
	}, nil
}

// OffloadQuarantine uploads an eligible quarantined OTLP JSON payload to
// object storage under ctx and returns its ObjectRef, or a zero ObjectRef if
// the payload is outside the offload threshold or the upload fails.
func (o *Offloader) OffloadQuarantine(ctx context.Context, signal string, payload []byte) transform.ObjectRef {
	if len(payload) < o.minBytes || len(payload) > o.maxObjectBytes {
		return transform.ObjectRef{}
	}
	ref, err := o.upload(ctx, "quarantine/"+signal, "application/json", payload, "raw_payload", ".json")
	if err != nil {
		return transform.ObjectRef{}
	}
	return ref.ObjectRef
}

var _ transform.QuarantineOffloadBoundsProvider = (*Offloader)(nil)

// QuarantineOffloadBounds reports the inclusive [minBytes, maxObjectBytes]
// payload size range that OffloadQuarantine uploads to object storage.
func (o *Offloader) QuarantineOffloadBounds() (minBytes, maxBytes int) {
	if o == nil {
		return 0, 0
	}
	return o.minBytes, o.maxObjectBytes
}

func (o *Offloader) collectMap(m pcommon.Map, basePath string, candidates *[]offloadCandidate) {
	if m.Len() == 0 {
		return
	}
	keys := make([]string, 0, m.Len())
	m.Range(func(k string, _ pcommon.Value) bool {
		keys = append(keys, k)
		return true
	})
	slices.Sort(keys)
	keys = slices.Compact(keys)
	for _, k := range keys {
		v, ok := m.Get(k)
		if !ok {
			continue
		}
		o.collectValue(v, basePath+"."+k, candidates)
	}
}

func (o *Offloader) collectValue(v pcommon.Value, attrPath string, candidates *[]offloadCandidate) {
	switch v.Type() {
	case pcommon.ValueTypeStr:
		s := v.Str()
		if len(s) < o.minBytes || len(s) > o.maxObjectBytes {
			return
		}
		*candidates = append(*candidates, offloadCandidate{
			value:       v,
			attrPath:    attrPath,
			contentType: "text/plain; charset=utf-8",
			data:        []byte(s),
		})

	case pcommon.ValueTypeBytes:
		raw := v.Bytes().AsRaw()
		if len(raw) < o.minBytes || len(raw) > o.maxObjectBytes {
			return
		}
		*candidates = append(*candidates, offloadCandidate{
			value:       v,
			attrPath:    attrPath,
			contentType: "application/octet-stream",
			ext:         ".bin",
			data:        raw,
		})

	case pcommon.ValueTypeMap:
		o.collectMap(v.Map(), attrPath, candidates)

	case pcommon.ValueTypeSlice:
		sl := v.Slice()
		for i := 0; i < sl.Len(); i++ {
			o.collectValue(sl.At(i), fmt.Sprintf("%s[%d]", attrPath, i), candidates)
		}
	}
}

func (o *Offloader) uploadCandidates(
	ctx context.Context, signal string, candidates []offloadCandidate,
) ([]transform.PayloadRef, error) {
	if len(candidates) == 0 {
		return nil, nil
	}
	if len(candidates) == 1 || o.maxConcurrency <= 1 {
		refs := make([]transform.PayloadRef, 0, len(candidates))
		for _, c := range candidates {
			ref, err := o.upload(ctx, signal, c.contentType, c.data, c.attrPath, c.ext)
			if err != nil {
				return nil, err
			}
			refs = append(refs, ref)
		}
		for i, c := range candidates {
			c.value.SetStr(fmt.Sprintf("<offloaded:%s>", refs[i].ObjectRef.URI))
		}
		return refs, nil
	}

	refs := make([]transform.PayloadRef, len(candidates))
	errs := make([]error, len(candidates))
	workers := min(o.maxConcurrency, len(candidates))
	jobs := make(chan int, len(candidates))
	for i := range candidates {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for i := range jobs {
				c := candidates[i]
				refs[i], errs[i] = o.upload(ctx, signal, c.contentType, c.data, c.attrPath, c.ext)
			}
		}()
	}
	wg.Wait()

	var (
		first       error
		deadlineErr error
		cancelErr   error
	)
	for _, err := range errs {
		if err == nil {
			continue
		}
		if IsPermanentOffloadError(err) {
			return nil, err
		}
		if first == nil {
			first = err
		}
		if deadlineErr == nil && errors.Is(err, context.DeadlineExceeded) {
			deadlineErr = err
		} else if cancelErr == nil && errors.Is(err, context.Canceled) {
			cancelErr = err
		}
	}
	if first != nil {
		// In this concurrent fan-out path only (serial uploads above stop at
		// the first error), preserve a concurrent context deadline/cancellation
		// error alongside an earlier non-permanent upload error so callers
		// ranking unsent retries see that the attempt timed out or was
		// canceled. Permanent errors returned above are never downgraded by a
		// concurrent context error.
		if !errors.Is(first, context.DeadlineExceeded) {
			if deadlineErr != nil {
				return nil, errors.Join(first, deadlineErr)
			}
			if !errors.Is(first, context.Canceled) && cancelErr != nil {
				return nil, errors.Join(first, cancelErr)
			}
		}
		return nil, first
	}
	for i, c := range candidates {
		c.value.SetStr(fmt.Sprintf("<offloaded:%s>", refs[i].ObjectRef.URI))
	}
	return refs, nil
}

func (o *Offloader) upload(
	ctx context.Context, signal, contentType string, data []byte, attrPath, ext string,
) (transform.PayloadRef, error) {
	store, epoch := o.storeAndEpoch()
	if store == nil {
		return transform.PayloadRef{}, errors.New("offload blob store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return transform.PayloadRef{}, err
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= 0 {
		return transform.PayloadRef{}, context.DeadlineExceeded
	}

	sum := sha256.Sum256(data)
	sumHex := hex.EncodeToString(sum[:])
	md5Sum := md5.Sum(data)
	md5Hex := hex.EncodeToString(md5Sum[:])
	datePart := o.now().UTC().Format("2006-01-02")

	timeout := o.timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	// Bound the shared leader upload by o.timeout rather than the first
	// waiter's tighter sub-deadline so coalesced followers sharing a
	// BatchUploadCache are not failed when waiter 1 times out early. The leader
	// still honors the cache creator's deadline (recorded by
	// WithBatchUploadCache) or, when no BatchUploadCache is on ctx, the caller's
	// ctx directly.
	uploadDeadline := time.Now().Add(timeout)

	for {
		if err := ctx.Err(); err != nil {
			return transform.PayloadRef{}, err
		}
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= 0 {
			return transform.PayloadRef{}, context.DeadlineExceeded
		}
		attemptExt := ext
		var objectKey string
		if o.prefix != "" {
			objectKey = fmt.Sprintf("%s/%s/%s/%s%s", o.prefix, signal, datePart, sumHex, attemptExt)
		} else {
			objectKey = fmt.Sprintf("%s/%s/%s%s", signal, datePart, sumHex, attemptExt)
		}

		cacheKey := o.bucket + "/" + objectKey
		var lruHit bool
		res, shared, err := transform.BatchUploadCacheFromContext(ctx).DoMeta(ctx, cacheKey, func(leaderCtx context.Context) (transform.BatchUploadResult, error) {
			if gen, updated, ok := o.cache.get(cacheKey); ok {
				lruHit = true
				return transform.BatchUploadResult{Version: gen, UpdatedMicros: updated}, nil
			}
			if time.Until(uploadDeadline) <= 0 {
				err := context.DeadlineExceeded
				if o.onOffload != nil {
					errClass, _ := ClassifyOffloadError(err)
					o.onOffload(0, 0, errClass)
				}
				return transform.BatchUploadResult{}, err
			}
			uploadCtx, cancel := context.WithDeadline(leaderCtx, uploadDeadline)
			defer cancel()
			if err := uploadCtx.Err(); err != nil {
				if o.onOffload != nil {
					errClass, _ := ClassifyOffloadError(err)
					o.onOffload(0, 0, errClass)
				}
				return transform.BatchUploadResult{}, err
			}
			if o.sem != nil {
				select {
				case o.sem <- struct{}{}:
					defer func() { <-o.sem }()
				case <-uploadCtx.Done():
					err := uploadCtx.Err()
					if o.onOffload != nil {
						errClass, _ := ClassifyOffloadError(err)
						o.onOffload(0, 0, errClass)
					}
					return transform.BatchUploadResult{}, err
				}
			}
			var meta ObjectMetadata
			var werr error
			if mstore, ok := store.(MetadataBlobStore); ok {
				meta, werr = mstore.WriteObjectWithMetadata(uploadCtx, o.bucket, objectKey, contentType, data)
			} else {
				meta.Version, werr = store.WriteObject(uploadCtx, o.bucket, objectKey, contentType, data)
			}
			if werr != nil {
				if o.onOffload != nil && (attemptExt != "" || !shouldRetryWithTextExtension(werr)) {
					errClass, _ := ClassifyOffloadError(werr)
					o.onOffload(0, 0, errClass)
				}
				return transform.BatchUploadResult{}, werr
			}
			if meta.MD5Hex != "" && meta.MD5Hex != md5Hex {
				err := &ObjectMD5MismatchError{
					Object:    objectKey,
					StoreMD5:  meta.MD5Hex,
					LocalMD5:  md5Hex,
					Operation: OpUpload,
				}
				if o.onOffload != nil {
					errClass, _ := ClassifyOffloadError(err)
					o.onOffload(0, 0, errClass)
				}
				return transform.BatchUploadResult{}, err
			}
			o.mu.RLock()
			if o.store != nil && o.storeEpoch == epoch {
				o.cache.put(cacheKey, meta.Version, meta.UpdatedMicros)
			}
			o.mu.RUnlock()
			if o.onOffload != nil {
				o.onOffload(1, int64(len(data)), "")
			}
			return transform.BatchUploadResult{
				Version:       meta.Version,
				UpdatedMicros: meta.UpdatedMicros,
			}, nil
		})
		if err != nil {
			if attemptExt == "" && shouldRetryWithTextExtension(err) {
				ext = ".txt"
				continue
			}
			return transform.PayloadRef{}, err
		}
		if shared || lruHit {
			if o.onDedupHit != nil {
				o.onDedupHit()
			}
		}

		uri := fmt.Sprintf("gs://%s/%s", o.bucket, objectKey)
		details := buildGCSMetadataDetails(contentType, int64(len(data)), md5Hex, res.UpdatedMicros)
		return transform.PayloadRef{
			AttributePath: attrPath,
			PartIndex:     0,
			MIMEType:      contentType,
			StorageMode:   storageModeGCS,
			ByteSize:      int64(len(data)),
			SHA256:        sumHex,
			ObjectRef: transform.ObjectRef{
				URI:        uri,
				Version:    res.Version,
				Authorizer: o.authorizer,
				Details:    details,
			},
		}, nil
	}
}

func shouldRetryWithTextExtension(err error) bool {
	if !errors.Is(err, errObjectContentTypeMismatch) {
		return false
	}
	var ctErr *ObjectContentTypeMismatchError
	if errors.As(err, &ctErr) && ctErr != nil && ctErr.Operation == OpUpload {
		return false
	}
	return true
}

type gcsMetadataDetails struct {
	ContentType string `json:"content_type,omitempty"`
	Size        int64  `json:"size"`
	MD5Hash     string `json:"md5_hash"`
	Updated     int64  `json:"updated,omitempty"`
}

type objectRefDetails struct {
	GCSMetadata gcsMetadataDetails `json:"gcs_metadata"`
}

func buildGCSMetadataDetails(contentType string, size int64, md5Hex string, updatedMicros int64) string {
	payload := objectRefDetails{
		GCSMetadata: gcsMetadataDetails{
			ContentType: contentType,
			Size:        size,
			MD5Hash:     md5Hex,
			Updated:     updatedMicros,
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	return string(raw)
}
