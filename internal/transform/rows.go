// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/otlpjson"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

// Row is one BigQuery row, keyed by column name.
//
// TIMESTAMP columns hold microseconds since the Unix epoch as int64, which is
// what the Storage Write API expects on the wire. An absent optional column is
// omitted from the map rather than set to a zero value, so NULL stays distinct
// from "empty".
type Row map[string]any

// Rejection records a permanently invalid record. It carries no telemetry
// content: Reason and FieldPath are bounded, and Index locates the record
// within the batch without identifying it.
type Rejection struct {
	Index     int
	Reason    Reason
	FieldPath string
	Limit     int
	Actual    int
}

// Options configures row construction.
type Options struct {
	// Context is forwarded to PayloadOffloader and QuarantinePayloadOffloader.
	// Nil defaults to context.Background().
	Context context.Context
	Limits  Limits
	// LogNameAttribute names a string log record attribute that carries the
	// record's log_name. A record without it falls back to the well-known log
	// name attributes, then to its service name, then to "default".
	LogNameAttribute string
	// InsertIDAttribute names a string log record attribute that carries an
	// upstream record ID for insert_id. A record without it falls back to the
	// well-known insert ID attributes, then to its record fingerprint.
	//
	// An upstream ID is trusted as the record's identity: the dedup view keeps
	// one row per (timestamp, time_unix_nano, service_name, log_name,
	// insert_id), so records that share all five collapse into one.
	InsertIDAttribute string
	// ExporterInstance identifies this exporter instance in the quarantine
	// exporter_instance column. Empty leaves the column NULL.
	ExporterInstance string
	// MaxRowBytes is the encoded size a row must not exceed. Only quarantine
	// rows are fitted to it, by truncating raw_payload; a signal row over it
	// is rejected by the caller. Zero or less means no cap.
	MaxRowBytes int
	// QuarantineMetadataOnly omits raw_payload, raw_attributes, and
	// payload_ref from quarantine rows when true, preserving only metadata
	// columns so sensitive telemetry content is never written to the DLQ.
	QuarantineMetadataOnly bool
	// MaxQuarantinePayloadBytes bounds the UTF-8 byte length of raw_payload in
	// quarantine rows before any row-size cap is applied. Zero or less means
	// no separate payload cap beyond MaxRowBytes.
	MaxQuarantinePayloadBytes int
	// PayloadOffloader optionally offloads large attributes, events, links,
	// or log bodies before row construction and returns the object_refs
	// metadata to record on the row. When nil, payloads stay inline and
	// object_refs stays NULL.
	PayloadOffloader PayloadOffloader
	// OnOffloadError is invoked when PayloadOffloader returns an upload error
	// for the record at index. A record whose offload fails is skipped from
	// both rows and rejections so the caller can return it for retry.
	OnOffloadError func(index int, err error)
	// QuarantinePayloadOffloader optionally offloads the serialized OTLP JSON
	// of a quarantined record to object storage and returns an ObjectRef for
	// the payload_ref column. When nil or when it returns a zero ObjectRef,
	// raw_payload is written inline and payload_ref stays NULL.
	//
	// ReasonOffloadPermanent entries skip this offloader by default (for
	// example, after a denied primary create), except for object-specific
	// conflicts (md5_mismatch, size_mismatch, content_type_mismatch) or
	// post-412 metadata-read failures (OffloadErrorOp == "metadata_get") when
	// inline storage would truncate the record.
	QuarantinePayloadOffloader func(ctx context.Context, signal string, payload []byte) ObjectRef
	// Now supplies the exporter receive time stamped on every row.
	// Injectable so tests are deterministic.
	Now func() time.Time
	// Redactor, when non-nil, scrubs sensitive keys and values as step 0 of
	// every row and quarantine builder: before PayloadOffloader uploads
	// anything, before Limits are checked, before fingerprints are hashed,
	// and before a quarantine payload is marshaled. It works on a copy, so
	// the batch the caller passed in is never mutated and a retry payload
	// rebuilt from it is unaffected.
	Redactor *redact.Redactor
	// Contract selects the BigQuery table schema contract generation for row
	// construction. The zero value is ContractV1Candidate.
	Contract schema.Contract
	// SynthesizeInsertID controls whether LogRows derives a compact content-hash
	// insert_id ("id1:...") when a log record lacks an upstream insert_id
	// attribute. When false, insert_id is omitted (NULL) for ID-less logs.
	SynthesizeInsertID bool

	// onSHA256, when non-nil, is invoked once per SHA-256 finalization
	// performed under this Options so tests can verify zero-hash fast paths
	// without shared global state.
	onSHA256 func()

	// Test hooks for verifying single-pass resource, scope, and record
	// encoding and envelope limits validation without shared global state.
	onEncodeResource      func()
	onEncodeScope         func()
	onEncodeRecord        func()
	onCheckEnvelopeLimits func()
}

func (o Options) context() context.Context {
	if o.Context != nil {
		return o.Context
	}
	return context.Background()
}

// contextExpired reports whether ctx is already canceled or its deadline has
// passed on the wall/monotonic clock, even if the runtime's time.AfterFunc
// goroutine for ctx has not yet been scheduled under GOMAXPROCS=1.
func contextExpired(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= 0 {
		return true
	}
	return false
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// PayloadOffloader inspects or mutates a span or log record before inline JSON
// encoding and returns the entries recorded in object_refs for any values
// moved to object storage, or an error when an object-store upload fails.
type PayloadOffloader interface {
	OffloadSpan(ctx context.Context, span ptrace.Span, resource pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error)
	OffloadLog(ctx context.Context, lr plog.LogRecord, resource pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error)
}

// OffloadReport records the PayloadRefs emitted by an offload call together
// with whether the call mutated the working record, resource, or scope.
// BodyRefCount records how many leading entries in Refs originated from a log
// record's body (0 for spans) so envelope-level resource and scope refs can be
// spliced between body refs and record-attribute refs.
type OffloadReport struct {
	Refs            []PayloadRef
	BodyRefCount    int
	Mutated         bool
	ResourceMutated bool
	ScopeMutated    bool
}

// EnvelopePayloadOffloader is an optional PayloadOffloader extension that
// separates resource and instrumentation-scope offloading from child span/log
// record offloading so multi-record envelopes offload and encode shared bags
// once per envelope.
type EnvelopePayloadOffloader interface {
	PayloadOffloader
	HasEligibleResource(resource pcommon.Resource) bool
	HasEligibleScope(scope pcommon.InstrumentationScope) bool
	HasEligibleSpanRecord(span ptrace.Span) bool
	HasEligibleLogRecord(lr plog.LogRecord) bool
	OffloadResource(ctx context.Context, signal string, resource pcommon.Resource) ([]PayloadRef, bool, error)
	OffloadScope(ctx context.Context, signal string, scope pcommon.InstrumentationScope) ([]PayloadRef, bool, error)
	OffloadSpanRecordTracked(ctx context.Context, span ptrace.Span) (OffloadReport, error)
	OffloadLogRecordTracked(ctx context.Context, lr plog.LogRecord) (OffloadReport, error)
}

// TrackedPayloadOffloader is an optional PayloadOffloader extension that
// reports whether the offload call mutated any part of the working span/log,
// resource, or scope so callers can reuse pre-encoded values on un-offloaded
// records.
type TrackedPayloadOffloader interface {
	PayloadOffloader
	OffloadSpanTracked(ctx context.Context, span ptrace.Span, resource pcommon.Resource, scope pcommon.InstrumentationScope) (OffloadReport, error)
	OffloadLogTracked(ctx context.Context, lr plog.LogRecord, resource pcommon.Resource, scope pcommon.InstrumentationScope) (OffloadReport, error)
}

// EligiblePayloadOffloader is an optional PayloadOffloader extension that
// reports whether a span or log record (with its resource and scope) contains
// any value eligible for offloading, allowing callers to skip cloning and
// offloader invocation on the hot path.
type EligiblePayloadOffloader interface {
	HasEligibleSpan(span ptrace.Span, resource pcommon.Resource, scope pcommon.InstrumentationScope) bool
	HasEligibleLog(lr plog.LogRecord, resource pcommon.Resource, scope pcommon.InstrumentationScope) bool
}

// PostOffloadValueSizePredictor is an optional read-only PayloadOffloader
// extension that predicts, without performing any storage I/O or mutation,
// whether a single scalar leaf value would be offloaded for signal and the
// exact byte length of the placeholder string that would replace it.
type PostOffloadValueSizePredictor interface {
	PredictOffloadedValueLen(signal string, v pcommon.Value) (placeholderLen int, offloaded bool)
}

// ConcurrentPayloadOffloader is an optional interface implemented by
// PayloadOffloader implementations that support concurrent batch offloading.
type ConcurrentPayloadOffloader interface {
	PayloadOffloader
	MaxConcurrency() int
}

func offloadConcurrency(p PayloadOffloader) int {
	if cp, ok := p.(ConcurrentPayloadOffloader); ok {
		if n := cp.MaxConcurrency(); n > 1 {
			return n
		}
	}
	return 1
}

type batchUploadCacheKey struct{}

// BatchUploadCache coalesces and caches content-addressed object uploads
// within a single batch (or single multi-candidate OffloadSpan/OffloadLog call)
// so repeated identical payloads in the same push only upload once.
//
// When created via WithBatchUploadCache(ctx) or WithScopedBatchUploadCache(ctx),
// the cache records the creator context's deadline (if any) and hooks creator
// cancellation via context.AfterFunc so detached leader uploads remain bounded
// by the enclosing batch lifetime and batchUploadTimeout, while staying
// decoupled from individual waiter cancellations or tighter per-waiter
// sub-deadlines.
type BatchUploadCache struct {
	mu              sync.Mutex
	entries         map[string]*batchUploadEntry
	deadline        time.Time
	hasDeadline     bool
	creatorCanceled bool
	creatorErr      error
	nextLeaderID    uint64
	leaderCancels   map[uint64]context.CancelCauseFunc
	released        bool
	stopAfterFunc   func() bool
}

// BatchUploadResult holds the object generation and optional verified update
// timestamp (Unix microseconds) returned by a content-addressed upload.
type BatchUploadResult struct {
	Version       string
	UpdatedMicros int64
}

type batchUploadEntry struct {
	done   chan struct{}
	result BatchUploadResult
	err    error
}

// WithBatchUploadCache returns a context carrying a BatchUploadCache if ctx
// does not already carry one. If ctx carries a deadline or cancellation signal,
// leader uploads started in Do/DoMeta never outlive the enclosing batch
// context.
func WithBatchUploadCache(ctx context.Context) context.Context {
	out, _ := WithScopedBatchUploadCache(ctx)
	return out
}

// WithScopedBatchUploadCache is like WithBatchUploadCache and also returns a
// release function that unregisters the creator-cancellation hook once no
// leader uploads remain in flight. If ctx already carries a BatchUploadCache,
// release is a no-op so nested callers do not detach the enclosing cache's
// hook.
func WithScopedBatchUploadCache(ctx context.Context) (context.Context, func()) {
	if ctx == nil {
		ctx = context.Background()
	}
	if BatchUploadCacheFromContext(ctx) != nil {
		return ctx, func() {}
	}
	dl, ok := ctx.Deadline()
	c := &BatchUploadCache{
		entries:     make(map[string]*batchUploadEntry),
		deadline:    dl,
		hasDeadline: ok,
	}
	if ctx.Done() != nil {
		if err := ctx.Err(); err != nil {
			c.creatorCanceled = true
			c.creatorErr = err
		} else {
			stop := context.AfterFunc(ctx, func() {
				c.cancelLeaders(ctx.Err())
			})
			c.mu.Lock()
			if !c.creatorCanceled && !c.released {
				c.stopAfterFunc = stop
				stop = nil
			}
			c.mu.Unlock()
			if stop != nil {
				stop()
			}
		}
	}
	return context.WithValue(ctx, batchUploadCacheKey{}, c), c.release
}

func (c *BatchUploadCache) cancelLeaders(err error) {
	c.mu.Lock()
	if c.creatorCanceled {
		c.mu.Unlock()
		return
	}
	c.creatorCanceled = true
	c.creatorErr = err
	c.stopAfterFunc = nil
	if errors.Is(err, context.DeadlineExceeded) && c.hasDeadline && time.Until(c.deadline) <= 0 {
		// Active leaders carry context.WithDeadline(..., c.deadline) and will
		// report context.DeadlineExceeded directly without turning leaderCtx.Err()
		// into context.Canceled.
		c.mu.Unlock()
		return
	}
	cancels := c.leaderCancels
	c.leaderCancels = nil
	c.mu.Unlock()
	for _, cancel := range cancels {
		cancel(err)
	}
}

func (c *BatchUploadCache) release() {
	c.mu.Lock()
	c.released = true
	var stop func() bool
	if len(c.leaderCancels) == 0 {
		stop = c.stopAfterFunc
		c.stopAfterFunc = nil
	}
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// BatchUploadCacheFromContext extracts the BatchUploadCache from ctx, or nil.
func BatchUploadCacheFromContext(ctx context.Context) *BatchUploadCache {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(batchUploadCacheKey{}).(*BatchUploadCache)
	return c
}

// batchUploadTimeout bounds how long a detached BatchUploadCache leader upload
// may run so a stalled GCS upload cannot wedge the leader goroutine forever
// after every waiter cancels.
var batchUploadTimeout = 2 * time.Minute

// Do executes fn at most once per key for successful uploads within this
// BatchUploadCache, coalescing concurrent callers for the same key. The leader
// executes fn with a context detached from individual waiter cancellations
// (via context.WithoutCancel(ctx)) and bounded by batchUploadTimeout, the
// deadline recorded when the cache was created via WithBatchUploadCache, and
// explicit cancellation of that creator context, so a single waiter's cancel
// or tighter sub-deadline cannot fail shared followers while per-batch caches
// still stop promptly when the batch is canceled or expires; every caller
// still selects on its own ctx.Done().
// shared is true when the caller joined an existing or completed entry rather
// than starting the upload itself.
func (c *BatchUploadCache) Do(ctx context.Context, key string, fn func(context.Context) (string, error)) (version string, shared bool, err error) {
	res, shared, err := c.DoMeta(ctx, key, func(leaderCtx context.Context) (BatchUploadResult, error) {
		ver, ferr := fn(leaderCtx)
		return BatchUploadResult{Version: ver}, ferr
	})
	return res.Version, shared, err
}

// DoMeta is like Do but preserves both the object version/generation and any
// verified update timestamp returned by the object store.
func (c *BatchUploadCache) DoMeta(ctx context.Context, key string, fn func(context.Context) (BatchUploadResult, error)) (result BatchUploadResult, shared bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil {
		res, ferr := fn(ctx)
		return res, false, ferr
	}
	c.mu.Lock()
	e, existed := c.entries[key]
	if !existed {
		if err := ctx.Err(); err != nil {
			c.mu.Unlock()
			return BatchUploadResult{}, false, err
		}
		if c.creatorCanceled {
			cerr := c.creatorErr
			if cerr == nil {
				cerr = context.Canceled
			}
			c.mu.Unlock()
			return BatchUploadResult{}, false, cerr
		}
		e = &batchUploadEntry{done: make(chan struct{})}
		c.entries[key] = e
		leaderDeadline := time.Now().Add(batchUploadTimeout)
		if c.hasDeadline && c.deadline.Before(leaderDeadline) {
			leaderDeadline = c.deadline
		}
		baseCtx, cancelCause := context.WithCancelCause(context.WithoutCancel(ctx))
		leaderCtx, cancelDeadline := context.WithDeadline(baseCtx, leaderDeadline)
		c.nextLeaderID++
		leaderID := c.nextLeaderID
		if c.leaderCancels == nil {
			c.leaderCancels = make(map[uint64]context.CancelCauseFunc)
		}
		c.leaderCancels[leaderID] = cancelCause
		go func() {
			defer func() {
				c.mu.Lock()
				delete(c.leaderCancels, leaderID)
				var stop func() bool
				if c.released && len(c.leaderCancels) == 0 {
					stop = c.stopAfterFunc
					c.stopAfterFunc = nil
				}
				c.mu.Unlock()
				cancelDeadline()
				cancelCause(nil)
				if stop != nil {
					stop()
				}
			}()
			res, ferr := fn(leaderCtx)
			c.mu.Lock()
			e.result = res
			e.err = ferr
			if ferr != nil {
				delete(c.entries, key)
			}
			close(e.done)
			c.mu.Unlock()
		}()
	}
	c.mu.Unlock()

	select {
	case <-e.done:
		return e.result, existed, e.err
	case <-ctx.Done():
		return BatchUploadResult{}, existed, ctx.Err()
	}
}

// ObjectRef is the Go representation of the BigQuery ObjectRef STRUCT
// (`STRUCT<uri STRING, version STRING, authorizer STRING, details JSON>`),
// compatible with BigQuery ObjectRef functions (`OBJ.FETCH_METADATA`,
// `OBJ.GET_ACCESS_URL`).
type ObjectRef struct {
	// URI is the cloud storage URI (for example, "gs://bucket/path/to/object").
	// Required for a valid ObjectRef.
	URI string
	// Version is the optional object generation or version identifier.
	Version string
	// Authorizer is the optional BigQuery connection resource name used to
	// authorize access to the object.
	Authorizer string
	// Details is optional JSON metadata about the object (for example,
	// `{"gcs_metadata":{"content_type":"application/json"}}`).
	Details string
}

// ToRow converts r into a transform.Row matching schema.ObjectRefFields().
// An ObjectRef with an empty URI returns nil so the enclosing column stays NULL.
func (r ObjectRef) ToRow() Row {
	uri := sanitize(r.URI)
	if uri == "" {
		return nil
	}
	row := Row{"uri": uri}
	putStrIfSet(row, "version", sanitize(r.Version))
	putStrIfSet(row, "authorizer", sanitize(r.Authorizer))
	putStrIfSet(row, "details", sanitize(r.Details))
	return row
}

// PayloadRef describes a single offloaded value recorded via ObjectRef in
// the REPEATED `object_refs` column of `otel_spans` and `otel_logs`.
type PayloadRef struct {
	// AttributePath is the path of the offloaded field within the record
	// (for example, "attributes.gen_ai.prompt" or "body").
	AttributePath string
	// PartIndex is the 0-based part index within a multipart payload.
	// Negative values are omitted.
	PartIndex int64
	// MIMEType is the MIME type of the offloaded payload (for example,
	// "application/json" or "text/plain").
	MIMEType string
	// StorageMode describes how the offloaded payload is stored (for example,
	// "gcs_object_ref").
	StorageMode string
	// ByteSize is the uncompressed byte length of the offloaded payload.
	// Negative values are omitted.
	ByteSize int64
	// SHA256 is the lowercase hex SHA-256 digest of the offloaded payload.
	SHA256 string
	// ObjectRef points to the offloaded object in cloud storage.
	ObjectRef ObjectRef
}

// ObjectRefsToRows converts a slice of PayloadRef values into a slice of
// transform.Row values containing only the 4-field native BigQuery ObjectRef
// shape (uri, version, authorizer, details), skipping entries with an empty URI.
// Returns nil when no valid entries remain so the `object_refs` column stays NULL.
func ObjectRefsToRows(refs []PayloadRef) []Row {
	if len(refs) == 0 {
		return nil
	}
	out := make([]Row, 0, len(refs))
	for _, ref := range refs {
		if row := ref.ObjectRef.ToRow(); row != nil {
			out = append(out, row)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

const (
	serviceNameAttr = "service.name"
	eventNameAttr   = "event.name"
	defaultLogName  = "default"
)

// Well-known log record attributes consulted, in order, for log_name and
// insert_id when the configured attribute is unset or absent.
var (
	logNameAttrs  = []string{"gcp.log_name", "logging.googleapis.com/logName", "log.iostream"}
	insertIDAttrs = []string{"logging.googleapis.com/insertId", "gcp.insert.id", "gcp.insert_id", "log.record.uid"}
)

// DefaultLogNameAttributes returns the well-known log record attribute keys
// consulted, in order, for log_name when logs.log_name_attribute is unset or
// absent on a record.
func DefaultLogNameAttributes() []string {
	return slices.Clone(logNameAttrs)
}

// DefaultInsertIDAttributes returns the well-known log record attribute keys
// consulted, in order, for insert_id when logs.insert_id_attribute is unset or
// absent on a record.
func DefaultInsertIDAttributes() []string {
	return slices.Clone(insertIDAttrs)
}

// RedactionFallbackCollision describes a built-in fallback log identity
// attribute set that overlaps with a Redactor's blocked or pseudonymized
// keys.
type RedactionFallbackCollision struct {
	Column            string
	ConfigField       string
	ExplicitAttribute string
	// MatchedAttributes are the fallback attributes, in fallback order, whose
	// value redaction masks or pseudonymizes.
	MatchedAttributes []string
	// PseudonymizedAttributes are the MatchedAttributes that
	// redaction.pseudonymize_keys replaces by a pseudonym rather than the
	// blocked keys masking them. It is nil when every match is masked.
	PseudonymizedAttributes []string
}

// Message returns a startup warning describing the fallback collision and
// qualifying explicit-attribute mitigation. It names the key list that
// matched: redaction.blocked_keys, redaction.pseudonymize_keys, or both.
func (c RedactionFallbackCollision) Message() string {
	matches, earlier, fallback, narrow := "redaction.blocked_keys matches", "an earlier unblocked fallback", "a masked fallback", "redaction.blocked_keys"
	switch len(c.PseudonymizedAttributes) {
	case 0:
	case len(c.MatchedAttributes):
		matches, earlier, fallback, narrow = "redaction.pseudonymize_keys matches", "an earlier unmatched fallback", "a pseudonymized fallback", "redaction.pseudonymize_keys"
	default:
		matches, earlier, fallback, narrow = "redaction.blocked_keys and redaction.pseudonymize_keys match", "an earlier unmatched fallback", "a masked or pseudonymized fallback", "redaction.blocked_keys or redaction.pseudonymize_keys"
	}
	if c.ExplicitAttribute == "" {
		return fmt.Sprintf(
			"%s built-in fallback %s attribute(s) while %s is unset; records without a non-empty string in %s may use %s for %s (configure an explicit %s with a non-empty string on every record or narrow %s)",
			matches, c.Column, c.ConfigField, earlier, fallback, c.Column, c.ConfigField, narrow,
		)
	}
	return fmt.Sprintf(
		"%s built-in fallback %s attribute(s); records without a non-empty string in %s (%q) may use %s for %s (ensure every record sets %s to a non-empty string or narrow %s)",
		matches, c.Column, c.ConfigField, c.ExplicitAttribute, fallback, c.Column, c.ConfigField, narrow,
	)
}

// RedactionFallbackCollisions reports built-in fallback log identity
// attribute sets whose keys rd masks or pseudonymizes. A pseudonymized
// fallback is reported too: the identity column would then hold a pseudonym
// that matches no upstream value and changes whenever the key does.
func RedactionFallbackCollisions(
	rd *redact.Redactor,
	insertIDAttr, logNameAttr string,
) []RedactionFallbackCollision {
	if rd == nil {
		return nil
	}
	checks := []struct {
		column       string
		configField  string
		explicitAttr string
		fallbacks    []string
	}{
		{
			column:       "insert_id",
			configField:  "logs.insert_id_attribute",
			explicitAttr: insertIDAttr,
			fallbacks:    insertIDAttrs,
		},
		{
			column:       "log_name",
			configField:  "logs.log_name_attribute",
			explicitAttr: logNameAttr,
			fallbacks:    logNameAttrs,
		},
	}
	var out []RedactionFallbackCollision
	for _, check := range checks {
		var matched, pseudonymized []string
		for _, attr := range check.fallbacks {
			switch {
			case rd.KeyBlocked(attr):
				matched = append(matched, attr)
			case rd.KeyPseudonymized(attr):
				matched = append(matched, attr)
				pseudonymized = append(pseudonymized, attr)
			}
		}
		if len(matched) == 0 {
			continue
		}
		out = append(out, RedactionFallbackCollision{
			Column:                  check.column,
			ConfigField:             check.configField,
			ExplicitAttribute:       check.explicitAttr,
			MatchedAttributes:       matched,
			PseudonymizedAttributes: pseudonymized,
		})
	}
	return out
}

func checkEnvelopeMap(opts Options, m pcommon.Map, path string, checkValueBytes bool) *Violation {
	if opts.onCheckEnvelopeLimits != nil {
		opts.onCheckEnvelopeLimits()
	}
	return opts.Limits.checkMapMode(m, path, checkValueBytes)
}

func combineSpanRefs(resRefs, scopeRefs, recRefs []PayloadRef) []PayloadRef {
	total := len(resRefs) + len(scopeRefs) + len(recRefs)
	if total == 0 {
		return nil
	}
	switch {
	case len(resRefs) == total:
		return slices.Clip(resRefs)
	case len(scopeRefs) == total:
		return slices.Clip(scopeRefs)
	case len(recRefs) == total:
		return slices.Clip(recRefs)
	}
	out := make([]PayloadRef, 0, total)
	out = append(out, resRefs...)
	out = append(out, scopeRefs...)
	out = append(out, recRefs...)
	return out
}

func combineLogRefs(resRefs, scopeRefs, recRefs []PayloadRef, bodyRefCount int) []PayloadRef {
	total := len(resRefs) + len(scopeRefs) + len(recRefs)
	if total == 0 {
		return nil
	}
	switch {
	case len(resRefs) == total:
		return slices.Clip(resRefs)
	case len(scopeRefs) == total:
		return slices.Clip(scopeRefs)
	case len(recRefs) == total:
		return slices.Clip(recRefs)
	}
	bodyN := min(max(bodyRefCount, 0), len(recRefs))
	out := make([]PayloadRef, 0, total)
	out = append(out, recRefs[:bodyN]...)
	out = append(out, resRefs...)
	out = append(out, scopeRefs...)
	out = append(out, recRefs[bodyN:]...)
	return out
}

func runOffloadIndices(indices []int, conc int, runOne func(int)) {
	if len(indices) == 0 {
		return
	}
	if len(indices) == 1 || conc <= 1 {
		for _, i := range indices {
			runOne(i)
		}
		return
	}
	workers := min(conc, len(indices))
	jobs := make(chan int, len(indices))
	for _, i := range indices {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for i := range jobs {
				runOne(i)
			}
		}()
	}
	wg.Wait()
}

type envResPlan struct {
	preBad        *Violation
	postBad       *Violation
	offloadErr    error
	effRes        pcommon.Resource
	workRes       pcommon.Resource
	refs          []PayloadRef
	hasValidChild bool
	mutated       bool
	truncated     bool
}

type envScopePlan struct {
	resIdx        int
	preBad        *Violation
	postBad       *Violation
	offloadErr    error
	effScope      pcommon.InstrumentationScope
	workScope     pcommon.InstrumentationScope
	refs          []PayloadRef
	envRefs       []PayloadRef
	hasValidChild bool
	mutated       bool
	truncated     bool
}

func offloadAndValidateEnvelopes(
	ctx context.Context,
	signal string,
	res []envResPlan,
	scopes []envScopePlan,
	opts Options,
	envOff EnvelopePayloadOffloader,
) {
	conc := offloadConcurrency(envOff)

	var eligibleRes []int
	for rIdx := range res {
		rp := &res[rIdx]
		if rp.preBad != nil || !rp.hasValidChild {
			continue
		}
		if envOff.HasEligibleResource(rp.effRes) {
			rp.workRes = cloneResourceForOffload(rp.effRes)
			eligibleRes = append(eligibleRes, rIdx)
		}
	}
	runOffloadIndices(eligibleRes, conc, func(rIdx int) {
		rp := &res[rIdx]
		refs, mutated, err := envOff.OffloadResource(ctx, signal, rp.workRes)
		if err != nil {
			rp.offloadErr = err
			return
		}
		if mutated {
			rp.effRes = rp.workRes
			rp.refs = refs
			rp.mutated = true
		}
	})
	for rIdx := range res {
		rp := &res[rIdx]
		if rp.preBad != nil || !rp.hasValidChild || rp.offloadErr != nil {
			continue
		}
		rp.postBad = opts.Limits.checkMap(rp.effRes.Attributes(), "resource.attributes")
		if rp.postBad == nil && opts.Limits.truncateOversize() {
			rp.effRes, rp.truncated = truncateResource(rp.effRes, opts.Limits, rp.mutated)
		}
	}

	var eligibleScopes []int
	for sIdx := range scopes {
		sp := &scopes[sIdx]
		rp := &res[sp.resIdx]
		if rp.preBad != nil || rp.offloadErr != nil || rp.postBad != nil {
			continue
		}
		if sp.preBad != nil || !sp.hasValidChild {
			continue
		}
		if envOff.HasEligibleScope(sp.effScope) {
			sp.workScope = cloneScopeForOffload(sp.effScope)
			eligibleScopes = append(eligibleScopes, sIdx)
		}
	}
	runOffloadIndices(eligibleScopes, conc, func(sIdx int) {
		sp := &scopes[sIdx]
		refs, mutated, err := envOff.OffloadScope(ctx, signal, sp.workScope)
		if err != nil {
			sp.offloadErr = err
			return
		}
		if mutated {
			sp.effScope = sp.workScope
			sp.refs = refs
			sp.mutated = true
		}
	})
	for sIdx := range scopes {
		sp := &scopes[sIdx]
		rp := &res[sp.resIdx]
		if rp.preBad != nil || rp.offloadErr != nil || rp.postBad != nil {
			continue
		}
		if sp.preBad != nil || !sp.hasValidChild || sp.offloadErr != nil {
			continue
		}
		sp.postBad = opts.Limits.checkMap(sp.effScope.Attributes(), "instrumentation_scope.attributes")
		if sp.postBad == nil {
			if opts.Limits.truncateOversize() {
				sp.effScope, sp.truncated = truncateScope(sp.effScope, opts.Limits, sp.mutated)
			}
			sp.envRefs = combineSpanRefs(rp.refs, sp.refs, nil)
		}
	}
}

type envSpanChildPlan struct {
	preBad    *Violation
	attempted bool
	workSpan  ptrace.Span
	report    OffloadReport
	err       error
}

type envelopeSpanPlan struct {
	res      []envResPlan
	scopes   []envScopePlan
	children []envSpanChildPlan
}

func buildEnvelopeSpanPlan(ctx context.Context, td ptrace.Traces, opts Options, envOff EnvelopePayloadOffloader) envelopeSpanPlan {
	numRes := td.ResourceSpans().Len()
	numScopes := 0
	for rIdx := 0; rIdx < numRes; rIdx++ {
		numScopes += td.ResourceSpans().At(rIdx).ScopeSpans().Len()
	}
	plan := envelopeSpanPlan{
		res:      make([]envResPlan, numRes),
		scopes:   make([]envScopePlan, numScopes),
		children: make([]envSpanChildPlan, td.SpanCount()),
	}

	sGlobal := 0
	idx := 0
	for rIdx := 0; rIdx < numRes; rIdx++ {
		rs := td.ResourceSpans().At(rIdx)
		resource := rs.Resource()
		resPreBad := checkEnvelopeResourcePreOffload(opts, resource)
		plan.res[rIdx] = envResPlan{
			preBad: resPreBad,
			effRes: resource,
		}
		for sLocal := 0; sLocal < rs.ScopeSpans().Len(); sLocal++ {
			ss := rs.ScopeSpans().At(sLocal)
			scope := ss.Scope()
			var scopePreBad *Violation
			if resPreBad == nil {
				scopePreBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", false)
			}
			plan.scopes[sGlobal] = envScopePlan{
				resIdx:   rIdx,
				preBad:   scopePreBad,
				effScope: scope,
			}
			for cLocal := 0; cLocal < ss.Spans().Len(); cLocal++ {
				span := ss.Spans().At(cLocal)
				if bad := checkSpanWithEnvelope(span, resPreBad, scopePreBad, opts.Limits, false); bad != nil {
					plan.children[idx].preBad = bad
				} else {
					plan.res[rIdx].hasValidChild = true
					plan.scopes[sGlobal].hasValidChild = true
				}
				idx++
			}
			sGlobal++
		}
	}

	offloadAndValidateEnvelopes(ctx, schema.SignalSpans, plan.res, plan.scopes, opts, envOff)

	var eligibleIdx []int
	sGlobal = 0
	idx = 0
	for rIdx := 0; rIdx < numRes; rIdx++ {
		rs := td.ResourceSpans().At(rIdx)
		rp := &plan.res[rIdx]
		for sLocal := 0; sLocal < rs.ScopeSpans().Len(); sLocal++ {
			ss := rs.ScopeSpans().At(sLocal)
			sp := &plan.scopes[sGlobal]
			envClean := rp.preBad == nil && rp.offloadErr == nil && rp.postBad == nil &&
				sp.preBad == nil && sp.offloadErr == nil && sp.postBad == nil
			for cLocal := 0; cLocal < ss.Spans().Len(); cLocal++ {
				cp := &plan.children[idx]
				if envClean && cp.preBad == nil {
					span := ss.Spans().At(cLocal)
					if envOff.HasEligibleSpanRecord(span) {
						cp.attempted = true
						cp.workSpan = cloneSpanForOffload(span)
						eligibleIdx = append(eligibleIdx, idx)
					}
				}
				idx++
			}
			sGlobal++
		}
	}

	runOffloadIndices(eligibleIdx, offloadConcurrency(envOff), func(i int) {
		plan.children[i].report, plan.children[i].err = envOff.OffloadSpanRecordTracked(ctx, plan.children[i].workSpan)
	})
	return plan
}

func resolveEnvelopeSpanChild(
	idx int,
	span ptrace.Span,
	rp *envResPlan,
	sp *envScopePlan,
	cp *envSpanChildPlan,
	opts Options,
	rejects *[]Rejection,
) (ptrace.Span, []PayloadRef, bool, bool) {
	if cp.preBad != nil {
		*rejects = append(*rejects, Rejection{idx, cp.preBad.Reason, cp.preBad.FieldPath, cp.preBad.Limit, cp.preBad.Actual})
		return ptrace.Span{}, nil, false, false
	}
	if rp.offloadErr != nil {
		if opts.OnOffloadError != nil {
			opts.OnOffloadError(idx, rp.offloadErr)
		}
		return ptrace.Span{}, nil, false, false
	}
	if rp.postBad != nil {
		*rejects = append(*rejects, Rejection{idx, rp.postBad.Reason, rp.postBad.FieldPath, rp.postBad.Limit, rp.postBad.Actual})
		return ptrace.Span{}, nil, false, false
	}
	if sp.offloadErr != nil {
		if opts.OnOffloadError != nil {
			opts.OnOffloadError(idx, sp.offloadErr)
		}
		return ptrace.Span{}, nil, false, false
	}
	if sp.postBad != nil {
		*rejects = append(*rejects, Rejection{idx, sp.postBad.Reason, sp.postBad.FieldPath, sp.postBad.Limit, sp.postBad.Actual})
		return ptrace.Span{}, nil, false, false
	}
	if cp.attempted && cp.err != nil {
		if opts.OnOffloadError != nil {
			opts.OnOffloadError(idx, cp.err)
		}
		return ptrace.Span{}, nil, false, false
	}
	effSpan := span
	owned := false
	if cp.attempted && cp.report.Mutated {
		effSpan = cp.workSpan
		owned = true
	}
	if bad := checkSpanRecordMode(effSpan, opts.Limits, true); bad != nil {
		*rejects = append(*rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
		return ptrace.Span{}, nil, false, false
	}
	effSpan, spanTrunc := truncateSpan(effSpan, opts.Limits, owned)
	isTruncated := rp.truncated || sp.truncated || spanTrunc
	if len(cp.report.Refs) == 0 {
		return effSpan, sp.envRefs, isTruncated, true
	}
	return effSpan, combineSpanRefs(rp.refs, sp.refs, cp.report.Refs), isTruncated, true
}

// SpanRows converts a traces batch into rows, dropping records that violate
// the span contract or breach the FR8 structural limits and reporting them as
// rejections.
//
// Index in a rejection is the position of the span in a flattened walk of the
// batch, which is the same order the caller sees.
func SpanRows(td ptrace.Traces, opts Options) ([]Row, []Rejection) {
	// Step 0: redact before anything reads an attribute. Every later stage
	// (offload, limits, fingerprint, row) sees only td as returned here.
	td = opts.Redactor.Traces(td)
	received := opts.now()
	spanCount := td.SpanCount()
	rows := make([]Row, 0, spanCount)
	var rejects []Rejection

	if opts.PayloadOffloader == nil {
		idx := -1
		for _, rs := range td.ResourceSpans().All() {
			resource := rs.Resource()
			resBad := checkEnvelopeMap(opts, resource.Attributes(), "resource.attributes", true)
			var res encodedBag
			var resTrunc bool
			resEncoded := false
			ensureRes := func() {
				if !resEncoded {
					effRes, cut := truncateResource(resource, opts.Limits, false)
					resTrunc = cut
					res = encodeBagForContract(effRes.Attributes(), effRes.DroppedAttributesCount(), opts.Contract)
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
					resEncoded = true
				}
			}
			svc, svcTrunc := truncateResolvedString(sanitize(stringAttr(resource.Attributes(), serviceNameAttr)), opts.Limits)

			for _, ss := range rs.ScopeSpans().All() {
				scope := ss.Scope()
				var scopeBad *Violation
				if resBad == nil {
					scopeBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", true)
				}
				var sc encodedScope
				var scopeTrunc bool
				scopeEncoded := false
				ensureScope := func() {
					if !scopeEncoded {
						effScope, cut := truncateScope(scope, opts.Limits, false)
						scopeTrunc = cut
						sc = encodedScope{
							name:    sanitize(effScope.Name()),
							version: sanitize(effScope.Version()),
							bag:     encodeBagForContract(effScope.Attributes(), effScope.DroppedAttributesCount(), opts.Contract),
						}
						if opts.onEncodeScope != nil {
							opts.onEncodeScope()
						}
						scopeEncoded = true
					}
				}

				for _, span := range ss.Spans().All() {
					idx++
					if bad := checkSpanWithEnvelope(span, resBad, scopeBad, opts.Limits, true); bad != nil {
						rejects = append(rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
						continue
					}
					ensureRes()
					ensureScope()
					rowSpan, spanTrunc := truncateSpan(span, opts.Limits, false)
					if opts.onEncodeRecord != nil {
						opts.onEncodeRecord()
					}
					rows = append(rows, spanRow(rowSpan, rs.SchemaUrl(), ss.SchemaUrl(), res, sc, svc, received, nil, opts.Contract, resTrunc || scopeTrunc || svcTrunc || spanTrunc))
				}
			}
		}
		return rows, rejects
	}

	ctx, releaseCache := WithScopedBatchUploadCache(opts.context())
	defer releaseCache()

	if envOff, ok := opts.PayloadOffloader.(EnvelopePayloadOffloader); ok {
		plan := buildEnvelopeSpanPlan(ctx, td, opts, envOff)
		sGlobal := 0
		idx := 0
		for rIdx := 0; rIdx < td.ResourceSpans().Len(); rIdx++ {
			rs := td.ResourceSpans().At(rIdx)
			rawRes := rs.Resource()
			rp := &plan.res[rIdx]
			var svc string
			var svcTrunc bool
			var res encodedBag
			resEncoded := false
			ensureRes := func() {
				if !resEncoded {
					svc, svcTrunc = truncateResolvedString(sanitize(stringAttr(rawRes.Attributes(), serviceNameAttr)), opts.Limits)
					res = encodeBagForContract(rp.effRes.Attributes(), rp.effRes.DroppedAttributesCount(), opts.Contract)
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
					resEncoded = true
				}
			}

			for sLocal := 0; sLocal < rs.ScopeSpans().Len(); sLocal++ {
				ss := rs.ScopeSpans().At(sLocal)
				sp := &plan.scopes[sGlobal]
				var sc encodedScope
				scopeEncoded := false
				ensureScope := func() {
					if !scopeEncoded {
						sc = encodedScope{
							name:    sanitize(sp.effScope.Name()),
							version: sanitize(sp.effScope.Version()),
							bag:     encodeBagForContract(sp.effScope.Attributes(), sp.effScope.DroppedAttributesCount(), opts.Contract),
						}
						if opts.onEncodeScope != nil {
							opts.onEncodeScope()
						}
						scopeEncoded = true
					}
				}

				for cLocal := 0; cLocal < ss.Spans().Len(); cLocal++ {
					span := ss.Spans().At(cLocal)
					cp := &plan.children[idx]
					curIdx := idx
					idx++
					rowSpan, refs, isTruncated, ok := resolveEnvelopeSpanChild(curIdx, span, rp, sp, cp, opts, &rejects)
					if !ok {
						continue
					}
					ensureRes()
					ensureScope()
					if opts.onEncodeRecord != nil {
						opts.onEncodeRecord()
					}
					rows = append(rows, spanRow(rowSpan, rs.SchemaUrl(), ss.SchemaUrl(), res, sc, svc, received, refs, opts.Contract, isTruncated || svcTrunc))
				}
				sGlobal++
			}
		}
		return rows, rejects
	}

	var pre []preOffloadedSpan
	if spanCount > 1 {
		if conc := offloadConcurrency(opts.PayloadOffloader); conc > 1 {
			pre = preOffloadSpans(ctx, td, opts, conc)
		}
	}

	deps := newLegacyOffloadDeps(opts.PayloadOffloader)
	idx := -1
	for _, rs := range td.ResourceSpans().All() {
		resource := rs.Resource()
		var resPreBad *Violation
		if pre == nil {
			resPreBad = checkEnvelopeResourcePreOffload(opts, resource)
		}
		var res encodedBag
		var resTrunc bool
		resEncoded := false
		ensureRes := func() {
			if !resEncoded {
				effRes, cut := truncateResource(resource, opts.Limits, false)
				resTrunc = cut
				res = encodeBagForContract(effRes.Attributes(), effRes.DroppedAttributesCount(), opts.Contract)
				if opts.onEncodeResource != nil {
					opts.onEncodeResource()
				}
				resEncoded = true
			}
		}
		var resPostChecked bool
		var resPostBad *Violation
		svc, svcTrunc := truncateResolvedString(sanitize(stringAttr(resource.Attributes(), serviceNameAttr)), opts.Limits)

		for _, ss := range rs.ScopeSpans().All() {
			scope := ss.Scope()
			var scopePreBad *Violation
			if pre == nil && resPreBad == nil {
				scopePreBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", false)
			}
			var sc encodedScope
			var scopeTrunc bool
			scopeEncoded := false
			ensureScope := func() {
				if !scopeEncoded {
					effScope, cut := truncateScope(scope, opts.Limits, false)
					scopeTrunc = cut
					sc = encodedScope{
						name:    sanitize(effScope.Name()),
						version: sanitize(effScope.Version()),
						bag:     encodeBagForContract(effScope.Attributes(), effScope.DroppedAttributesCount(), opts.Contract),
					}
					if opts.onEncodeScope != nil {
						opts.onEncodeScope()
					}
					scopeEncoded = true
				}
			}
			envCache := legacyEnvCache{
				resource:       resource,
				scope:          scope,
				resPreBad:      resPreBad,
				scopePreBad:    scopePreBad,
				resPostChecked: &resPostChecked,
				resPostBad:     &resPostBad,
			}

			for _, span := range ss.Spans().All() {
				idx++
				prep := prepareSpan(ctx, idx, span, &envCache, opts, pre, deps, &rejects)
				if !prep.ok {
					continue
				}
				var rowRes encodedBag
				rowResTrunc := false
				if prep.resMutated {
					rowRes = encodeBagForContract(prep.workRes.Attributes(), prep.workRes.DroppedAttributesCount(), opts.Contract)
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
				} else {
					ensureRes()
					rowRes = res
					rowResTrunc = resTrunc
				}
				var rowScope encodedScope
				rowScopeTrunc := false
				if prep.scopeMutated {
					rowScope = encodedScope{
						name:    sanitize(prep.workScope.Name()),
						version: sanitize(prep.workScope.Version()),
						bag:     encodeBagForContract(prep.workScope.Attributes(), prep.workScope.DroppedAttributesCount(), opts.Contract),
					}
					if opts.onEncodeScope != nil {
						opts.onEncodeScope()
					}
				} else {
					ensureScope()
					rowScope = sc
					rowScopeTrunc = scopeTrunc
				}
				if opts.onEncodeRecord != nil {
					opts.onEncodeRecord()
				}
				rows = append(rows, spanRow(prep.span, rs.SchemaUrl(), ss.SchemaUrl(), rowRes, rowScope, svc, received, prep.refs, opts.Contract, prep.truncated || rowResTrunc || rowScopeTrunc || svcTrunc))
			}
		}
	}
	return rows, rejects
}

type legacyOffloadDeps struct {
	eligChecker      EligiblePayloadOffloader
	hasEligChecker   bool
	trackedOffloader TrackedPayloadOffloader
	isTracked        bool
}

func newLegacyOffloadDeps(p PayloadOffloader) legacyOffloadDeps {
	eligChecker, hasEligChecker := p.(EligiblePayloadOffloader)
	trackedOffloader, isTracked := p.(TrackedPayloadOffloader)
	return legacyOffloadDeps{
		eligChecker:      eligChecker,
		hasEligChecker:   hasEligChecker,
		trackedOffloader: trackedOffloader,
		isTracked:        isTracked,
	}
}

type legacyEnvCache struct {
	resource         pcommon.Resource
	scope            pcommon.InstrumentationScope
	resPreBad        *Violation
	scopePreBad      *Violation
	resPostChecked   *bool
	resPostBad       **Violation
	scopePostChecked bool
	scopePostBad     *Violation
}

func (c *legacyEnvCache) postVerdicts(l Limits) (*Violation, *Violation) {
	if !*c.resPostChecked {
		*c.resPostBad = l.checkMap(c.resource.Attributes(), "resource.attributes")
		*c.resPostChecked = true
	}
	if *c.resPostBad != nil {
		return *c.resPostBad, nil
	}
	if !c.scopePostChecked {
		c.scopePostBad = l.checkMap(c.scope.Attributes(), "instrumentation_scope.attributes")
		c.scopePostChecked = true
	}
	return nil, c.scopePostBad
}

type preOffloadedSpan struct {
	attempted bool
	preBad    *Violation
	workSpan  ptrace.Span
	workRes   pcommon.Resource
	workScope pcommon.InstrumentationScope
	report    OffloadReport
	err       error
}

type spanPrepared struct {
	span         ptrace.Span
	workRes      pcommon.Resource
	workScope    pcommon.InstrumentationScope
	refs         []PayloadRef
	resMutated   bool
	scopeMutated bool
	truncated    bool
	ok           bool
}

func prepareSpan(
	ctx context.Context,
	idx int,
	span ptrace.Span,
	env *legacyEnvCache,
	opts Options,
	pre []preOffloadedSpan,
	deps legacyOffloadDeps,
	rejects *[]Rejection,
) spanPrepared {
	var (
		attempted  bool
		preBad     *Violation
		workSpan   ptrace.Span
		workRes    pcommon.Resource
		workScope  pcommon.InstrumentationScope
		report     OffloadReport
		offloadErr error
	)
	if pre != nil {
		p := pre[idx]
		attempted, preBad, workSpan, workRes, workScope, report, offloadErr = p.attempted, p.preBad, p.workSpan, p.workRes, p.workScope, p.report, p.err
	} else {
		preBad = checkSpanWithEnvelope(span, env.resPreBad, env.scopePreBad, opts.Limits, false)
		if preBad == nil && (!deps.hasEligChecker || deps.eligChecker.HasEligibleSpan(span, env.resource, env.scope)) {
			attempted = true
			workSpan = cloneSpanForOffload(span)
			workRes = cloneResourceForOffload(env.resource)
			workScope = cloneScopeForOffload(env.scope)
			if deps.isTracked {
				report, offloadErr = deps.trackedOffloader.OffloadSpanTracked(ctx, workSpan, workRes, workScope)
			} else {
				var r []PayloadRef
				r, offloadErr = opts.PayloadOffloader.OffloadSpan(ctx, workSpan, workRes, workScope)
				report = OffloadReport{Refs: r, Mutated: true, ResourceMutated: true, ScopeMutated: true}
			}
		}
	}
	if preBad != nil {
		*rejects = append(*rejects, Rejection{idx, preBad.Reason, preBad.FieldPath, preBad.Limit, preBad.Actual})
		return spanPrepared{}
	}
	if !attempted {
		resBad, scopeBad := env.postVerdicts(opts.Limits)
		if bad := checkSpanWithEnvelope(span, resBad, scopeBad, opts.Limits, true); bad != nil {
			*rejects = append(*rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
			return spanPrepared{}
		}
		effSpan, spanTrunc := truncateSpan(span, opts.Limits, false)
		return spanPrepared{span: effSpan, truncated: spanTrunc, ok: true}
	}
	if offloadErr != nil {
		if opts.OnOffloadError != nil {
			opts.OnOffloadError(idx, offloadErr)
		}
		return spanPrepared{}
	}
	if !report.Mutated {
		resBad, scopeBad := env.postVerdicts(opts.Limits)
		if bad := checkSpanWithEnvelope(span, resBad, scopeBad, opts.Limits, true); bad != nil {
			*rejects = append(*rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
			return spanPrepared{}
		}
		effSpan, spanTrunc := truncateSpan(span, opts.Limits, false)
		return spanPrepared{span: effSpan, refs: report.Refs, truncated: spanTrunc, ok: true}
	}
	if bad := checkSpan(workSpan, workRes, workScope, opts.Limits); bad != nil {
		*rejects = append(*rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
		return spanPrepared{}
	}
	workSpan, spanTrunc := truncateSpan(workSpan, opts.Limits, true)
	var resTrunc, scopeTrunc bool
	if report.ResourceMutated {
		workRes, resTrunc = truncateResource(workRes, opts.Limits, true)
	}
	if report.ScopeMutated {
		workScope, scopeTrunc = truncateScope(workScope, opts.Limits, true)
	}
	return spanPrepared{
		span:         workSpan,
		workRes:      workRes,
		workScope:    workScope,
		refs:         report.Refs,
		resMutated:   report.ResourceMutated,
		scopeMutated: report.ScopeMutated,
		truncated:    spanTrunc || resTrunc || scopeTrunc,
		ok:           true,
	}
}

func preOffloadSpans(ctx context.Context, td ptrace.Traces, opts Options, conc int) []preOffloadedSpan {
	out := make([]preOffloadedSpan, td.SpanCount())
	validIdx := make([]int, 0, len(out))
	deps := newLegacyOffloadDeps(opts.PayloadOffloader)
	idx := -1
	for _, rs := range td.ResourceSpans().All() {
		resource := rs.Resource()
		resPreBad := checkEnvelopeResourcePreOffload(opts, resource)
		for _, ss := range rs.ScopeSpans().All() {
			scope := ss.Scope()
			var scopePreBad *Violation
			if resPreBad == nil {
				scopePreBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", false)
			}
			for _, span := range ss.Spans().All() {
				idx++
				if bad := checkSpanWithEnvelope(span, resPreBad, scopePreBad, opts.Limits, false); bad != nil {
					out[idx].preBad = bad
					continue
				}
				if deps.hasEligChecker && !deps.eligChecker.HasEligibleSpan(span, resource, scope) {
					continue
				}
				out[idx].attempted = true
				out[idx].workSpan = cloneSpanForOffload(span)
				out[idx].workRes = cloneResourceForOffload(resource)
				out[idx].workScope = cloneScopeForOffload(scope)
				validIdx = append(validIdx, idx)
			}
		}
	}
	runOffloadIndices(validIdx, conc, func(i int) {
		if deps.isTracked {
			out[i].report, out[i].err = deps.trackedOffloader.OffloadSpanTracked(ctx, out[i].workSpan, out[i].workRes, out[i].workScope)
			return
		}
		var refs []PayloadRef
		refs, out[i].err = opts.PayloadOffloader.OffloadSpan(ctx, out[i].workSpan, out[i].workRes, out[i].workScope)
		out[i].report = OffloadReport{Refs: refs, Mutated: true, ResourceMutated: true, ScopeMutated: true}
	})
	return out
}

func checkSpan(span ptrace.Span, resource pcommon.Resource, scope pcommon.InstrumentationScope, l Limits) *Violation {
	if bad := validateSpan(span); bad != nil {
		return bad
	}
	if bad := l.checkMap(resource.Attributes(), "resource.attributes"); bad != nil {
		return bad
	}
	if bad := l.checkMap(scope.Attributes(), "instrumentation_scope.attributes"); bad != nil {
		return bad
	}
	return checkSpanRecordMode(span, l, true)
}

func checkSpanWithEnvelope(span ptrace.Span, resBad, scopeBad *Violation, l Limits, checkValueBytes bool) *Violation {
	if bad := validateSpan(span); bad != nil {
		return bad
	}
	if resBad != nil {
		return resBad
	}
	if scopeBad != nil {
		return scopeBad
	}
	return checkSpanRecordMode(span, l, checkValueBytes)
}

func checkSpanRecordMode(span ptrace.Span, l Limits, checkValueBytes bool) *Violation {
	if bad := l.checkMapMode(span.Attributes(), "attributes", checkValueBytes); bad != nil {
		return bad
	}
	if n := span.Events().Len(); n > l.MaxEventCount {
		return &Violation{ReasonEventCount, "events", l.MaxEventCount, n}
	}
	if n := span.Links().Len(); n > l.MaxLinkCount {
		return &Violation{ReasonLinkCount, "links", l.MaxLinkCount, n}
	}
	for _, e := range span.Events().All() {
		// Checked here rather than in validateSpan so the walk stays
		// bounded by the event count limit above.
		if overflowsInt64(e.Timestamp()) {
			return &Violation{Reason: ReasonTimestampOverflow, FieldPath: "events.time_unix_nano"}
		}
		if bad := l.checkMapMode(e.Attributes(), "events.attributes", checkValueBytes); bad != nil {
			return bad
		}
	}
	for _, lk := range span.Links().All() {
		if bad := l.checkMapMode(lk.Attributes(), "links.attributes", checkValueBytes); bad != nil {
			return bad
		}
	}
	// Top-level span and event strings are never offloaded, so enforce
	// MaxValueBytes in both pre-offload and post-offload checks after
	// structural checks to avoid uploading payloads while preserving
	// structural rejection reasons.
	if bad := l.checkStringBytes(span.Name(), "name"); bad != nil {
		return bad
	}
	if bad := l.checkStringBytes(span.Status().Message(), "status.message"); bad != nil {
		return bad
	}
	for _, e := range span.Events().All() {
		if bad := l.checkStringBytes(e.Name(), "events.name"); bad != nil {
			return bad
		}
	}
	return nil
}

// validateSpan enforces the NOT NULL and INT64 columns of the span contract
// before any row is built. A span that fails has no valid row: writing it
// anyway would either fail the whole append or store a value the column does
// not mean, such as an all-zero trace ID or a start time of the Unix epoch.
func validateSpan(span ptrace.Span) *Violation {
	switch {
	case span.TraceID().IsEmpty():
		return &Violation{Reason: ReasonInvalidID, FieldPath: "trace_id"}
	case span.SpanID().IsEmpty():
		return &Violation{Reason: ReasonInvalidID, FieldPath: "span_id"}
	case span.StartTimestamp() == 0:
		return &Violation{Reason: ReasonMissingTimestamp, FieldPath: "start_time"}
	case span.EndTimestamp() == 0:
		return &Violation{Reason: ReasonMissingTimestamp, FieldPath: "end_time"}
	case overflowsInt64(span.StartTimestamp()):
		return &Violation{Reason: ReasonTimestampOverflow, FieldPath: "start_time_unix_nano"}
	case overflowsInt64(span.EndTimestamp()):
		return &Violation{Reason: ReasonTimestampOverflow, FieldPath: "end_time_unix_nano"}
	}
	return nil
}

// overflowsInt64 reports whether raw OTLP nanos, an unsigned fixed64, are too
// large for an INT64 *_unix_nano column.
func overflowsInt64(t pcommon.Timestamp) bool {
	return uint64(t) > math.MaxInt64
}

// encodedBag is an attribute bag encoded once and reused by every row that
// shares it, as all spans under one resource or scope do.
type encodedBag struct {
	attributes string
	dropped    int64
}

func encodeBag(m pcommon.Map, dropped uint32) encodedBag {
	return encodedBag{attributes: otlpjson.EncodePlainMap(m), dropped: int64(dropped)}
}

func encodeBagForContract(m pcommon.Map, dropped uint32, _ schema.Contract) encodedBag {
	return encodeBag(m, dropped)
}

// row renders the attributes and dropped_attributes_count fields that every
// attribute-carrying STRUCT has. Each call returns a new map, so rows that
// share a bag never share a mutable value.
func (b encodedBag) row() Row {
	return Row{
		"attributes":               b.attributes,
		"dropped_attributes_count": b.dropped,
	}
}

func (b encodedBag) rowForContract(_ schema.Contract) Row {
	return b.row()
}

// encodedScope is an instrumentation scope encoded once per scope.
type encodedScope struct {
	name, version string
	bag           encodedBag
}

func (s encodedScope) row() Row {
	r := s.bag.row()
	putStrIfSet(r, "name", s.name)
	putStrIfSet(r, "version", s.version)
	return r
}

func (s encodedScope) rowForContract(_ schema.Contract) Row {
	return s.row()
}

func spanRow(
	span ptrace.Span,
	resSchemaURL, scopeSchemaURL string,
	res encodedBag,
	scope encodedScope,
	svc string,
	received time.Time,
	refs []PayloadRef,
	_ schema.Contract,
	isTruncated bool,
) Row {
	// validateSpan has already guaranteed both timestamps are set and fit
	// INT64, so these conversions are exact.
	start := span.StartTimestamp()
	end := span.EndTimestamp()
	attrs := otlpjson.EncodePlainMap(span.Attributes())

	r := Row{
		"start_time":             micros(start),
		"start_time_unix_nano":   int64(start),
		"end_time":               micros(end),
		"end_time_unix_nano":     int64(end),
		"receive_time":           received.UnixMicro(),
		"receive_time_unix_nano": received.UnixNano(),
		// Clock skew between hosts can put end before start. A negative
		// duration means nothing, so it clamps to zero; the raw times stay
		// as sent.
		"duration_nano": max(0, int64(end)-int64(start)),

		"trace_id": traceIDString(span.TraceID()),
		"span_id":  spanIDString(span.SpanID()),
		"flags":    int64(span.Flags()),

		"name":                     sanitize(span.Name()),
		"kind":                     int64(span.Kind()),
		"status":                   statusRow(span.Status()),
		"attributes":               attrs,
		"dropped_attributes_count": int64(span.DroppedAttributesCount()),

		"resource":              res.row(),
		"instrumentation_scope": scope.row(),

		"dropped_events_count": int64(span.DroppedEventsCount()),
		"dropped_links_count":  int64(span.DroppedLinksCount()),
	}

	// Absent optional values are omitted so the column stays NULL. An empty
	// parent_span_id means "no parent", which is not the same as an empty
	// string.
	putStrIfSet(r, "parent_span_id", spanIDString(span.ParentSpanID()))
	putStrIfSet(r, "trace_state", sanitize(span.TraceState().AsRaw()))
	putStrIfSet(r, "kind_name", spanKindName(span.Kind()))
	putStrIfSet(r, "service_name", svc)
	putStrIfSet(r, "resource_schema_url", sanitize(resSchemaURL))
	putStrIfSet(r, "scope_schema_url", sanitize(scopeSchemaURL))

	if n := span.Events().Len(); n > 0 {
		events := make([]Row, 0, n)
		for _, e := range span.Events().All() {
			ev := encodeBag(e.Attributes(), e.DroppedAttributesCount()).row()
			ev["name"] = sanitize(e.Name())
			ev["time_unix_nano"] = int64(e.Timestamp())
			// OTLP lets an event omit its time. The raw column keeps the zero
			// as sent, but the TIMESTAMP stays NULL rather than claiming the
			// Unix epoch.
			if e.Timestamp() != 0 {
				ev["time"] = micros(e.Timestamp())
			}
			events = append(events, ev)
		}
		r["events"] = events
	}

	if n := span.Links().Len(); n > 0 {
		links := make([]Row, 0, n)
		for _, lk := range span.Links().All() {
			link := encodeBag(lk.Attributes(), lk.DroppedAttributesCount()).row()
			link["flags"] = int64(lk.Flags())
			putStrIfSet(link, "trace_id", traceIDString(lk.TraceID()))
			putStrIfSet(link, "span_id", spanIDString(lk.SpanID()))
			putStrIfSet(link, "trace_state", sanitize(lk.TraceState().AsRaw()))
			links = append(links, link)
		}
		r["links"] = links
	}

	if refRows := ObjectRefsToRows(refs); len(refRows) > 0 {
		r["object_refs"] = refRows
	}
	if isTruncated {
		r["is_truncated"] = true
	}
	return r
}

// statusRow builds the status STRUCT. It is always present, because an unset
// status is still a status: code 0, STATUS_CODE_UNSET.
func statusRow(s ptrace.Status) Row {
	r := Row{"code": int64(s.Code())}
	putStrIfSet(r, "code_name", statusCodeName(s.Code()))
	putStrIfSet(r, "message", sanitize(s.Message()))
	return r
}

// spanKindName returns the OTLP protobuf enum name for k. A value outside the
// enum yields "", which leaves kind_name NULL while kind keeps the number the
// producer sent.
func spanKindName(k ptrace.SpanKind) string {
	switch k {
	case ptrace.SpanKindUnspecified:
		return "SPAN_KIND_UNSPECIFIED"
	case ptrace.SpanKindInternal:
		return "SPAN_KIND_INTERNAL"
	case ptrace.SpanKindServer:
		return "SPAN_KIND_SERVER"
	case ptrace.SpanKindClient:
		return "SPAN_KIND_CLIENT"
	case ptrace.SpanKindProducer:
		return "SPAN_KIND_PRODUCER"
	case ptrace.SpanKindConsumer:
		return "SPAN_KIND_CONSUMER"
	}
	return ""
}

// statusCodeName returns the OTLP protobuf enum name for c, or "" for a value
// outside the enum, as spanKindName does.
func statusCodeName(c ptrace.StatusCode) string {
	switch c {
	case ptrace.StatusCodeUnset:
		return "STATUS_CODE_UNSET"
	case ptrace.StatusCodeOk:
		return "STATUS_CODE_OK"
	case ptrace.StatusCodeError:
		return "STATUS_CODE_ERROR"
	}
	return ""
}

// sanitize replaces invalid UTF-8 in a free-text field with U+FFFD. BigQuery
// STRING columns must hold valid UTF-8, and one malformed byte sequence would
// otherwise fail the row.
func sanitize(s string) string {
	return strings.ToValidUTF8(s, "\uFFFD")
}

type envLogChildPlan struct {
	preBad    *Violation
	attempted bool
	workLR    plog.LogRecord
	report    OffloadReport
	err       error
}

type envelopeLogPlan struct {
	res      []envResPlan
	scopes   []envScopePlan
	children []envLogChildPlan
}

func buildEnvelopeLogPlan(ctx context.Context, ld plog.Logs, opts Options, envOff EnvelopePayloadOffloader) envelopeLogPlan {
	numRes := ld.ResourceLogs().Len()
	numScopes := 0
	for rIdx := 0; rIdx < numRes; rIdx++ {
		numScopes += ld.ResourceLogs().At(rIdx).ScopeLogs().Len()
	}
	plan := envelopeLogPlan{
		res:      make([]envResPlan, numRes),
		scopes:   make([]envScopePlan, numScopes),
		children: make([]envLogChildPlan, ld.LogRecordCount()),
	}

	sGlobal := 0
	idx := 0
	for rIdx := 0; rIdx < numRes; rIdx++ {
		rl := ld.ResourceLogs().At(rIdx)
		resource := rl.Resource()
		resPreBad := checkEnvelopeResourcePreOffload(opts, resource)
		plan.res[rIdx] = envResPlan{
			preBad: resPreBad,
			effRes: resource,
		}
		for sLocal := 0; sLocal < rl.ScopeLogs().Len(); sLocal++ {
			sl := rl.ScopeLogs().At(sLocal)
			scope := sl.Scope()
			var scopePreBad *Violation
			if resPreBad == nil {
				scopePreBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", false)
			}
			plan.scopes[sGlobal] = envScopePlan{
				resIdx:   rIdx,
				preBad:   scopePreBad,
				effScope: scope,
			}
			for cLocal := 0; cLocal < sl.LogRecords().Len(); cLocal++ {
				lr := sl.LogRecords().At(cLocal)
				bad := checkLogWithEnvelope(lr, resPreBad, scopePreBad, opts.Limits, false)
				if bad == nil {
					bad = checkDerivedLogColumns(lr, opts, opts.Limits)
				}
				if bad != nil {
					plan.children[idx].preBad = bad
				} else {
					plan.res[rIdx].hasValidChild = true
					plan.scopes[sGlobal].hasValidChild = true
				}
				idx++
			}
			sGlobal++
		}
	}

	offloadAndValidateEnvelopes(ctx, schema.SignalLogs, plan.res, plan.scopes, opts, envOff)

	var eligibleIdx []int
	sGlobal = 0
	idx = 0
	for rIdx := 0; rIdx < numRes; rIdx++ {
		rl := ld.ResourceLogs().At(rIdx)
		rp := &plan.res[rIdx]
		for sLocal := 0; sLocal < rl.ScopeLogs().Len(); sLocal++ {
			sl := rl.ScopeLogs().At(sLocal)
			sp := &plan.scopes[sGlobal]
			envClean := rp.preBad == nil && rp.offloadErr == nil && rp.postBad == nil &&
				sp.preBad == nil && sp.offloadErr == nil && sp.postBad == nil
			for cLocal := 0; cLocal < sl.LogRecords().Len(); cLocal++ {
				cp := &plan.children[idx]
				if envClean && cp.preBad == nil {
					lr := sl.LogRecords().At(cLocal)
					if envOff.HasEligibleLogRecord(lr) {
						cp.attempted = true
						cp.workLR = cloneLogRecordForOffload(lr)
						eligibleIdx = append(eligibleIdx, idx)
					}
				}
				idx++
			}
			sGlobal++
		}
	}

	runOffloadIndices(eligibleIdx, offloadConcurrency(envOff), func(i int) {
		plan.children[i].report, plan.children[i].err = envOff.OffloadLogRecordTracked(ctx, plan.children[i].workLR)
	})
	return plan
}

func resolveEnvelopeLogChild(
	idx int,
	lr plog.LogRecord,
	rp *envResPlan,
	sp *envScopePlan,
	cp *envLogChildPlan,
	opts Options,
	rejects *[]Rejection,
) (plog.LogRecord, []PayloadRef, bool, bool) {
	if cp.preBad != nil {
		*rejects = append(*rejects, Rejection{idx, cp.preBad.Reason, cp.preBad.FieldPath, cp.preBad.Limit, cp.preBad.Actual})
		return plog.LogRecord{}, nil, false, false
	}
	if rp.offloadErr != nil {
		if opts.OnOffloadError != nil {
			opts.OnOffloadError(idx, rp.offloadErr)
		}
		return plog.LogRecord{}, nil, false, false
	}
	if rp.postBad != nil {
		*rejects = append(*rejects, Rejection{idx, rp.postBad.Reason, rp.postBad.FieldPath, rp.postBad.Limit, rp.postBad.Actual})
		return plog.LogRecord{}, nil, false, false
	}
	if sp.offloadErr != nil {
		if opts.OnOffloadError != nil {
			opts.OnOffloadError(idx, sp.offloadErr)
		}
		return plog.LogRecord{}, nil, false, false
	}
	if sp.postBad != nil {
		*rejects = append(*rejects, Rejection{idx, sp.postBad.Reason, sp.postBad.FieldPath, sp.postBad.Limit, sp.postBad.Actual})
		return plog.LogRecord{}, nil, false, false
	}
	if cp.attempted && cp.err != nil {
		if opts.OnOffloadError != nil {
			opts.OnOffloadError(idx, cp.err)
		}
		return plog.LogRecord{}, nil, false, false
	}
	effLR := lr
	owned := false
	if cp.attempted && cp.report.Mutated {
		effLR = cp.workLR
		owned = true
	}
	if bad := checkLogRecordMode(effLR, opts.Limits, true); bad != nil {
		*rejects = append(*rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
		return plog.LogRecord{}, nil, false, false
	}
	effLR, lrTrunc := truncateLogRecord(effLR, opts.Limits, owned)
	truncated := rp.truncated || sp.truncated || lrTrunc
	if len(cp.report.Refs) == 0 {
		return effLR, sp.envRefs, truncated, true
	}
	return effLR, combineLogRefs(rp.refs, sp.refs, cp.report.Refs, cp.report.BodyRefCount), truncated, true
}

// LogRows converts a logs batch into rows, dropping records that violate the
// log contract or breach the FR8 structural limits and reporting them as
// rejections.
//
// Index in a rejection is the position of the record in a flattened walk of
// the batch, which is the same order the caller sees. Fingerprints are
// assigned in the same walk, so a retry of the batch reproduces them.
func LogRows(ld plog.Logs, opts Options) ([]Row, []Rejection) {
	// Step 0: redact before anything reads an attribute or body. The
	// fingerprint and insert_id below are therefore taken from the redacted
	// record, never from the cleartext one.
	ld = opts.Redactor.Logs(ld)
	received := opts.now()
	logCount := ld.LogRecordCount()
	rows := make([]Row, 0, logCount)
	var rejects []Rejection

	v1Fingerprints := fingerprinterV1{}
	var v1Hash hash.Hash

	if opts.PayloadOffloader == nil {
		idx := -1
		for _, rl := range ld.ResourceLogs().All() {
			resource := rl.Resource()
			resBad := checkEnvelopeMap(opts, resource.Attributes(), "resource.attributes", true)
			var res encodedBag
			var resTrunc bool
			resEncoded := false
			ensureRes := func() {
				if !resEncoded {
					effRes, cut := truncateResource(resource, opts.Limits, false)
					resTrunc = cut
					res = encodeBagForContract(effRes.Attributes(), effRes.DroppedAttributesCount(), opts.Contract)
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
					resEncoded = true
				}
			}
			svc := sanitize(stringAttr(resource.Attributes(), serviceNameAttr))

			for _, sl := range rl.ScopeLogs().All() {
				scope := sl.Scope()
				var scopeBad *Violation
				if resBad == nil {
					scopeBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", true)
				}
				var sc encodedScope
				var scopeTrunc bool
				scopeEncoded := false
				origin := logOrigin{
					resSchemaURL:   rl.SchemaUrl(),
					scopeSchemaURL: sl.SchemaUrl(),
					svc:            svc,
					rawRes:         resource,
					rawScope:       scope,
				}
				ensureScope := func() {
					ensureRes()
					if !scopeEncoded {
						effScope, cut := truncateScope(scope, opts.Limits, false)
						scopeTrunc = cut
						sc = encodedScope{
							name:    sanitize(effScope.Name()),
							version: sanitize(effScope.Version()),
							bag:     encodeBagForContract(effScope.Attributes(), effScope.DroppedAttributesCount(), opts.Contract),
						}
						if opts.onEncodeScope != nil {
							opts.onEncodeScope()
						}
						scopeEncoded = true
					}
				}

				for _, lr := range sl.LogRecords().All() {
					idx++
					if bad := checkLogWithEnvelope(lr, resBad, scopeBad, opts.Limits, true); bad != nil {
						rejects = append(rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
						continue
					}
					ensureScope()
					effLR, lrTrunc := truncateLogRecord(lr, opts.Limits, false)
					if opts.onEncodeRecord != nil {
						opts.onEncodeRecord()
					}
					rows = append(rows, logRowV1(lr, effLR, res, sc, nil, &origin, v1Fingerprints, &v1Hash, received, opts, resTrunc || scopeTrunc || lrTrunc))
				}
			}
		}
		return rows, rejects
	}

	ctx, releaseCache := WithScopedBatchUploadCache(opts.context())
	defer releaseCache()

	if envOff, ok := opts.PayloadOffloader.(EnvelopePayloadOffloader); ok {
		plan := buildEnvelopeLogPlan(ctx, ld, opts, envOff)
		sGlobal := 0
		idx := 0
		for rIdx := 0; rIdx < ld.ResourceLogs().Len(); rIdx++ {
			rl := ld.ResourceLogs().At(rIdx)
			rawRes := rl.Resource()
			rp := &plan.res[rIdx]
			var svc string
			var res encodedBag
			resEncoded := false
			ensureRes := func() {
				if !resEncoded {
					svc = sanitize(stringAttr(rawRes.Attributes(), serviceNameAttr))
					res = encodeBagForContract(rp.effRes.Attributes(), rp.effRes.DroppedAttributesCount(), opts.Contract)
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
					resEncoded = true
				}
			}

			for sLocal := 0; sLocal < rl.ScopeLogs().Len(); sLocal++ {
				sl := rl.ScopeLogs().At(sLocal)
				rawScope := sl.Scope()
				sp := &plan.scopes[sGlobal]
				var sc encodedScope
				scopeEncoded := false
				origin := logOrigin{
					resSchemaURL:   rl.SchemaUrl(),
					scopeSchemaURL: sl.SchemaUrl(),
					rawRes:         rawRes,
					rawScope:       rawScope,
				}
				ensureScope := func() {
					ensureRes()
					if !scopeEncoded {
						sc = encodedScope{
							name:    sanitize(sp.effScope.Name()),
							version: sanitize(sp.effScope.Version()),
							bag:     encodeBagForContract(sp.effScope.Attributes(), sp.effScope.DroppedAttributesCount(), opts.Contract),
						}
						if opts.onEncodeScope != nil {
							opts.onEncodeScope()
						}
						origin.svc = svc
						scopeEncoded = true
					}
				}

				for cLocal := 0; cLocal < sl.LogRecords().Len(); cLocal++ {
					lr := sl.LogRecords().At(cLocal)
					cp := &plan.children[idx]
					curIdx := idx
					idx++
					rowLR, refs, truncated, ok := resolveEnvelopeLogChild(curIdx, lr, rp, sp, cp, opts, &rejects)
					if !ok {
						continue
					}
					ensureScope()
					if opts.onEncodeRecord != nil {
						opts.onEncodeRecord()
					}
					rows = append(rows, logRowV1(lr, rowLR, res, sc, refs, &origin, v1Fingerprints, &v1Hash, received, opts, truncated))
				}
				sGlobal++
			}
		}
		return rows, rejects
	}

	var pre []preOffloadedLog
	if logCount > 1 {
		if conc := offloadConcurrency(opts.PayloadOffloader); conc > 1 {
			pre = preOffloadLogs(ctx, ld, opts, conc)
		}
	}

	deps := newLegacyOffloadDeps(opts.PayloadOffloader)
	idx := -1
	for _, rl := range ld.ResourceLogs().All() {
		resource := rl.Resource()
		var resPreBad *Violation
		if pre == nil {
			resPreBad = checkEnvelopeResourcePreOffload(opts, resource)
		}
		var res encodedBag
		var resTrunc bool
		resEncoded := false
		ensureRes := func() {
			if !resEncoded {
				effRes, cut := truncateResource(resource, opts.Limits, false)
				resTrunc = cut
				res = encodeBagForContract(effRes.Attributes(), effRes.DroppedAttributesCount(), opts.Contract)
				if opts.onEncodeResource != nil {
					opts.onEncodeResource()
				}
				resEncoded = true
			}
		}
		var resPostChecked bool
		var resPostBad *Violation
		svc := sanitize(stringAttr(resource.Attributes(), serviceNameAttr))

		for _, sl := range rl.ScopeLogs().All() {
			scope := sl.Scope()
			var scopePreBad *Violation
			if pre == nil && resPreBad == nil {
				scopePreBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", false)
			}
			var sc encodedScope
			var scopeTrunc bool
			scopeEncoded := false
			origin := logOrigin{
				resSchemaURL:   rl.SchemaUrl(),
				scopeSchemaURL: sl.SchemaUrl(),
				svc:            svc,
				rawRes:         resource,
				rawScope:       scope,
			}
			ensureScope := func() {
				if !scopeEncoded {
					effScope, cut := truncateScope(scope, opts.Limits, false)
					scopeTrunc = cut
					sc = encodedScope{
						name:    sanitize(effScope.Name()),
						version: sanitize(effScope.Version()),
						bag:     encodeBagForContract(effScope.Attributes(), effScope.DroppedAttributesCount(), opts.Contract),
					}
					if opts.onEncodeScope != nil {
						opts.onEncodeScope()
					}
					scopeEncoded = true
				}
			}
			envCache := legacyEnvCache{
				resource:       resource,
				scope:          scope,
				resPreBad:      resPreBad,
				scopePreBad:    scopePreBad,
				resPostChecked: &resPostChecked,
				resPostBad:     &resPostBad,
			}

			for _, lr := range sl.LogRecords().All() {
				idx++
				prep := prepareLog(ctx, idx, lr, &envCache, opts, pre, deps, &rejects)
				if !prep.ok {
					continue
				}
				var rowRes encodedBag
				rowResTrunc := false
				if prep.resMutated {
					rowRes = encodeBagForContract(prep.workRes.Attributes(), prep.workRes.DroppedAttributesCount(), opts.Contract)
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
				} else {
					ensureRes()
					rowRes = res
					rowResTrunc = resTrunc
				}
				var rowScope encodedScope
				rowScopeTrunc := false
				if prep.scopeMutated {
					rowScope = encodedScope{
						name:    sanitize(prep.workScope.Name()),
						version: sanitize(prep.workScope.Version()),
						bag:     encodeBagForContract(prep.workScope.Attributes(), prep.workScope.DroppedAttributesCount(), opts.Contract),
					}
					if opts.onEncodeScope != nil {
						opts.onEncodeScope()
					}
				} else {
					ensureScope()
					rowScope = sc
					rowScopeTrunc = scopeTrunc
				}
				if opts.onEncodeRecord != nil {
					opts.onEncodeRecord()
				}
				// Only kept records consume an intra_batch_ordinal. A rejected
				// record is rejected again on every retry, so the ordinals of
				// the others still repeat.
				rows = append(rows, logRowV1(lr, prep.lr, rowRes, rowScope, prep.refs, &origin, v1Fingerprints, &v1Hash, received, opts, prep.truncated || rowResTrunc || rowScopeTrunc))
			}
		}
	}
	return rows, rejects
}

type preOffloadedLog struct {
	attempted bool
	preBad    *Violation
	workLR    plog.LogRecord
	workRes   pcommon.Resource
	workScope pcommon.InstrumentationScope
	report    OffloadReport
	err       error
}

type logPrepared struct {
	lr           plog.LogRecord
	workRes      pcommon.Resource
	workScope    pcommon.InstrumentationScope
	refs         []PayloadRef
	resMutated   bool
	scopeMutated bool
	truncated    bool
	ok           bool
}

func prepareLog(
	ctx context.Context,
	idx int,
	lr plog.LogRecord,
	env *legacyEnvCache,
	opts Options,
	pre []preOffloadedLog,
	deps legacyOffloadDeps,
	rejects *[]Rejection,
) logPrepared {
	var (
		attempted  bool
		preBad     *Violation
		workLR     plog.LogRecord
		workRes    pcommon.Resource
		workScope  pcommon.InstrumentationScope
		report     OffloadReport
		offloadErr error
	)
	if pre != nil {
		p := pre[idx]
		attempted, preBad, workLR, workRes, workScope, report, offloadErr = p.attempted, p.preBad, p.workLR, p.workRes, p.workScope, p.report, p.err
	} else {
		preBad = checkLogWithEnvelope(lr, env.resPreBad, env.scopePreBad, opts.Limits, false)
		if preBad == nil {
			preBad = checkDerivedLogColumns(lr, opts, opts.Limits)
		}
		if preBad == nil && (!deps.hasEligChecker || deps.eligChecker.HasEligibleLog(lr, env.resource, env.scope)) {
			attempted = true
			workLR = cloneLogRecordForOffload(lr)
			workRes = cloneResourceForOffload(env.resource)
			workScope = cloneScopeForOffload(env.scope)
			if deps.isTracked {
				report, offloadErr = deps.trackedOffloader.OffloadLogTracked(ctx, workLR, workRes, workScope)
			} else {
				var r []PayloadRef
				r, offloadErr = opts.PayloadOffloader.OffloadLog(ctx, workLR, workRes, workScope)
				report = OffloadReport{Refs: r, Mutated: true, ResourceMutated: true, ScopeMutated: true}
			}
		}
	}
	if preBad != nil {
		*rejects = append(*rejects, Rejection{idx, preBad.Reason, preBad.FieldPath, preBad.Limit, preBad.Actual})
		return logPrepared{}
	}
	if !attempted {
		resBad, scopeBad := env.postVerdicts(opts.Limits)
		if bad := checkLogWithEnvelope(lr, resBad, scopeBad, opts.Limits, true); bad != nil {
			*rejects = append(*rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
			return logPrepared{}
		}
		effLR, lrTrunc := truncateLogRecord(lr, opts.Limits, false)
		return logPrepared{lr: effLR, truncated: lrTrunc, ok: true}
	}
	if offloadErr != nil {
		if opts.OnOffloadError != nil {
			opts.OnOffloadError(idx, offloadErr)
		}
		return logPrepared{}
	}
	if !report.Mutated {
		resBad, scopeBad := env.postVerdicts(opts.Limits)
		if bad := checkLogWithEnvelope(lr, resBad, scopeBad, opts.Limits, true); bad != nil {
			*rejects = append(*rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
			return logPrepared{}
		}
		effLR, lrTrunc := truncateLogRecord(lr, opts.Limits, false)
		return logPrepared{lr: effLR, refs: report.Refs, truncated: lrTrunc, ok: true}
	}
	if bad := checkLog(workLR, workRes, workScope, opts.Limits); bad != nil {
		*rejects = append(*rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
		return logPrepared{}
	}
	workLR, lrTrunc := truncateLogRecord(workLR, opts.Limits, true)
	var resTrunc, scopeTrunc bool
	if report.ResourceMutated {
		workRes, resTrunc = truncateResource(workRes, opts.Limits, true)
	}
	if report.ScopeMutated {
		workScope, scopeTrunc = truncateScope(workScope, opts.Limits, true)
	}
	return logPrepared{
		lr:           workLR,
		workRes:      workRes,
		workScope:    workScope,
		refs:         report.Refs,
		resMutated:   report.ResourceMutated,
		scopeMutated: report.ScopeMutated,
		truncated:    lrTrunc || resTrunc || scopeTrunc,
		ok:           true,
	}
}

func preOffloadLogs(ctx context.Context, ld plog.Logs, opts Options, conc int) []preOffloadedLog {
	out := make([]preOffloadedLog, ld.LogRecordCount())
	validIdx := make([]int, 0, len(out))
	deps := newLegacyOffloadDeps(opts.PayloadOffloader)
	idx := -1
	for _, rl := range ld.ResourceLogs().All() {
		resource := rl.Resource()
		resPreBad := checkEnvelopeResourcePreOffload(opts, resource)
		for _, sl := range rl.ScopeLogs().All() {
			scope := sl.Scope()
			var scopePreBad *Violation
			if resPreBad == nil {
				scopePreBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", false)
			}
			for _, lr := range sl.LogRecords().All() {
				idx++
				bad := checkLogWithEnvelope(lr, resPreBad, scopePreBad, opts.Limits, false)
				if bad == nil {
					bad = checkDerivedLogColumns(lr, opts, opts.Limits)
				}
				if bad != nil {
					out[idx].preBad = bad
					continue
				}
				if deps.hasEligChecker && !deps.eligChecker.HasEligibleLog(lr, resource, scope) {
					continue
				}
				out[idx].attempted = true
				out[idx].workLR = cloneLogRecordForOffload(lr)
				out[idx].workRes = cloneResourceForOffload(resource)
				out[idx].workScope = cloneScopeForOffload(scope)
				validIdx = append(validIdx, idx)
			}
		}
	}
	runOffloadIndices(validIdx, conc, func(i int) {
		if deps.isTracked {
			out[i].report, out[i].err = deps.trackedOffloader.OffloadLogTracked(ctx, out[i].workLR, out[i].workRes, out[i].workScope)
			return
		}
		var refs []PayloadRef
		refs, out[i].err = opts.PayloadOffloader.OffloadLog(ctx, out[i].workLR, out[i].workRes, out[i].workScope)
		out[i].report = OffloadReport{Refs: refs, Mutated: true, ResourceMutated: true, ScopeMutated: true}
	})
	return out
}

func checkLog(lr plog.LogRecord, resource pcommon.Resource, scope pcommon.InstrumentationScope, l Limits) *Violation {
	if bad := validateLog(lr); bad != nil {
		return bad
	}
	if bad := l.checkMap(resource.Attributes(), "resource.attributes"); bad != nil {
		return bad
	}
	if bad := l.checkMap(scope.Attributes(), "instrumentation_scope.attributes"); bad != nil {
		return bad
	}
	return checkLogRecordMode(lr, l, true)
}

func checkLogWithEnvelope(lr plog.LogRecord, resBad, scopeBad *Violation, l Limits, checkValueBytes bool) *Violation {
	if bad := validateLog(lr); bad != nil {
		return bad
	}
	if resBad != nil {
		return resBad
	}
	if scopeBad != nil {
		return scopeBad
	}
	return checkLogRecordMode(lr, l, checkValueBytes)
}

func checkLogRecordMode(lr plog.LogRecord, l Limits, checkValueBytes bool) *Violation {
	if bad := l.checkMapMode(lr.Attributes(), "attributes", checkValueBytes); bad != nil {
		return bad
	}
	if bad := l.checkValueMode(lr.Body(), "body", 1, checkValueBytes); bad != nil {
		return bad
	}
	// Top-level event_name is never offloaded, so enforce MaxValueBytes in both
	// pre-offload and post-offload checks after structural checks to avoid
	// uploading payloads while preserving structural rejection reasons.
	return l.checkStringBytes(lr.EventName(), "event_name")
}

// checkDerivedServiceName enforces MaxValueBytes on the inline top-level
// service_name column, which is always extracted from pre-offload
// resource.attributes["service.name"] and is never replaced by an offload
// placeholder.
func checkDerivedServiceName(res pcommon.Resource, l Limits) *Violation {
	return l.checkStringBytes(stringAttr(res.Attributes(), serviceNameAttr), "service_name")
}

// checkEnvelopeResourcePreOffload runs pre-offload structural checks on
// resource.attributes and then enforces MaxValueBytes on the inline derived
// service_name column so oversized service.name values are rejected before any
// payload upload under OnOversizeReject.
func checkEnvelopeResourcePreOffload(opts Options, res pcommon.Resource) *Violation {
	if bad := checkEnvelopeMap(opts, res.Attributes(), "resource.attributes", false); bad != nil {
		return bad
	}
	return checkDerivedServiceName(res, opts.Limits)
}

// firstRawStringAttr returns the raw (pre-sanitization) first non-empty string
// value among configured and wellKnown keys, mirroring firstStringAttr's
// selection semantics while preserving raw byte length for checkStringBytes.
func firstRawStringAttr(attrs pcommon.Map, configured string, wellKnown []string) string {
	if configured != "" {
		if raw := stringAttr(attrs, configured); raw != "" {
			return raw
		}
	}
	for _, key := range wellKnown {
		if raw := stringAttr(attrs, key); raw != "" {
			return raw
		}
	}
	return ""
}

// checkDerivedLogColumns enforces MaxValueBytes on top-level log columns
// extracted from pre-offload record attributes (insert_id, log_name, and
// attribute-fallback event_name when lr.EventName() is empty). These columns
// are emitted inline from the original record even when payload offloading
// replaces the corresponding attributes in the JSON column.
func checkDerivedLogColumns(lr plog.LogRecord, opts Options, l Limits) *Violation {
	if l.truncateOversize() {
		return nil
	}
	attrs := lr.Attributes()
	if bad := l.checkStringBytes(firstRawStringAttr(attrs, opts.InsertIDAttribute, insertIDAttrs), "insert_id"); bad != nil {
		return bad
	}
	if bad := l.checkStringBytes(firstRawStringAttr(attrs, opts.LogNameAttribute, logNameAttrs), "log_name"); bad != nil {
		return bad
	}
	if lr.EventName() == "" {
		if bad := l.checkStringBytes(stringAttr(attrs, eventNameAttr), "event_name"); bad != nil {
			return bad
		}
	}
	return nil
}

// validateLog enforces the INT64 columns of the log contract before any row is
// built. Unlike a span, a log record may leave both of its times unset: the
// partition key then falls back to the receive time, and the raw columns keep
// the zeros as sent.
func validateLog(lr plog.LogRecord) *Violation {
	switch {
	case overflowsInt64(lr.Timestamp()):
		return &Violation{Reason: ReasonTimestampOverflow, FieldPath: "time_unix_nano"}
	case overflowsInt64(lr.ObservedTimestamp()):
		return &Violation{Reason: ReasonTimestampOverflow, FieldPath: "observed_time_unix_nano"}
	}
	return nil
}

// logOrigin is the resource and scope context that every log record under one
// scope shares.
type logOrigin struct {
	resSchemaURL   string
	scopeSchemaURL string
	svc            string
	// rawRes, rawScope, hasV1Digest, and v1Digest support lazy incremental
	// origin hashing so batches with upstream insert_id or
	// SynthesizeInsertID=false execute 0 SHA-256 operations.
	rawRes      pcommon.Resource
	rawScope    pcommon.InstrumentationScope
	hasV1Digest bool
	v1Digest    [32]byte
}

func logRowV1(
	origLR plog.LogRecord,
	rowLR plog.LogRecord,
	rowRes encodedBag,
	rowScope encodedScope,
	refs []PayloadRef,
	origin *logOrigin,
	fingerprints fingerprinterV1,
	hasher *hash.Hash,
	received time.Time,
	opts Options,
	isTruncated bool,
) Row {
	// Fast-path per ADR-07: resolve upstream insert_id BEFORE any hashing. When
	// present, or when !opts.SynthesizeInsertID, skip SHA-256 completely and do
	// not touch the batch fingerprinter map.
	//
	// All dedup-view identity columns (service_name, log_name, insert_id) plus
	// event_name are derived from the pre-offload record origLR and pre-offload
	// origin.rawRes / origin.rawScope so offloading large attributes (including
	// resource.attributes["service.name"] into a UTC-dated <offloaded:...> URI)
	// never alters logical identity or breaks retry deduplication across UTC
	// midnight.
	resolvedInsertID, insertIDCut := resolveExplicitInsertID(origLR.Attributes(), opts.InsertIDAttribute, opts.Limits)
	if resolvedInsertID == "" && opts.SynthesizeInsertID {
		if *hasher == nil {
			*hasher = sha256.New()
		}
		if !origin.hasV1Digest {
			origin.v1Digest = hashOriginV1(*hasher, origin.rawRes, origin.resSchemaURL, origin.rawScope, origin.scopeSchemaURL, opts.onSHA256)
			origin.hasV1Digest = true
		}
		resolvedInsertID = fingerprints.nextLogInsertID(*hasher, origLR, origin.v1Digest, opts.onSHA256)
	}

	resolvedLogName := logName(origLR.Attributes(), origin.svc, opts.LogNameAttribute)
	resolvedEventName := eventName(origLR)
	svc := origin.svc
	if opts.Limits.truncateOversize() {
		var svcCut, eventCut, logNameCut bool
		svc, svcCut = truncateResolvedString(svc, opts.Limits)
		resolvedEventName, eventCut = truncateResolvedString(resolvedEventName, opts.Limits)
		resolvedLogName, logNameCut = truncateResolvedString(resolvedLogName, opts.Limits)
		if resolvedLogName == "" {
			resolvedLogName = defaultLogName
		}
		isTruncated = isTruncated || svcCut || eventCut || logNameCut || insertIDCut
	}
	attrs := otlpjson.EncodePlainMap(rowLR.Attributes())

	partitionMicros := received.UnixMicro()
	source := schema.TimestampSourceExporter
	switch {
	case rowLR.Timestamp() != 0:
		partitionMicros = micros(rowLR.Timestamp())
		source = schema.TimestampSourceEvent
	case rowLR.ObservedTimestamp() != 0:
		partitionMicros = micros(rowLR.ObservedTimestamp())
		source = schema.TimestampSourceObserved
	}

	r := Row{
		"timestamp":               partitionMicros,
		"timestamp_source":        source,
		"time_unix_nano":          int64(rowLR.Timestamp()),
		"observed_time_unix_nano": int64(rowLR.ObservedTimestamp()),
		"receive_time":            received.UnixMicro(),
		"receive_time_unix_nano":  received.UnixNano(),

		"flags": int64(rowLR.Flags()),

		"severity_number":          int64(rowLR.SeverityNumber()),
		"attributes":               attrs,
		"dropped_attributes_count": int64(rowLR.DroppedAttributesCount()),

		"resource":              rowRes.rowForContract(schema.ContractV1Candidate),
		"instrumentation_scope": rowScope.rowForContract(schema.ContractV1Candidate),

		"log_name": resolvedLogName,
	}
	if rowLR.ObservedTimestamp() != 0 {
		r["observed_timestamp"] = micros(rowLR.ObservedTimestamp())
	}
	if rowLR.Body().Type() != pcommon.ValueTypeEmpty {
		r["body"] = otlpjson.EncodePlainValue(rowLR.Body())
	}
	putStrIfSet(r, "trace_id", traceIDString(rowLR.TraceID()))
	putStrIfSet(r, "span_id", spanIDString(rowLR.SpanID()))
	putStrIfSet(r, "event_name", resolvedEventName)
	putStrIfSet(r, "severity_text", sanitize(rowLR.SeverityText()))
	putStrIfSet(r, "service_name", svc)
	putStrIfSet(r, "resource_schema_url", sanitize(origin.resSchemaURL))
	putStrIfSet(r, "scope_schema_url", sanitize(origin.scopeSchemaURL))
	putStrIfSet(r, "insert_id", resolvedInsertID)

	if refRows := ObjectRefsToRows(refs); len(refRows) > 0 {
		r["object_refs"] = refRows
	}
	if isTruncated {
		r["is_truncated"] = true
	}
	return r
}

// pdata's CopyTo shallow-copies the underlying []byte backing array for
// ValueTypeBytes. Detaching byte values after CopyTo gives offload hooks
// independent storage across the working record, resource, and scope trees.
func cloneSpanForOffload(span ptrace.Span) ptrace.Span {
	work := ptrace.NewSpan()
	span.CopyTo(work)
	detachMapBytes(work.Attributes())
	for i := 0; i < work.Events().Len(); i++ {
		detachMapBytes(work.Events().At(i).Attributes())
	}
	for i := 0; i < work.Links().Len(); i++ {
		detachMapBytes(work.Links().At(i).Attributes())
	}
	return work
}

func cloneLogRecordForOffload(lr plog.LogRecord) plog.LogRecord {
	work := plog.NewLogRecord()
	lr.CopyTo(work)
	detachValueBytes(work.Body())
	detachMapBytes(work.Attributes())
	return work
}

func cloneResourceForOffload(res pcommon.Resource) pcommon.Resource {
	work := pcommon.NewResource()
	res.CopyTo(work)
	detachMapBytes(work.Attributes())
	return work
}

func cloneScopeForOffload(scope pcommon.InstrumentationScope) pcommon.InstrumentationScope {
	work := pcommon.NewInstrumentationScope()
	scope.CopyTo(work)
	detachMapBytes(work.Attributes())
	return work
}

func detachMapBytes(m pcommon.Map) {
	m.Range(func(_ string, v pcommon.Value) bool {
		detachValueBytes(v)
		return true
	})
}

func detachValueBytes(v pcommon.Value) {
	switch v.Type() {
	case pcommon.ValueTypeBytes:
		raw := append([]byte(nil), v.Bytes().AsRaw()...)
		v.SetEmptyBytes().FromRaw(raw)
	case pcommon.ValueTypeMap:
		detachMapBytes(v.Map())
	case pcommon.ValueTypeSlice:
		s := v.Slice()
		for i := 0; i < s.Len(); i++ {
			detachValueBytes(s.At(i))
		}
	}
}

// eventName returns the record's event name, falling back to a string
// event.name attribute, which carried event names before OTLP gave log
// records a top-level field for them.
func eventName(lr plog.LogRecord) string {
	if name := sanitize(lr.EventName()); name != "" {
		return name
	}
	return sanitize(stringAttr(lr.Attributes(), eventNameAttr))
}

// logName resolves log_name: the configured attribute, then the well-known
// log name attributes, then the service name, then "default".
func logName(attrs pcommon.Map, svc, configured string) string {
	if name := firstStringAttr(attrs, configured, logNameAttrs); name != "" {
		return name
	}
	if svc != "" {
		return svc
	}
	return defaultLogName
}

// firstStringAttr returns the first non-empty string value among the
// configured key, when set, and then the well-known keys, made valid UTF-8.
// A value of any other type is skipped rather than rendered: these columns
// hold names and identifiers, which OTLP producers send as strings.
func firstStringAttr(attrs pcommon.Map, configured string, wellKnown []string) string {
	if configured != "" {
		if v := sanitize(stringAttr(attrs, configured)); v != "" {
			return v
		}
	}
	for _, key := range wellKnown {
		if v := sanitize(stringAttr(attrs, key)); v != "" {
			return v
		}
	}
	return ""
}

func micros(t pcommon.Timestamp) int64 {
	return int64(t) / int64(time.Microsecond)
}

func putStrIfSet(r Row, key, val string) {
	if val != "" {
		r[key] = val
	}
}

func stringAttr(m pcommon.Map, key string) string {
	if v, ok := m.Get(key); ok && v.Type() == pcommon.ValueTypeStr {
		return v.Str()
	}
	return ""
}

// QuarantineEntry is one record bound for the opt-in quarantine table instead
// of its signal table.
//
// The embedded Rejection is the content-free reason, and its Index locates
// the record in the batch exactly as a Rejection from SpanRows or LogRows
// does. Detail optionally adds the encoder's error or the service's row error
// message. Unlike the rest of the entry, Detail can echo telemetry content,
// so it is written to the quarantine table only and never logged.
type QuarantineEntry struct {
	Rejection
	Detail string
	// OffloadErrorClass and OffloadErrorOp optionally carry structured primary
	// offload failure metadata for ReasonOffloadPermanent entries, separate
	// from diagnostic Detail text.
	OffloadErrorClass string
	OffloadErrorOp    string
	// IntendedDestination optionally carries a sanitized, length-bounded
	// intended routing destination for routed quarantine entries. When
	// HasIntendedDestination is true (or IntendedDestination is non-empty) and
	// QuarantineMetadataOnly is false, it authoritatively sets (or clears when
	// empty) "routing.intended_destination" in raw_attributes so a pre-existing
	// record attribute cannot spoof the routed destination.
	//
	// IntendedDestinationSafeForMetadataOnly marks IntendedDestination as
	// derived from operator configuration (for example, an entry from
	// routing.allowed_destinations after redaction) rather than raw incoming
	// telemetry. It defaults to false (fail-closed) so QuarantineMetadataOnly
	// never persists untrusted telemetry attribute values into error_message.
	IntendedDestination                    string
	HasIntendedDestination                 bool
	IntendedDestinationSafeForMetadataOnly bool
}

const maxRoutingIntendedDestinationBytes = 256

// Size bounds on a quarantine row. Every column except raw_payload and
// raw_attributes has a fixed cap, so the row size budget only ever has to
// trim those two.
const (
	quarantineMessageBytes = 4 << 10
	quarantineLabelBytes   = 1 << 10
	// quarantineRowOverhead reserves room for the wire framing of every
	// column and for the truncation note appended to error_message.
	quarantineRowOverhead = 1 << 10
)

// SpanQuarantineRows builds the quarantine rows for spans that will not reach
// the span table: one row per entry, in batch order. An entry whose Index
// matches no span is ignored.
func SpanQuarantineRows(td ptrace.Traces, entries []QuarantineEntry, opts Options) []Row {
	if len(entries) == 0 {
		return nil
	}
	if contextExpired(opts.context()) {
		return nil
	}
	byIndex := entriesByIndex(entries)
	builder := newQuarantineRowBuilder(opts, len(entries))
	copier := quarantineCopier(builder.opts)
	marshaler := &ptrace.JSONMarshaler{}
	idx := -1

	for _, rs := range td.ResourceSpans().All() {
		if contextExpired(builder.opts.context()) {
			break
		}
		for _, ss := range rs.ScopeSpans().All() {
			if contextExpired(builder.opts.context()) {
				break
			}
			for _, span := range ss.Spans().All() {
				if contextExpired(builder.opts.context()) {
					break
				}
				idx++
				group := byIndex[idx]
				if len(group) == 0 {
					continue
				}
				// The span is serialized alone with its own resource and
				// scope, so an untruncated raw_payload is a complete OTLP/JSON
				// export request for just this record. Copy and redact (or
				// depth-cap when redaction is disabled) in one bounded pass so
				// adversarial nesting never recurses unboundedly through
				// pdata.CopyTo; matches were already counted by SpanRows, so
				// this does not report telemetry.
				one := ptrace.NewTraces()
				ors := one.ResourceSpans().AppendEmpty()
				copier.CopyResource(ors.Resource(), rs.Resource())
				ors.SetSchemaUrl(rs.SchemaUrl())
				oss := ors.ScopeSpans().AppendEmpty()
				copier.CopyScope(oss.Scope(), ss.Scope())
				oss.SetSchemaUrl(ss.SchemaUrl())
				copier.CopySpan(oss.Spans().AppendEmpty(), span)
				oneSpan := oss.Spans().At(0)
				payload, err := marshaler.MarshalTraces(one)
				if err != nil {
					payload = nil
				}
				rec := quarantinedRecord{
					signal:  schema.SignalSpans,
					service: stringAttr(ors.Resource().Attributes(), serviceNameAttr),
					traceID: traceIDString(oneSpan.TraceID()),
					spanID:  spanIDString(oneSpan.SpanID()),
					payload: payload,
					attrs:   oneSpan.Attributes(),
				}
				if !builder.add(rec, group) {
					return builder.rows()
				}
			}
		}
	}
	return builder.rows()
}

// LogQuarantineRows builds the quarantine rows for log records that will not
// reach the log table: one row per entry, in batch order. An entry whose
// Index matches no record is ignored.
func LogQuarantineRows(ld plog.Logs, entries []QuarantineEntry, opts Options) []Row {
	if len(entries) == 0 {
		return nil
	}
	if contextExpired(opts.context()) {
		return nil
	}
	byIndex := entriesByIndex(entries)
	builder := newQuarantineRowBuilder(opts, len(entries))
	copier := quarantineCopier(builder.opts)
	marshaler := &plog.JSONMarshaler{}
	idx := -1

	for _, rl := range ld.ResourceLogs().All() {
		if contextExpired(builder.opts.context()) {
			break
		}
		for _, sl := range rl.ScopeLogs().All() {
			if contextExpired(builder.opts.context()) {
				break
			}
			for _, lr := range sl.LogRecords().All() {
				if contextExpired(builder.opts.context()) {
					break
				}
				idx++
				group := byIndex[idx]
				if len(group) == 0 {
					continue
				}
				// Step 0 for the quarantine path; see SpanQuarantineRows.
				one := plog.NewLogs()
				orl := one.ResourceLogs().AppendEmpty()
				copier.CopyResource(orl.Resource(), rl.Resource())
				orl.SetSchemaUrl(rl.SchemaUrl())
				osl := orl.ScopeLogs().AppendEmpty()
				copier.CopyScope(osl.Scope(), sl.Scope())
				osl.SetSchemaUrl(sl.SchemaUrl())
				copier.CopyLogRecord(osl.LogRecords().AppendEmpty(), lr)
				oneLR := osl.LogRecords().At(0)
				payload, err := marshaler.MarshalLogs(one)
				if err != nil {
					payload = nil
				}
				rec := quarantinedRecord{
					signal:  schema.SignalLogs,
					service: stringAttr(orl.Resource().Attributes(), serviceNameAttr),
					traceID: traceIDString(oneLR.TraceID()),
					spanID:  spanIDString(oneLR.SpanID()),
					payload: payload,
					attrs:   oneLR.Attributes(),
				}
				if !builder.add(rec, group) {
					return builder.rows()
				}
			}
		}
	}
	return builder.rows()
}

func entriesByIndex(entries []QuarantineEntry) map[int][]QuarantineEntry {
	out := make(map[int][]QuarantineEntry, len(entries))
	for _, e := range entries {
		out[e.Index] = append(out[e.Index], e)
	}
	return out
}

func quarantineOffloadConcurrency(opts Options, numEntries int) int {
	if opts.QuarantinePayloadOffloader == nil || opts.QuarantineMetadataOnly || numEntries <= 1 {
		return 1
	}
	if opts.PayloadOffloader != nil {
		return offloadConcurrency(opts.PayloadOffloader)
	}
	return min(4, numEntries)
}

func inlineQuarantinePayloadLimit(opts Options) int {
	limit := math.MaxInt
	if opts.MaxQuarantinePayloadBytes > 0 && opts.MaxQuarantinePayloadBytes < limit {
		limit = opts.MaxQuarantinePayloadBytes
	}
	if opts.MaxRowBytes > 0 {
		if rowLimit := opts.MaxRowBytes - quarantineRowOverhead; rowLimit < limit {
			limit = max(rowLimit, 0)
		}
	}
	return limit
}

// QuarantineOffloadBoundsProvider is an optional interface implemented by
// PayloadOffloader implementations that expose the inclusive byte-size range
// [minBytes, maxBytes] eligible for quarantine payload offloading. Returning
// minBytes <= 0 or inverted bounds (0 < maxBytes < minBytes) falls back to
// deferring only payloads larger than the inline payload limit; returning
// maxBytes <= 0 means no upper size bound.
type QuarantineOffloadBoundsProvider interface {
	QuarantineOffloadBounds() (minBytes, maxBytes int)
}

func quarantineOffloadBounds(p PayloadOffloader) (minBytes, maxBytes int, ok bool) {
	if bp, ok := p.(QuarantineOffloadBoundsProvider); ok {
		minB, maxB := bp.QuarantineOffloadBounds()
		if minB > 0 && (maxB <= 0 || maxB >= minB) {
			return minB, maxB, true
		}
	}
	return 0, 0, false
}

type quarantineSlot struct {
	rec        quarantinedRecord
	group      []QuarantineEntry
	inlineRows []Row
	deferred   bool
}

type quarantineRowBuilder struct {
	opts             Options
	ingest           int64
	conc             int
	inlineLimit      int
	hasOffloadBounds bool
	minOffloadBytes  int
	maxOffloadBytes  int
	releaseCache     func()
	slots            []quarantineSlot
	deferredIdxs     []int
}

func newQuarantineRowBuilder(opts Options, numEntries int) *quarantineRowBuilder {
	conc := quarantineOffloadConcurrency(opts, numEntries)
	var (
		minB, maxB int
		hasBounds  bool
	)
	if conc > 1 {
		minB, maxB, hasBounds = quarantineOffloadBounds(opts.PayloadOffloader)
	}
	var releaseCache func()
	if opts.QuarantinePayloadOffloader != nil && !opts.QuarantineMetadataOnly && numEntries > 1 && (conc <= 1 || !hasBounds) {
		opts.Context, releaseCache = WithScopedBatchUploadCache(opts.context())
	}
	return &quarantineRowBuilder{
		opts:             opts,
		ingest:           opts.now().UnixMicro(),
		conc:             conc,
		inlineLimit:      inlineQuarantinePayloadLimit(opts),
		hasOffloadBounds: hasBounds,
		minOffloadBytes:  minB,
		maxOffloadBytes:  maxB,
		releaseCache:     releaseCache,
		slots:            make([]quarantineSlot, 0, numEntries),
	}
}

func (b *quarantineRowBuilder) shouldDeferOffload(payloadLen int, exceedsInlineBudget bool) bool {
	if b.conc <= 1 || payloadLen == 0 {
		return false
	}
	if b.hasOffloadBounds {
		return payloadLen >= b.minOffloadBytes && (b.maxOffloadBytes <= 0 || payloadLen <= b.maxOffloadBytes)
	}
	return exceedsInlineBudget || payloadLen > b.inlineLimit
}

func isObjectSpecificOrMetadataReadOffloadFailure(e QuarantineEntry) bool {
	if e.OffloadErrorOp == "metadata_get" {
		return true
	}
	switch e.OffloadErrorClass {
	case "md5_mismatch", "size_mismatch", "content_type_mismatch":
		return true
	default:
		return false
	}
}

func groupCanDeferOffload(rec *quarantinedRecord, group []QuarantineEntry, opts Options) (canDefer, permTruncates bool) {
	hasPermOffload := false
	for _, e := range group {
		if e.Reason != ReasonOffloadPermanent {
			continue
		}
		hasPermOffload = true
		if !isObjectSpecificOrMetadataReadOffloadFailure(e) {
			return false, false
		}
		if rec.payloadExceedsInlineBudget(e, opts) {
			permTruncates = true
		}
	}
	if hasPermOffload {
		return permTruncates, permTruncates
	}
	return true, false
}

func (b *quarantineRowBuilder) add(rec quarantinedRecord, group []QuarantineEntry) bool {
	if contextExpired(b.opts.context()) {
		return false
	}
	canDefer, permTruncates := groupCanDeferOffload(&rec, group, b.opts)
	if canDefer && b.shouldDeferOffload(len(rec.payload), permTruncates) {
		slotIdx := len(b.slots)
		b.slots = append(b.slots, quarantineSlot{
			rec:      rec,
			group:    group,
			deferred: true,
		})
		b.deferredIdxs = append(b.deferredIdxs, slotIdx)
		return true
	}
	inlineRows := make([]Row, 0, len(group))
	for _, e := range group {
		if contextExpired(b.opts.context()) {
			if len(inlineRows) > 0 {
				b.slots = append(b.slots, quarantineSlot{inlineRows: inlineRows})
			}
			return false
		}
		inlineRows = append(inlineRows, rec.row(e, b.ingest, b.opts))
	}
	b.slots = append(b.slots, quarantineSlot{inlineRows: inlineRows})
	return !contextExpired(b.opts.context())
}

func (b *quarantineRowBuilder) rows() []Row {
	if b.releaseCache != nil {
		defer b.releaseCache()
	}
	if len(b.deferredIdxs) > 0 && !contextExpired(b.opts.context()) {
		if len(b.deferredIdxs) == 1 {
			si := b.deferredIdxs[0]
			rec := &b.slots[si].rec
			rec.offloaded = b.opts.QuarantinePayloadOffloader(b.opts.context(), rec.signal, rec.payload).ToRow()
			rec.hasPreOffload = true
		} else {
			offloadCtx, releasePoolCache := WithScopedBatchUploadCache(b.opts.context())
			defer releasePoolCache()
			workers := min(b.conc, len(b.deferredIdxs))
			jobs := make(chan int, len(b.deferredIdxs))
			for _, si := range b.deferredIdxs {
				jobs <- si
			}
			close(jobs)

			var wg sync.WaitGroup
			wg.Add(workers)
			for range workers {
				go func() {
					defer wg.Done()
					for si := range jobs {
						if contextExpired(offloadCtx) {
							return
						}
						rec := &b.slots[si].rec
						rec.offloaded = b.opts.QuarantinePayloadOffloader(offloadCtx, rec.signal, rec.payload).ToRow()
						rec.hasPreOffload = true
					}
				}()
			}
			wg.Wait()
		}
	}

	var out []Row
	for i := range b.slots {
		slot := &b.slots[i]
		if !slot.deferred {
			out = append(out, slot.inlineRows...)
			continue
		}
		if !slot.rec.hasPreOffload {
			continue
		}
		if slot.rec.offloaded == nil && contextExpired(b.opts.context()) {
			continue
		}
		for _, e := range slot.group {
			if slot.rec.offloaded == nil && contextExpired(b.opts.context()) {
				break
			}
			out = append(out, slot.rec.row(e, b.ingest, b.opts))
		}
	}
	return out
}

// quarantinedRecord is what a quarantine row takes from the rejected record.
type quarantinedRecord struct {
	signal          string
	service         string
	traceID, spanID string
	// payload is the record alone as OTLP JSON, or nil if it could not be
	// serialized.
	payload       []byte
	attrs         pcommon.Map
	offloaded     Row
	hasPreOffload bool
}

func (q *quarantinedRecord) inlinePayloadBudget(e QuarantineEntry, opts Options) (rowBudget, payloadBudget int, message string) {
	message = quarantineMessage(e)
	rowBudget = math.MaxInt
	if opts.MaxRowBytes > 0 {
		rowBudget = opts.MaxRowBytes - quarantineRowOverhead - len(message) -
			len(q.signal) -
			len(quarantineErrorCode(e.Rejection)) -
			len(truncateUTF8(sanitize(q.service), quarantineLabelBytes)) -
			len(q.traceID) -
			len(q.spanID) -
			len(truncateUTF8(sanitize(opts.ExporterInstance), quarantineLabelBytes))
	}
	payloadBudget = rowBudget
	if opts.MaxQuarantinePayloadBytes > 0 && opts.MaxQuarantinePayloadBytes < payloadBudget {
		payloadBudget = opts.MaxQuarantinePayloadBytes
	}
	return rowBudget, payloadBudget, message
}

func (q *quarantinedRecord) payloadExceedsInlineBudget(e QuarantineEntry, opts Options) bool {
	if q.payload == nil {
		return false
	}
	_, payloadBudget, _ := q.inlinePayloadBudget(e, opts)
	if len(q.payload) > payloadBudget {
		return true
	}
	if !utf8.Valid(q.payload) {
		return len(sanitize(string(q.payload))) > payloadBudget
	}
	return false
}

// sanitizeIntendedDestination replaces invalid UTF-8 with U+FFFD, scrubs ASCII
// control characters (< 0x20 and 0x7f) to spaces, and caps the result at
// maxRoutingIntendedDestinationBytes.
func sanitizeIntendedDestination(raw string) string {
	val := sanitize(raw)
	if val == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(val), maxRoutingIntendedDestinationBytes))
	for _, r := range val {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > maxRoutingIntendedDestinationBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (q *quarantinedRecord) row(e QuarantineEntry, ingest int64, opts Options) Row {
	r := Row{
		"ingest_time": ingest,
		"signal":      q.signal,
		"error_code":  quarantineErrorCode(e.Rejection),
	}
	putStrIfSet(r, "service_name", truncateUTF8(sanitize(q.service), quarantineLabelBytes))
	putStrIfSet(r, "trace_id", q.traceID)
	putStrIfSet(r, "span_id", q.spanID)
	putStrIfSet(r, "exporter_instance", truncateUTF8(sanitize(opts.ExporterInstance), quarantineLabelBytes))

	intended := sanitizeIntendedDestination(e.IntendedDestination)

	if opts.QuarantineMetadataOnly {
		// Strip e.Detail in metadata-only mode so raw encoder or service error
		// strings cannot leak sensitive telemetry content into error_message.
		// Preserve sanitized intended_destination only when the caller marks it
		// as operator-config-derived (IntendedDestinationSafeForMetadataOnly);
		// raw incoming telemetry values (such as unmatched routing attributes)
		// are never persisted into metadata-only error_message.
		metaEntry := QuarantineEntry{Rejection: e.Rejection}
		if e.IntendedDestinationSafeForMetadataOnly && intended != "" {
			metaEntry.Detail = "intended_destination=" + intended
		}
		r["error_message"] = quarantineMessage(metaEntry)
		return r
	}

	var intendedOnlyJSON string
	if intended != "" {
		only := pcommon.NewMap()
		only.PutStr("routing.intended_destination", intended)
		intendedOnlyJSON = otlpjson.EncodePlainMap(only)
	}

	// raw_payload is the record itself, so it gets the row size budget
	// first. raw_attributes repeats part of it in queryable form and is
	// written only when the complete payload fits beside it; when raw_payload
	// must be truncated anyway and dynamic routing supplies an intended
	// destination, reserve its small JSON tag so tight payload caps cannot
	// strip replay attribution without ever truncating a complete payload that
	// already fits.
	budget, payloadBudget, message := q.inlinePayloadBudget(e, opts)
	r["error_message"] = message
	payloadTruncated := false
	if q.payload != nil {
		skipOffload := false
		if e.Reason == ReasonOffloadPermanent {
			if !isObjectSpecificOrMetadataReadOffloadFailure(e) {
				skipOffload = true
			} else {
				skipOffload = !q.payloadExceedsInlineBudget(e, opts)
			}
		}
		if !skipOffload && !q.hasPreOffload && opts.QuarantinePayloadOffloader != nil && !contextExpired(opts.context()) {
			q.offloaded = opts.QuarantinePayloadOffloader(opts.context(), q.signal, q.payload).ToRow()
			q.hasPreOffload = true
		}
		if !skipOffload && q.offloaded != nil {
			r["payload_ref"] = q.offloaded
		} else {
			payload := sanitize(string(q.payload))
			if len(payload) > payloadBudget {
				truncBudget := payloadBudget
				if intendedOnlyJSON != "" && budget >= len(intendedOnlyJSON) {
					if avail := budget - len(intendedOnlyJSON); truncBudget > avail {
						truncBudget = avail
					}
				}
				kept := truncateUTF8(payload, max(truncBudget, 0))
				message += fmt.Sprintf(" (raw_payload truncated to %d of %d bytes)", len(kept), len(payload))
				payload = kept
				payloadTruncated = true
				if intendedOnlyJSON != "" {
					budget = max(budget-len(kept), 0)
				} else {
					budget = 0
				}
			} else {
				budget -= len(payload)
			}
			putStrIfSet(r, "raw_payload", payload)
		}
	}
	// Attributes that breach a structural limit are left to raw_payload: the
	// limits exist because such values make unqueryable JSON.
	if e.HasIntendedDestination || e.IntendedDestination != "" {
		merged := pcommon.NewMap()
		if q.attrs != (pcommon.Map{}) && opts.Limits.checkMap(q.attrs, "attributes") == nil {
			q.attrs.CopyTo(merged)
		}
		if intended == "" {
			merged.Remove("routing.intended_destination")
		} else {
			merged.PutStr("routing.intended_destination", intended)
		}
		wroteAttrs := false
		if !payloadTruncated && merged.Len() > 0 {
			if attrs := otlpjson.EncodePlainMap(merged); len(attrs) <= budget {
				r["raw_attributes"] = attrs
				wroteAttrs = true
			}
		}
		if !wroteAttrs && intendedOnlyJSON != "" && len(intendedOnlyJSON) <= budget {
			r["raw_attributes"] = intendedOnlyJSON
		}
	} else if q.attrs != (pcommon.Map{}) && opts.Limits.checkMap(q.attrs, "attributes") == nil {
		if attrs := otlpjson.EncodePlainMap(q.attrs); len(attrs) <= budget {
			r["raw_attributes"] = attrs
		}
	}
	r["error_message"] = message
	return r
}

// quarantineErrorCode maps a rejection to error_code: the specific code the
// published contract names where the rejection pins one down, and otherwise
// the upper-cased reason. Like Reason, the resulting set is bounded.
func quarantineErrorCode(r Rejection) string {
	switch {
	case r.Reason == ReasonInvalidID && r.FieldPath == "trace_id":
		return "INVALID_TRACE_ID"
	case r.Reason == ReasonInvalidID && r.FieldPath == "span_id":
		return "INVALID_SPAN_ID"
	case r.Reason == ReasonMissingTimestamp && r.FieldPath == "start_time":
		return "MISSING_START_TIME"
	case r.Reason == ReasonMissingTimestamp && r.FieldPath == "end_time":
		return "MISSING_END_TIME"
	case r.Reason == ReasonRowBytes:
		return "OVERSIZE_ROW"
	case r.Reason == ReasonRequestPermanent:
		return "REQUEST_PERMANENT"
	case r.Reason == ReasonOffloadPermanent:
		return "OFFLOAD_PERMANENT"
	}
	return strings.ToUpper(string(r.Reason))
}

// quarantineMessage renders error_message: the reason, the field path and
// any breached limit, then the detail, as valid UTF-8 within a fixed cap.
func quarantineMessage(e QuarantineEntry) string {
	msg := string(e.Reason)
	if e.FieldPath != "" {
		msg += ": " + e.FieldPath
	}
	if e.Limit != 0 || e.Actual != 0 {
		msg += fmt.Sprintf(" exceeds limit (%d > %d)", e.Actual, e.Limit)
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return truncateUTF8(sanitize(msg), quarantineMessageBytes)
}

// truncateUTF8 shortens valid UTF-8 to at most n bytes without splitting a
// rune, so the result is still valid UTF-8.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
