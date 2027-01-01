// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	stdhttp "net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	bq "cloud.google.com/go/bigquery"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"
	"google.golang.org/api/googleapi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/diag"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const (
	maxIntendedDestinationBytes = 256
	defaultDestNegCacheTTL      = 30 * time.Second
	maxRoutedBatchConcurrency   = 16
)

// signalRouter is the narrow multi-destination append surface used when
// routing.from_resource_attribute is configured. *bqi.Router satisfies it.
type signalRouter interface {
	Append(ctx context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome
	Close() error
	CloseContext(ctx context.Context) error
}

// routedRowAppender binds a signalRouter to one resolved destination so the
// shared single-destination batch pipeline can append without cross-tenant
// mixing.
type routedRowAppender struct {
	router signalRouter
	dest   bqi.DestinationKey
}

func (a routedRowAppender) Append(ctx context.Context, rows [][]byte) bqi.AppendOutcome {
	if a.router == nil {
		return bqi.AppendOutcome{
			Err:     errWriterClosed,
			Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelShutdown},
		}
	}
	return a.router.Append(ctx, a.dest, rows)
}

func (a routedRowAppender) Close() error                       { return nil }
func (a routedRowAppender) CloseContext(context.Context) error { return nil }

// destReconcileCall coordinates singleflight lazy destination preparation
// (read-only metadata validation or auto_create reconciliation) for one
// physical (project, dataset, table).
type destReconcileCall struct {
	done chan struct{}
	err  error
}

// destNegCacheEntry caches a deterministic permanent destination-preparation
// failure for a bounded TTL so repeated batches for a broken destination do
// not rebuild metadata clients on every push.
type destNegCacheEntry struct {
	err       error
	expiresAt time.Time
}

func (e *signalExporter) routingEnabled() bool {
	return e.cfg != nil && e.cfg.Routing.FromResourceAttribute != ""
}

func (e *signalExporter) routeMode() string {
	if e.routingEnabled() {
		return metadata.RouteModeDynamic
	}
	return metadata.RouteModeStatic
}

func (e *signalExporter) telemetryTable() string {
	if e.routingEnabled() {
		return metadata.RoutedTableSentinel
	}
	return e.table
}

func (e *signalExporter) nowTime() time.Time {
	if e.writerNow != nil {
		return e.writerNow()
	}
	return time.Now()
}

func (e *signalExporter) destNegCacheTTL() time.Duration {
	if e.destNegTTL > 0 {
		return e.destNegTTL
	}
	return defaultDestNegCacheTTL
}

func (e *signalExporter) activeRouter() signalRouter {
	e.writerMu.RLock()
	r := e.router
	e.writerMu.RUnlock()
	return r
}

func (e *signalExporter) resolveRoute(res pcommon.Resource) (dest bqi.DestinationKey, matched bool, intended, detail string) {
	attrName := e.cfg.Routing.FromResourceAttribute
	v, ok := res.Attributes().Get(attrName)
	if !ok {
		return bqi.DestinationKey{}, false, "<missing>", "missing resource attribute " + attrName
	}
	if v.Type() != pcommon.ValueTypeStr {
		tag := "<non-string:" + v.Type().String() + ">"
		return bqi.DestinationKey{}, false, tag, "non-string resource attribute " + attrName + " (" + v.Type().String() + ")"
	}
	raw := v.Str()
	if d, found := e.routeTable[raw]; found {
		return d, true, "", ""
	}
	scrubbed := e.sanitizeIntendedDestination(raw)
	return bqi.DestinationKey{}, false, scrubbed, "destination not in routing.allowed_destinations: " + scrubbed
}

// sanitizeIntendedDestination redacts (when redaction is active), sanitizes
// invalid UTF-8 / control characters, and length-bounds a destination value
// before it is written to quarantine metadata.
func (e *signalExporter) sanitizeIntendedDestination(raw string) string {
	val := raw
	if r := e.opts.Redactor; r != nil {
		const intendedKey = "routing.intended_destination"
		var routeKey string
		if e.cfg != nil {
			routeKey = e.cfg.Routing.FromResourceAttribute
		}
		// Evaluate both the source routing attribute and the synthetic quarantine
		// tag against the original raw value in a single pass: masking takes
		// precedence over pseudonymization, and pseudonymization runs at most
		// once so the quarantine tag correlates with the pseudonymized payload.
		chosenKey := intendedKey
		switch {
		case routeKey != "" && r.KeyBlocked(routeKey):
			chosenKey = routeKey
		case r.KeyBlocked(intendedKey):
			chosenKey = intendedKey
		case routeKey != "" && r.KeyPseudonymized(routeKey):
			chosenKey = routeKey
		case r.KeyPseudonymized(intendedKey):
			chosenKey = intendedKey
		}
		src := pcommon.NewMap()
		src.PutStr(chosenKey, raw)
		dst := pcommon.NewMap()
		r.CopyMap(dst, src)
		if v, ok := dst.Get(chosenKey); ok {
			val = v.AsString()
		}
	}
	val = strings.ToValidUTF8(val, "\uFFFD")
	var b strings.Builder
	b.Grow(min(len(val), maxIntendedDestinationBytes))
	for _, r := range val {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > maxIntendedDestinationBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (e *signalExporter) intendedDestinationFor(dest bqi.DestinationKey) string {
	if cached, ok := e.routeIntended[dest]; ok {
		return cached
	}
	return e.sanitizeIntendedDestination(dest.TableID())
}

// routedRetryTier orders failed routed partitions when rebuilding a retry
// payload. The later a partition got its turn in the failed attempt, the earlier
// it goes in the next one: partitions skipped before dispatch come first, then
// those that timed out waiting for pool capacity, then those that ran out of
// time before sending anything (for example while uploading payloads or opening
// a client or stream), and last those that sent rows or failed on their own
// account.
type routedRetryTier uint8

const (
	retryTierAttempted    routedRetryTier = iota // sent rows, or prepare/push failed with time left (lowest priority)
	retryTierUnsent                              // attempt ended before any rows were sent
	retryTierCapacityWait                        // timed out waiting in Router.Acquire without writer
	retryTierSkipped                             // skipped before dispatch in onCanceled (highest priority)
)

// routedRetryTierOrder lists every tier from highest to lowest priority.
var routedRetryTierOrder = [...]routedRetryTier{
	retryTierSkipped, retryTierCapacityWait, retryTierUnsent, retryTierAttempted,
}

// pushRetryTier ranks a partition by its retryable push failure.
func pushRetryTier(err error) routedRetryTier {
	switch {
	case errors.Is(err, bqi.ErrRouterPoolCapacityWait):
		return retryTierCapacityWait
	case errors.Is(err, bqi.ErrAttemptEndedBeforeSend):
		return retryTierUnsent
	default:
		return retryTierAttempted
	}
}

// prepareRetryTier ranks a partition by its transient preparation failure. One
// that only ran out of time while the destination was being prepared has sent
// nothing, like one whose stream was still opening.
func prepareRetryTier(ctx context.Context, err error) routedRetryTier {
	return pushRetryTier(bqi.MarkEndedBeforeSend(ctx, err))
}

func (e *signalExporter) routedBatchConcurrency() int {
	if e.cfg != nil && e.cfg.Routing.MaxDestinations > 0 && e.cfg.Routing.MaxDestinations < maxRoutedBatchConcurrency {
		return e.cfg.Routing.MaxDestinations
	}
	return maxRoutedBatchConcurrency
}

// runRoutedPartitions executes fn(0..n-1) inline when bounded to a single
// worker or across a bounded worker pool (at most maxWorkers, capped by
// routing.max_destinations) for multi-destination batches so one slow or
// stalled tenant cannot head-of-line block healthy co-batched tenants or race
// for a saturated small writer pool. When ctx is already canceled before a
// queued partition starts, onCanceled(i) runs instead of fn(i) so queued
// partitions are returned for retry without starting new background metadata
// probes or appends.
func runRoutedPartitions(ctx context.Context, n, maxWorkers int, fn func(i int), onCanceled func(i int)) {
	if n <= 0 {
		return
	}
	if maxWorkers <= 0 {
		maxWorkers = maxRoutedBatchConcurrency
	}
	workers := min(n, maxWorkers)
	if workers == 1 {
		for i := range n {
			if ctx != nil && ctx.Err() != nil && onCanceled != nil {
				onCanceled(i)
				continue
			}
			fn(i)
		}
		return
	}
	var (
		nextIdx atomic.Int64
		wg      sync.WaitGroup
	)
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for {
				i := int(nextIdx.Add(1) - 1)
				if i >= n {
					return
				}
				if ctx != nil && ctx.Err() != nil && onCanceled != nil {
					onCanceled(i)
					continue
				}
				fn(i)
			}
		}()
	}
	wg.Wait()
}

// transientPrepareError marks a destination-preparation failure whose
// underlying API status (for example HTTP 404 on child table creation after an
// unresolved dataset metadata read) must stay retryable rather than poisoning
// destNegCache or permanently quarantining tenant data.
type transientPrepareError struct {
	label string
	err   error
}

func (e *transientPrepareError) Error() string { return e.err.Error() }
func (e *transientPrepareError) Unwrap() error { return e.err }
func (e *transientPrepareError) RewrapSplitBranch(branch error) error {
	if e == nil {
		return branch
	}
	return &transientPrepareError{label: e.label, err: branch}
}

func wrapTransientPrepareError(label string, err error) error {
	if err == nil {
		return nil
	}
	return &transientPrepareError{label: label, err: err}
}

// permanentPrepareError marks a deterministic local destination-preparation
// failure (such as missing dataset/table with auto_create disabled or an
// incompatible existing table schema/label contract) so routing classifies it
// permanently without relying on brittle substring matches against user-chosen
// dataset or table names.
type permanentPrepareError struct {
	label string
	err   error
}

func (e *permanentPrepareError) Error() string { return e.err.Error() }
func (e *permanentPrepareError) Unwrap() error { return e.err }
func (e *permanentPrepareError) RewrapSplitBranch(branch error) error {
	if e == nil {
		return branch
	}
	return &permanentPrepareError{label: e.label, err: branch}
}

func wrapPermanentPrepareError(label string, err error) error {
	if err == nil {
		return nil
	}
	return &permanentPrepareError{label: label, err: err}
}

func normalizeAPIReason(reason string) string {
	r := strings.ToLower(strings.TrimSpace(reason))
	r = strings.ReplaceAll(r, "_", "")
	r = strings.ReplaceAll(r, "-", "")
	return r
}

func isRetryableBQJobOrStorageReason(reason string) (label string, ok bool) {
	if bqi.IsQuotaAPIReason(reason) {
		return bqi.LabelQuota, true
	}
	switch normalizeAPIReason(reason) {
	case "jobbackenderror", "storageunusable", "tableunavailable":
		return bqi.LabelUnavailable, true
	case "backenderror", "internalerror", "jobinternalerror":
		return bqi.LabelInternal, true
	default:
		return "", false
	}
}

func classifyBQReason(reason string) (permanent bool, label string, matched bool) {
	if lbl, ok := isRetryableBQJobOrStorageReason(reason); ok {
		return false, lbl, true
	}
	switch normalizeAPIReason(reason) {
	case "conflict", "duplicate", "aborted":
		return false, bqi.LabelUnavailable, true
	case "stopped":
		return false, bqi.LabelCanceled, true
	case "accessdenied":
		return true, bqi.LabelPermission, true
	case "notfound":
		return true, bqi.LabelInvalidStream, true
	case "invalid", "invalidquery":
		return true, bqi.LabelInvalidArgument, true
	default:
		return false, "", false
	}
}

// classifyDestinationPrepareError splits lazy destination preparation failures
// into permanent (non-retryable, negative-cached, quarantined) vs transient
// (retryable, counted under exporter_bigquery_retries). Unknown errors default
// to retryable so unrecognized transient failures never poison destNegCache or
// drop tenant data. Joined multi-error trees use strict transient dominance:
// they classify permanent only when every non-nil branch is permanent.
func classifyDestinationPrepareError(err error) (permanent bool, label string) {
	if err == nil {
		return false, ""
	}
	branches := bqi.SplitJoinedErrors(err)
	if len(branches) == 0 {
		return false, bqi.LabelUnknown
	}
	if len(branches) == 1 {
		return classifySingleDestinationPrepareError(branches[0])
	}
	var (
		retryableLabel string
		hasRetryable   bool
		permLabel      string
		hasPerm        bool
	)
	for _, branch := range branches {
		perm, lbl := classifySingleDestinationPrepareError(branch)
		if !perm {
			if !hasRetryable || (retryableLabel == bqi.LabelUnknown && lbl != bqi.LabelUnknown) {
				retryableLabel = lbl
				hasRetryable = true
			}
			continue
		}
		if !hasPerm {
			permLabel = lbl
			hasPerm = true
		}
	}
	if hasRetryable {
		return false, retryableLabel
	}
	if hasPerm {
		return true, permLabel
	}
	return false, bqi.LabelUnknown
}

func classifySingleDestinationPrepareError(err error) (permanent bool, label string) {
	if err == nil {
		return false, ""
	}
	if errors.Is(err, errWriterClosed) {
		return false, bqi.LabelShutdown
	}

	var transErr *transientPrepareError
	if errors.As(err, &transErr) {
		return false, transErr.label
	}

	var permErr *permanentPrepareError
	if errors.As(err, &permErr) {
		return true, permErr.label
	}
	if consumererror.IsPermanent(err) {
		return true, bqi.LabelUnknown
	}

	if errors.Is(err, context.Canceled) {
		return false, bqi.LabelCanceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return false, bqi.LabelUnavailable
	}
	if bqi.IsTLSCertVerificationError(err) {
		return true, bqi.LabelAuth
	}
	// Check *fs.PathError before network checks because local filesystem errors
	// (such as ENOENT/EACCES on credential or CA files) wrap syscall.Errno,
	// which satisfies net.Error.
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) && pathErr != nil {
		if bqi.IsTransientPathError(pathErr) {
			return false, bqi.LabelUnavailable
		}
		return true, bqi.LabelAuth
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return false, bqi.LabelConnection
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return false, bqi.LabelConnection
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return false, bqi.LabelConnection
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if errno.Timeout() || bqi.IsTransientSocketErrno(errno) {
			return false, bqi.LabelConnection
		}
		if bqi.IsTransientPathErrno(errno) {
			return false, bqi.LabelUnavailable
		}
	}
	if bqi.HasNonURLNetError(err, false) {
		return false, bqi.LabelConnection
	}

	var bqErrPtr *bq.Error
	if errors.As(err, &bqErrPtr) && bqErrPtr != nil {
		if perm, lbl, ok := classifyBQReason(bqErrPtr.Reason); ok {
			return perm, lbl
		}
	}
	var bqErrVal bq.Error
	if errors.As(err, &bqErrVal) {
		if perm, lbl, ok := classifyBQReason(bqErrVal.Reason); ok {
			return perm, lbl
		}
	}

	httpCode := 0
	var googleErr *googleapi.Error
	if errors.As(err, &googleErr) && googleErr != nil {
		httpCode = googleErr.Code
	}
	var grpcStatus *status.Status
	grpcCode := codes.Unknown
	if st, ok := status.FromError(err); ok {
		grpcStatus = st
		grpcCode = st.Code()
	}
	apiErr, hasAPIErr := bqi.ExtractAPIError(err)
	if hasAPIErr {
		if httpCode == 0 && apiErr.HTTPCode() > 0 {
			httpCode = apiErr.HTTPCode()
		}
		if grpcCode == codes.Unknown {
			if st := apiErr.GRPCStatus(); st != nil {
				grpcStatus = st
				grpcCode = st.Code()
			}
		}
	}

	hasHTTPAPIErr := googleErr != nil || (hasAPIErr && apiErr.HTTPCode() > 0)
	authCode, authTemp := bqi.ExtractAuthHTTPStatus(err)
	if httpCode == 0 {
		httpCode = authCode
	}

	switch {
	case httpCode >= stdhttp.StatusMultipleChoices && httpCode < stdhttp.StatusBadRequest:
		// Refused 3xx redirects from googlehttp (CheckRedirect: refuseRedirects)
		// indicate a misconfigured or intercepting endpoint; treat them as
		// permanent so destNegCache suppresses tight retry storms.
		return true, bqi.LabelInvalidArgument
	case httpCode == stdhttp.StatusRequestTimeout,
		httpCode == stdhttp.StatusConflict,
		httpCode == stdhttp.StatusPreconditionFailed:
		return false, bqi.LabelUnavailable
	case httpCode == stdhttp.StatusTooManyRequests:
		return false, bqi.LabelQuota
	case httpCode == stdhttp.StatusUnauthorized:
		// Runtime BigQuery REST preparation RPCs treat HTTP 401 as retryable
		// (matching bqi.Classify on AppendRows) so transient bearer-token
		// expiry, ADC refresh races, or clock skew recover without poisoning
		// destNegCache.
		return false, bqi.LabelAuth
	case httpCode == stdhttp.StatusForbidden:
		if bqi.HasRetryableQuotaDetail(googleErr, apiErr, grpcStatus) ||
			(!hasHTTPAPIErr && authCode == stdhttp.StatusForbidden && bqi.HasRetryableAuthQuotaBody(err)) {
			return false, bqi.LabelQuota
		}
		return true, bqi.LabelPermission
	case httpCode == stdhttp.StatusNotFound:
		if !hasHTTPAPIErr && authCode == stdhttp.StatusNotFound {
			return true, bqi.LabelAuth
		}
		return true, bqi.LabelInvalidStream
	case httpCode == stdhttp.StatusBadRequest:
		if googleErr != nil {
			for _, item := range googleErr.Errors {
				if lbl, ok := isRetryableBQJobOrStorageReason(item.Reason); ok {
					return false, lbl
				}
			}
		}
		if hasAPIErr {
			if lbl, ok := isRetryableBQJobOrStorageReason(apiErr.Reason()); ok {
				return false, lbl
			}
		}
		if !hasHTTPAPIErr {
			if lbl, ok := bqi.ClassifyTransientOAuthError(err); ok {
				return false, lbl
			}
			if authTemp {
				return false, bqi.LabelUnavailable
			}
		}
		return true, bqi.LabelInvalidArgument
	case httpCode == stdhttp.StatusNotImplemented:
		return true, bqi.LabelInvalidArgument
	case httpCode == stdhttp.StatusBadGateway,
		httpCode == stdhttp.StatusServiceUnavailable,
		httpCode == stdhttp.StatusGatewayTimeout:
		return false, bqi.LabelUnavailable
	case httpCode >= 500:
		return false, bqi.LabelInternal
	}
	if authTemp {
		return false, bqi.LabelUnavailable
	}

	switch grpcCode {
	case codes.ResourceExhausted:
		return false, bqi.LabelQuota
	case codes.Unavailable, codes.DeadlineExceeded:
		return false, bqi.LabelUnavailable
	case codes.Internal, codes.Aborted:
		return false, bqi.LabelInternal
	case codes.Unauthenticated:
		if bqi.IsPermanentCredentialConfigMessage(err) || bqi.IsCredentialURLParseError(err) {
			return true, bqi.LabelAuth
		}
		// Runtime preparation RPCs treat Unauthenticated as retryable (matching
		// bqi.Classify) so cached bearer-token refresh recovers cleanly.
		return false, bqi.LabelAuth
	case codes.Canceled:
		return false, bqi.LabelCanceled
	case codes.PermissionDenied:
		if bqi.HasRetryableQuotaDetail(googleErr, apiErr, grpcStatus) {
			return false, bqi.LabelQuota
		}
		return true, bqi.LabelPermission
	case codes.NotFound:
		return true, bqi.LabelInvalidStream
	case codes.InvalidArgument, codes.FailedPrecondition:
		return true, bqi.LabelInvalidArgument
	}

	if bqi.IsPermanentCredentialConfigMessage(err) || bqi.IsCredentialURLParseError(err) {
		return true, bqi.LabelAuth
	}
	return false, bqi.LabelUnknown
}

// isAuthTokenCarrierError reports whether err originated from an auth/token
// exchange failure (OAuth2, IAM impersonation, STS/WIF, or GCE metadata) rather
// than a BigQuery API response. Write-only metadata read deferral applies only
// to BigQuery API permission denials; a token-minting HTTP 403 prevents Storage
// Write appends as well and must fail fast instead of deferring.
func isAuthTokenCarrierError(err error) bool {
	if err == nil {
		return false
	}
	for _, branch := range bqi.SplitJoinedErrors(err) {
		if isSingleAuthTokenCarrierError(branch) {
			return true
		}
	}
	return false
}

func isSingleAuthTokenCarrierError(err error) bool {
	if err == nil {
		return false
	}
	var googleErr *googleapi.Error
	if errors.As(err, &googleErr) && googleErr != nil {
		return false
	}
	var bqErrPtr *bq.Error
	if errors.As(err, &bqErrPtr) && bqErrPtr != nil {
		return false
	}
	var bqErrVal bq.Error
	if errors.As(err, &bqErrVal) {
		return false
	}
	if apiErr, ok := bqi.ExtractAPIError(err); ok {
		if apiErr.HTTPCode() > 0 {
			return false
		}
		if st := apiErr.GRPCStatus(); st != nil && st.Code() != codes.Unauthenticated {
			return false
		}
	}
	if st, ok := status.FromError(err); ok && st.Code() != codes.Unauthenticated {
		return false
	}
	code, temp := bqi.ExtractAuthHTTPStatus(err)
	return code != 0 || temp
}

func (e *signalExporter) prepareSemaphoreLocked() chan struct{} {
	if e.destPrepareSem == nil {
		e.destPrepareSem = make(chan struct{}, maxRoutedBatchConcurrency)
	}
	return e.destPrepareSem
}

// ensureRoutedDestination lazily validates (when auto_create.tables is false)
// or reconciles (when auto_create.tables is true) an allowlisted physical
// destination once on first use behind a per-physical-table singleflight lock.
// Preparation executes on a tracked goroutine tied to e.lifetimeCtx, gated by a
// bounded semaphore (maxRoutedBatchConcurrency) so timed-out or canceled callers
// never cause unbounded background probe fanout and shutdown drains in-flight
// probes without goroutine leaks.
func (e *signalExporter) ensureRoutedDestination(ctx context.Context, dest bqi.DestinationKey) error {
	if e.cfg.Endpoint.WithoutAuthentication {
		return nil
	}

	e.destReadyMu.Lock()
	if e.destClosed {
		e.destReadyMu.Unlock()
		return errWriterClosed
	}
	if e.destReady[dest] || e.destDeferred[dest] {
		e.destReadyMu.Unlock()
		return nil
	}
	now := e.nowTime()
	if neg, ok := e.destNegCache[dest]; ok {
		if now.Before(neg.expiresAt) {
			e.destReadyMu.Unlock()
			return neg.err
		}
		delete(e.destNegCache, dest)
	}
	if call, inFlight := e.destInflight[dest]; inFlight {
		e.destReadyMu.Unlock()
		select {
		case <-call.done:
			return call.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		e.destReadyMu.Unlock()
		return err
	}
	sem := e.prepareSemaphoreLocked()
	e.destReadyMu.Unlock()

	baseCtx := e.lifetimeCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-baseCtx.Done():
		return errWriterClosed
	}

	e.destReadyMu.Lock()
	if e.destClosed {
		e.destReadyMu.Unlock()
		<-sem
		return errWriterClosed
	}
	if e.destReady[dest] || e.destDeferred[dest] {
		e.destReadyMu.Unlock()
		<-sem
		return nil
	}
	now = e.nowTime()
	if neg, ok := e.destNegCache[dest]; ok {
		if now.Before(neg.expiresAt) {
			e.destReadyMu.Unlock()
			<-sem
			return neg.err
		}
		delete(e.destNegCache, dest)
	}
	if call, inFlight := e.destInflight[dest]; inFlight {
		e.destReadyMu.Unlock()
		<-sem
		select {
		case <-call.done:
			return call.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		e.destReadyMu.Unlock()
		<-sem
		return err
	}
	call := &destReconcileCall{done: make(chan struct{})}
	if e.destInflight == nil {
		e.destInflight = make(map[bqi.DestinationKey]*destReconcileCall)
	}
	e.destInflight[dest] = call
	e.destPrepareWG.Add(1)
	e.destReadyMu.Unlock()

	go func() {
		defer func() {
			<-sem
			e.destPrepareWG.Done()
		}()
		validated, deferred, reconcileErr := e.prepareRoutedDestination(baseCtx, dest)

		e.destReadyMu.Lock()
		call.err = reconcileErr
		if reconcileErr == nil {
			if validated {
				if e.destReady == nil {
					e.destReady = make(map[bqi.DestinationKey]bool)
				}
				e.destReady[dest] = true
				delete(e.destDeferred, dest)
			} else if deferred {
				if e.destDeferred == nil {
					e.destDeferred = make(map[bqi.DestinationKey]bool)
				}
				e.destDeferred[dest] = true
			}
			delete(e.destNegCache, dest)
		} else if perm, _ := classifyDestinationPrepareError(reconcileErr); perm {
			if e.destNegCache == nil {
				e.destNegCache = make(map[bqi.DestinationKey]destNegCacheEntry)
			}
			e.destNegCache[dest] = destNegCacheEntry{
				err:       reconcileErr,
				expiresAt: e.nowTime().Add(e.destNegCacheTTL()),
			}
		}
		delete(e.destInflight, dest)
		close(call.done)
		e.destReadyMu.Unlock()
	}()

	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *signalExporter) prepareRoutedDestination(ctx context.Context, dest bqi.DestinationKey) (validated, deferred bool, err error) {
	timeout := e.cfg.TimeoutSettings.Timeout
	if timeout <= 0 {
		timeout = defaultQuarantineTimeout
	}
	reconcilerCtx, reconcilerCancel := context.WithCancel(ctx)
	clientCtx, clientCancel := context.WithTimeout(reconcilerCtx, timeout)
	defer clientCancel()

	destCfg := *e.cfg
	destCfg.Project = dest.Project
	destCfg.Dataset = dest.Dataset
	// Defensively disable fixed-name dataset views/TVFs on routed destinations
	// even if a caller bypassed Config.Validate().
	destCfg.AutoCreate.CompanionViews = false
	destCfg.AutoCreate.CompanionTVFs = false

	reconciler := &signalExporter{
		cfg:            &destCfg,
		table:          dest.Table,
		signal:         e.signal,
		logger:         e.logger,
		schema:         e.schema,
		tvfRetryDelay:  e.tvfRetryDelay,
		lifetimeCtx:    reconcilerCtx,
		lifetimeCancel: reconcilerCancel,
	}
	if tlsCfg, ambientCert := e.cachedTLSConfig(); tlsCfg != nil {
		reconciler.tlsConfig = tlsCfg.Clone()
		reconciler.grpcClientCert = ambientCert
	}
	defer func() {
		reconcilerCancel()
		for i := len(reconciler.authCleanup) - 1; i >= 0; i-- {
			reconciler.authCleanup[i]()
		}
	}()

	metadataOpts, err := reconciler.metadataClientOptions(clientCtx)
	if err != nil {
		return false, false, wrapPermanentPrepareJSONError(err, err)
	}
	admin, err := newDestinationAdmin(clientCtx, dest.Project, dest.Dataset, metadataOpts...)
	if err != nil {
		wrapped := fmt.Errorf("creating BigQuery metadata client for %s: %w", dest.TableID(), err)
		return false, false, wrapPermanentPrepareJSONError(err, wrapped)
	}
	if dest.Project == e.cfg.Project && dest.Dataset == e.cfg.Dataset {
		setDestinationFallbackLocation(admin, e.cfg.Location)
	}
	validated, deferred, prepareErr := reconciler.prepareSignalDestinationWithOutcome(reconcilerCtx, withPerCallTimeout(admin, timeout), true)
	closeErr := admin.Close()
	if closeErr != nil && e.logger != nil {
		e.logger.Warn("closing BigQuery metadata client failed", zap.String("destination", dest.TableID()), zap.Error(closeErr))
	}
	return validated, deferred, prepareErr
}

func wrapPermanentPrepareJSONError(err, wrapped error) error {
	var (
		syntaxErr    *json.SyntaxError
		unmarshalErr *json.UnmarshalTypeError
	)
	if (errors.As(err, &syntaxErr) || errors.As(err, &unmarshalErr)) &&
		bqi.ClassifyClientError(err).Class == bqi.Permanent {
		return wrapPermanentPrepareError(bqi.LabelAuth, wrapped)
	}
	return wrapped
}

func countMetricDataPoints(rm pmetric.ResourceMetrics) int {
	n := 0
	for _, sm := range rm.ScopeMetrics().All() {
		for _, m := range sm.Metrics().All() {
			switch m.Type() {
			case pmetric.MetricTypeGauge:
				n += m.Gauge().DataPoints().Len()
			case pmetric.MetricTypeSum:
				n += m.Sum().DataPoints().Len()
			case pmetric.MetricTypeHistogram:
				n += m.Histogram().DataPoints().Len()
			case pmetric.MetricTypeExponentialHistogram:
				n += m.ExponentialHistogram().DataPoints().Len()
			case pmetric.MetricTypeSummary:
				n += m.Summary().DataPoints().Len()
			}
		}
	}
	return n
}

func countTotalMetricDataPoints(md pmetric.Metrics) int {
	n := 0
	for _, rm := range md.ResourceMetrics().All() {
		n += countMetricDataPoints(rm)
	}
	return n
}

func buildPermanentPrepareEntries(n int, errLabel, intended string) []transform.QuarantineEntry {
	entries := make([]transform.QuarantineEntry, n)
	detail := "destination preparation failed permanently (" + errLabel + ")"
	if intended != "" {
		detail += ": " + intended
	}
	for i := range n {
		entries[i] = transform.QuarantineEntry{
			Rejection: transform.Rejection{
				Index:  i,
				Reason: transform.ReasonRequestPermanent,
			},
			Detail:                                 detail,
			IntendedDestination:                    intended,
			HasIntendedDestination:                 true,
			IntendedDestinationSafeForMetadataOnly: true,
		}
	}
	return entries
}

func (e *tracesExporter) pushRoutedTraces(ctx context.Context, td ptrace.Traces) error {
	opID := diag.OperationID()
	quarantineActive := e.quarantineEnabled() || e.activeQuarantine() != nil

	type partition struct {
		dest bqi.DestinationKey
		data ptrace.Traces
	}
	var (
		order     []bqi.DestinationKey
		byDest    = make(map[bqi.DestinationKey]*partition)
		unmatched ptrace.Traces
		unmEnts   []transform.QuarantineEntry
		unmCount  int
	)
	if quarantineActive {
		unmatched = ptrace.NewTraces()
	}

	// Fast path: if every resource in the batch resolves to the same matched
	// destination, avoid copying pdata on the happy path.
	var (
		singleDest    bqi.DestinationKey
		hasSingleDest bool
		allSameDest   = td.ResourceSpans().Len() > 0
	)
	for _, rs := range td.ResourceSpans().All() {
		dest, ok, _, _ := e.resolveRoute(rs.Resource())
		if !ok {
			allSameDest = false
			break
		}
		if !hasSingleDest {
			singleDest = dest
			hasSingleDest = true
		} else if dest != singleDest {
			allSameDest = false
			break
		}
	}
	if allSameDest && hasSingleDest {
		router := e.activeRouter()
		destID := singleDest.TableID()
		intended := e.intendedDestinationFor(singleDest)
		if err := e.ensureRoutedDestination(ctx, singleDest); err != nil {
			perm, errLabel := classifyDestinationPrepareError(err)
			if perm {
				n := td.SpanCount()
				if n > 0 {
					e.tel.RecordRejected(ctx, schema.SignalSpans, string(transform.ReasonRequestPermanent), n, metadata.RouteModeDynamic)
					if quarantineActive {
						ents := buildPermanentPrepareEntries(n, errLabel, intended)
						e.quarantineOrRecordDetached(ctx, nil, nil, nil, ents, intended, opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
							return transform.SpanQuarantineRows(td, entries, qOpts)
						})
					}
				}
				e.logger.Error("routed destination preparation failed permanently",
					append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
				return consumererror.NewPermanent(err)
			}
			e.tel.RecordRetry(ctx, schema.SignalSpans, errLabel, metadata.RouteModeDynamic)
			e.logger.Warn("routed destination preparation failed transiently; returning spans for retry",
				append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
			return consumererror.NewTraces(err, transform.NewDepthCopier(e.opts.Limits.MaxNestingDepth).CopyTraces(td))
		}
		appender := routedRowAppender{router: router, dest: singleDest}
		err := e.pushTraceBatch(ctx, td, appender, destID, intended)
		if err == nil || consumererror.IsPermanent(err) {
			return err
		}
		var te consumererror.Traces
		if errors.As(err, &te) {
			return err
		}
		return consumererror.NewTraces(err, transform.NewDepthCopier(e.opts.Limits.MaxNestingDepth).CopyTraces(td))
	}

	copier := transform.NewDepthCopier(e.opts.Limits.MaxNestingDepth)
	fieldPath := "resource.attributes." + e.cfg.Routing.FromResourceAttribute
	for _, rs := range td.ResourceSpans().All() {
		dest, ok, intended, detail := e.resolveRoute(rs.Resource())
		if !ok {
			if quarantineActive {
				copier.CopyResourceSpans(unmatched.ResourceSpans().AppendEmpty(), rs)
			}
			for _, ss := range rs.ScopeSpans().All() {
				spanCount := ss.Spans().Len()
				if quarantineActive {
					for range spanCount {
						unmEnts = append(unmEnts, transform.QuarantineEntry{
							Rejection: transform.Rejection{
								Index:     unmCount,
								Reason:    transform.ReasonUnmatchedRoute,
								FieldPath: fieldPath,
							},
							Detail:                 detail,
							IntendedDestination:    intended,
							HasIntendedDestination: true,
						})
						unmCount++
					}
				} else {
					unmCount += spanCount
				}
			}
			continue
		}
		p, exists := byDest[dest]
		if !exists {
			p = &partition{dest: dest, data: ptrace.NewTraces()}
			byDest[dest] = p
			order = append(order, dest)
		}
		copier.CopyResourceSpans(p.data.ResourceSpans().AppendEmpty(), rs)
	}

	var unmWG sync.WaitGroup
	if unmCount > 0 {
		e.tel.RecordRejected(ctx, schema.SignalSpans, string(transform.ReasonUnmatchedRoute), unmCount, metadata.RouteModeDynamic)
		e.logger.Debug("dropping spans with unmatched routing destination",
			append(diag.Fields(metadata.RoutedTableSentinel, opID), zap.Int("rows", unmCount))...)
		if quarantineActive && len(unmEnts) > 0 {
			runUnmatched := func() {
				e.quarantineOrRecordDetached(ctx, nil, nil, nil, unmEnts, "", opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
					return transform.SpanQuarantineRows(unmatched, entries, qOpts)
				})
			}
			if len(order) > 0 {
				unmWG.Add(1)
				go func() {
					defer unmWG.Done()
					runUnmatched()
				}()
			} else {
				runUnmatched()
			}
		}
	}

	router := e.activeRouter()
	type partitionResult struct {
		retryErr  error
		permErr   error
		retryData ptrace.Traces
		hasRetry  bool
		retryTier routedRetryTier
	}
	results := make([]partitionResult, len(order))
	runRoutedPartitions(ctx, len(order), e.routedBatchConcurrency(), func(i int) {
		dest := order[i]
		part := byDest[dest]
		destID := dest.TableID()
		intended := e.intendedDestinationFor(dest)
		if err := e.ensureRoutedDestination(ctx, dest); err != nil {
			perm, errLabel := classifyDestinationPrepareError(err)
			if perm {
				n := part.data.SpanCount()
				if n > 0 {
					e.tel.RecordRejected(ctx, schema.SignalSpans, string(transform.ReasonRequestPermanent), n, metadata.RouteModeDynamic)
					if quarantineActive {
						ents := buildPermanentPrepareEntries(n, errLabel, intended)
						e.quarantineOrRecordDetached(ctx, nil, nil, nil, ents, intended, opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
							return transform.SpanQuarantineRows(part.data, entries, qOpts)
						})
					}
				}
				e.logger.Error("routed destination preparation failed permanently",
					append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
				results[i].permErr = err
				return
			}
			e.tel.RecordRetry(ctx, schema.SignalSpans, errLabel, metadata.RouteModeDynamic)
			e.logger.Warn("routed destination preparation failed transiently; returning spans for retry",
				append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
			results[i] = partitionResult{
				retryErr: err, retryData: part.data, hasRetry: true, retryTier: prepareRetryTier(ctx, err),
			}
			return
		}
		appender := routedRowAppender{router: router, dest: dest}
		err := e.pushTraceBatch(ctx, part.data, appender, destID, intended)
		if err == nil {
			return
		}
		if consumererror.IsPermanent(err) {
			results[i].permErr = err
			return
		}
		tier := pushRetryTier(err)
		var te consumererror.Traces
		if errors.As(err, &te) {
			results[i] = partitionResult{retryErr: err, retryData: te.Data(), hasRetry: true, retryTier: tier}
		} else {
			results[i] = partitionResult{retryErr: err, retryData: part.data, hasRetry: true, retryTier: tier}
		}
	}, func(i int) {
		err := ctx.Err()
		_, errLabel := classifyDestinationPrepareError(err)
		e.tel.RecordRetry(ctx, schema.SignalSpans, errLabel, metadata.RouteModeDynamic)
		results[i] = partitionResult{
			retryErr:  err,
			retryData: byDest[order[i]].data,
			hasRetry:  true,
			retryTier: retryTierSkipped,
		}
	})
	unmWG.Wait()

	var (
		retryErrs []error
		permErrs  []error
		retryTD   = ptrace.NewTraces()
		hasRetry  bool
	)
	// Emit failed partitions in strict tier order (see routedRetryTier),
	// preserving relative partition order within each tier so stalled or
	// capacity-blocked destinations cannot starve a healthy tail.
	for i := range results {
		if results[i].permErr != nil {
			permErrs = append(permErrs, results[i].permErr)
		}
	}
	for _, tier := range routedRetryTierOrder {
		for i := range results {
			res := &results[i]
			if res.hasRetry && res.retryTier == tier {
				retryErrs = append(retryErrs, res.retryErr)
				res.retryData.ResourceSpans().MoveAndAppendTo(retryTD.ResourceSpans())
				hasRetry = true
			}
		}
	}

	if hasRetry {
		return consumererror.NewTraces(errors.Join(retryErrs...), retryTD)
	}
	if len(permErrs) > 0 {
		return consumererror.NewPermanent(errors.Join(permErrs...))
	}
	return nil
}

func (e *logsExporter) pushRoutedLogs(ctx context.Context, ld plog.Logs) error {
	opID := diag.OperationID()
	quarantineActive := e.quarantineEnabled() || e.activeQuarantine() != nil

	type partition struct {
		dest bqi.DestinationKey
		data plog.Logs
	}
	var (
		order     []bqi.DestinationKey
		byDest    = make(map[bqi.DestinationKey]*partition)
		unmatched plog.Logs
		unmEnts   []transform.QuarantineEntry
		unmCount  int
	)
	if quarantineActive {
		unmatched = plog.NewLogs()
	}

	var (
		singleDest    bqi.DestinationKey
		hasSingleDest bool
		allSameDest   = ld.ResourceLogs().Len() > 0
	)
	for _, rl := range ld.ResourceLogs().All() {
		dest, ok, _, _ := e.resolveRoute(rl.Resource())
		if !ok {
			allSameDest = false
			break
		}
		if !hasSingleDest {
			singleDest = dest
			hasSingleDest = true
		} else if dest != singleDest {
			allSameDest = false
			break
		}
	}
	if allSameDest && hasSingleDest {
		router := e.activeRouter()
		destID := singleDest.TableID()
		intended := e.intendedDestinationFor(singleDest)
		if err := e.ensureRoutedDestination(ctx, singleDest); err != nil {
			perm, errLabel := classifyDestinationPrepareError(err)
			if perm {
				n := ld.LogRecordCount()
				if n > 0 {
					e.tel.RecordRejected(ctx, schema.SignalLogs, string(transform.ReasonRequestPermanent), n, metadata.RouteModeDynamic)
					if quarantineActive {
						ents := buildPermanentPrepareEntries(n, errLabel, intended)
						e.quarantineOrRecordDetached(ctx, nil, nil, nil, ents, intended, opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
							return transform.LogQuarantineRows(ld, entries, qOpts)
						})
					}
				}
				e.logger.Error("routed destination preparation failed permanently",
					append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
				return consumererror.NewPermanent(err)
			}
			e.tel.RecordRetry(ctx, schema.SignalLogs, errLabel, metadata.RouteModeDynamic)
			e.logger.Warn("routed destination preparation failed transiently; returning logs for retry",
				append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
			return consumererror.NewLogs(err, transform.NewDepthCopier(e.opts.Limits.MaxNestingDepth).CopyLogs(ld))
		}
		appender := routedRowAppender{router: router, dest: singleDest}
		err := e.pushLogBatch(ctx, ld, appender, destID, intended)
		if err == nil || consumererror.IsPermanent(err) {
			return err
		}
		var le consumererror.Logs
		if errors.As(err, &le) {
			return err
		}
		return consumererror.NewLogs(err, transform.NewDepthCopier(e.opts.Limits.MaxNestingDepth).CopyLogs(ld))
	}

	copier := transform.NewDepthCopier(e.opts.Limits.MaxNestingDepth)
	fieldPath := "resource.attributes." + e.cfg.Routing.FromResourceAttribute
	for _, rl := range ld.ResourceLogs().All() {
		dest, ok, intended, detail := e.resolveRoute(rl.Resource())
		if !ok {
			if quarantineActive {
				copier.CopyResourceLogs(unmatched.ResourceLogs().AppendEmpty(), rl)
			}
			for _, sl := range rl.ScopeLogs().All() {
				logCount := sl.LogRecords().Len()
				if quarantineActive {
					for range logCount {
						unmEnts = append(unmEnts, transform.QuarantineEntry{
							Rejection: transform.Rejection{
								Index:     unmCount,
								Reason:    transform.ReasonUnmatchedRoute,
								FieldPath: fieldPath,
							},
							Detail:                 detail,
							IntendedDestination:    intended,
							HasIntendedDestination: true,
						})
						unmCount++
					}
				} else {
					unmCount += logCount
				}
			}
			continue
		}
		p, exists := byDest[dest]
		if !exists {
			p = &partition{dest: dest, data: plog.NewLogs()}
			byDest[dest] = p
			order = append(order, dest)
		}
		copier.CopyResourceLogs(p.data.ResourceLogs().AppendEmpty(), rl)
	}

	var unmWG sync.WaitGroup
	if unmCount > 0 {
		e.tel.RecordRejected(ctx, schema.SignalLogs, string(transform.ReasonUnmatchedRoute), unmCount, metadata.RouteModeDynamic)
		e.logger.Debug("dropping log records with unmatched routing destination",
			append(diag.Fields(metadata.RoutedTableSentinel, opID), zap.Int("rows", unmCount))...)
		if quarantineActive && len(unmEnts) > 0 {
			runUnmatched := func() {
				e.quarantineOrRecordDetached(ctx, nil, nil, nil, unmEnts, "", opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
					return transform.LogQuarantineRows(unmatched, entries, qOpts)
				})
			}
			if len(order) > 0 {
				unmWG.Add(1)
				go func() {
					defer unmWG.Done()
					runUnmatched()
				}()
			} else {
				runUnmatched()
			}
		}
	}

	router := e.activeRouter()
	type partitionResult struct {
		retryErr  error
		permErr   error
		retryData plog.Logs
		hasRetry  bool
		retryTier routedRetryTier
	}
	results := make([]partitionResult, len(order))
	runRoutedPartitions(ctx, len(order), e.routedBatchConcurrency(), func(i int) {
		dest := order[i]
		part := byDest[dest]
		destID := dest.TableID()
		intended := e.intendedDestinationFor(dest)
		if err := e.ensureRoutedDestination(ctx, dest); err != nil {
			perm, errLabel := classifyDestinationPrepareError(err)
			if perm {
				n := part.data.LogRecordCount()
				if n > 0 {
					e.tel.RecordRejected(ctx, schema.SignalLogs, string(transform.ReasonRequestPermanent), n, metadata.RouteModeDynamic)
					if quarantineActive {
						ents := buildPermanentPrepareEntries(n, errLabel, intended)
						e.quarantineOrRecordDetached(ctx, nil, nil, nil, ents, intended, opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
							return transform.LogQuarantineRows(part.data, entries, qOpts)
						})
					}
				}
				e.logger.Error("routed destination preparation failed permanently",
					append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
				results[i].permErr = err
				return
			}
			e.tel.RecordRetry(ctx, schema.SignalLogs, errLabel, metadata.RouteModeDynamic)
			e.logger.Warn("routed destination preparation failed transiently; returning logs for retry",
				append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
			results[i] = partitionResult{
				retryErr: err, retryData: part.data, hasRetry: true, retryTier: prepareRetryTier(ctx, err),
			}
			return
		}
		appender := routedRowAppender{router: router, dest: dest}
		err := e.pushLogBatch(ctx, part.data, appender, destID, intended)
		if err == nil {
			return
		}
		if consumererror.IsPermanent(err) {
			results[i].permErr = err
			return
		}
		tier := pushRetryTier(err)
		var le consumererror.Logs
		if errors.As(err, &le) {
			results[i] = partitionResult{retryErr: err, retryData: le.Data(), hasRetry: true, retryTier: tier}
		} else {
			results[i] = partitionResult{retryErr: err, retryData: part.data, hasRetry: true, retryTier: tier}
		}
	}, func(i int) {
		err := ctx.Err()
		_, errLabel := classifyDestinationPrepareError(err)
		e.tel.RecordRetry(ctx, schema.SignalLogs, errLabel, metadata.RouteModeDynamic)
		results[i] = partitionResult{
			retryErr:  err,
			retryData: byDest[order[i]].data,
			hasRetry:  true,
			retryTier: retryTierSkipped,
		}
	})
	unmWG.Wait()

	var (
		retryErrs []error
		permErrs  []error
		retryLD   = plog.NewLogs()
		hasRetry  bool
	)
	// Emit failed partitions in strict tier order (see routedRetryTier),
	// preserving relative partition order within each tier so stalled or
	// capacity-blocked destinations cannot starve a healthy tail.
	for i := range results {
		if results[i].permErr != nil {
			permErrs = append(permErrs, results[i].permErr)
		}
	}
	for _, tier := range routedRetryTierOrder {
		for i := range results {
			res := &results[i]
			if res.hasRetry && res.retryTier == tier {
				retryErrs = append(retryErrs, res.retryErr)
				res.retryData.ResourceLogs().MoveAndAppendTo(retryLD.ResourceLogs())
				hasRetry = true
			}
		}
	}

	if hasRetry {
		return consumererror.NewLogs(errors.Join(retryErrs...), retryLD)
	}
	if len(permErrs) > 0 {
		return consumererror.NewPermanent(errors.Join(permErrs...))
	}
	return nil
}

func (e *metricsExporter) pushRoutedMetrics(ctx context.Context, md pmetric.Metrics) error {
	opID := diag.OperationID()
	quarantineActive := e.quarantineEnabled() || e.activeQuarantine() != nil

	type partition struct {
		dest bqi.DestinationKey
		data pmetric.Metrics
	}
	var (
		order     []bqi.DestinationKey
		byDest    = make(map[bqi.DestinationKey]*partition)
		unmatched pmetric.Metrics
		unmEnts   []transform.QuarantineEntry
		unmCount  int
	)
	if quarantineActive {
		unmatched = pmetric.NewMetrics()
	}

	var (
		singleDest    bqi.DestinationKey
		hasSingleDest bool
		allSameDest   = md.ResourceMetrics().Len() > 0
	)
	for _, rm := range md.ResourceMetrics().All() {
		dest, ok, _, _ := e.resolveRoute(rm.Resource())
		if !ok {
			allSameDest = false
			break
		}
		if !hasSingleDest {
			singleDest = dest
			hasSingleDest = true
		} else if dest != singleDest {
			allSameDest = false
			break
		}
	}
	if allSameDest && hasSingleDest {
		router := e.activeRouter()
		destID := singleDest.TableID()
		intended := e.intendedDestinationFor(singleDest)
		if err := e.ensureRoutedDestination(ctx, singleDest); err != nil {
			perm, errLabel := classifyDestinationPrepareError(err)
			if perm {
				n := countTotalMetricDataPoints(md)
				if n > 0 {
					e.tel.RecordRejected(ctx, schema.SignalMetrics, string(transform.ReasonRequestPermanent), n, metadata.RouteModeDynamic)
					if quarantineActive {
						ents := buildPermanentPrepareEntries(n, errLabel, intended)
						e.quarantineOrRecordDetached(ctx, nil, nil, nil, ents, intended, opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
							return transform.MetricQuarantineRows(md, entries, qOpts)
						})
					}
				}
				e.logger.Error("routed destination preparation failed permanently",
					append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
				return consumererror.NewPermanent(err)
			}
			e.tel.RecordRetry(ctx, schema.SignalMetrics, errLabel, metadata.RouteModeDynamic)
			e.logger.Warn("routed destination preparation failed transiently; returning metrics for retry",
				append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
			return consumererror.NewMetrics(err, transform.NewDepthCopier(e.opts.Limits.MaxNestingDepth).CopyMetrics(md))
		}
		appender := routedRowAppender{router: router, dest: singleDest}
		err := e.pushMetricBatch(ctx, md, appender, destID, intended)
		if err == nil || consumererror.IsPermanent(err) {
			return err
		}
		var me consumererror.Metrics
		if errors.As(err, &me) {
			return err
		}
		return consumererror.NewMetrics(err, transform.NewDepthCopier(e.opts.Limits.MaxNestingDepth).CopyMetrics(md))
	}

	copier := transform.NewDepthCopier(e.opts.Limits.MaxNestingDepth)
	fieldPath := "resource.attributes." + e.cfg.Routing.FromResourceAttribute
	for _, rm := range md.ResourceMetrics().All() {
		dest, ok, intended, detail := e.resolveRoute(rm.Resource())
		if !ok {
			if quarantineActive {
				copier.CopyResourceMetrics(unmatched.ResourceMetrics().AppendEmpty(), rm)
			}
			dpCount := countMetricDataPoints(rm)
			if quarantineActive {
				for range dpCount {
					unmEnts = append(unmEnts, transform.QuarantineEntry{
						Rejection: transform.Rejection{
							Index:     unmCount,
							Reason:    transform.ReasonUnmatchedRoute,
							FieldPath: fieldPath,
						},
						Detail:                 detail,
						IntendedDestination:    intended,
						HasIntendedDestination: true,
					})
					unmCount++
				}
			} else {
				unmCount += dpCount
			}
			continue
		}
		p, exists := byDest[dest]
		if !exists {
			p = &partition{dest: dest, data: pmetric.NewMetrics()}
			byDest[dest] = p
			order = append(order, dest)
		}
		copier.CopyResourceMetrics(p.data.ResourceMetrics().AppendEmpty(), rm)
	}

	var unmWG sync.WaitGroup
	if unmCount > 0 {
		e.tel.RecordRejected(ctx, schema.SignalMetrics, string(transform.ReasonUnmatchedRoute), unmCount, metadata.RouteModeDynamic)
		e.logger.Debug("dropping metric data points with unmatched routing destination",
			append(diag.Fields(metadata.RoutedTableSentinel, opID), zap.Int("rows", unmCount))...)
		if quarantineActive && len(unmEnts) > 0 {
			runUnmatched := func() {
				e.quarantineOrRecordDetached(ctx, nil, nil, nil, unmEnts, "", opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
					return transform.MetricQuarantineRows(unmatched, entries, qOpts)
				})
			}
			if len(order) > 0 {
				unmWG.Add(1)
				go func() {
					defer unmWG.Done()
					runUnmatched()
				}()
			} else {
				runUnmatched()
			}
		}
	}

	router := e.activeRouter()
	type partitionResult struct {
		retryErr  error
		permErr   error
		retryData pmetric.Metrics
		hasRetry  bool
		retryTier routedRetryTier
	}
	results := make([]partitionResult, len(order))
	runRoutedPartitions(ctx, len(order), e.routedBatchConcurrency(), func(i int) {
		dest := order[i]
		part := byDest[dest]
		destID := dest.TableID()
		intended := e.intendedDestinationFor(dest)
		if err := e.ensureRoutedDestination(ctx, dest); err != nil {
			perm, errLabel := classifyDestinationPrepareError(err)
			if perm {
				n := countTotalMetricDataPoints(part.data)
				if n > 0 {
					e.tel.RecordRejected(ctx, schema.SignalMetrics, string(transform.ReasonRequestPermanent), n, metadata.RouteModeDynamic)
					if quarantineActive {
						ents := buildPermanentPrepareEntries(n, errLabel, intended)
						e.quarantineOrRecordDetached(ctx, nil, nil, nil, ents, intended, opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
							return transform.MetricQuarantineRows(part.data, entries, qOpts)
						})
					}
				}
				e.logger.Error("routed destination preparation failed permanently",
					append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
				results[i].permErr = err
				return
			}
			e.tel.RecordRetry(ctx, schema.SignalMetrics, errLabel, metadata.RouteModeDynamic)
			e.logger.Warn("routed destination preparation failed transiently; returning metrics for retry",
				append(diag.Fields(destID, opID), zap.String("error_code", errLabel), zap.Error(err))...)
			results[i] = partitionResult{
				retryErr: err, retryData: part.data, hasRetry: true, retryTier: prepareRetryTier(ctx, err),
			}
			return
		}
		appender := routedRowAppender{router: router, dest: dest}
		err := e.pushMetricBatch(ctx, part.data, appender, destID, intended)
		if err == nil {
			return
		}
		if consumererror.IsPermanent(err) {
			results[i].permErr = err
			return
		}
		tier := pushRetryTier(err)
		var me consumererror.Metrics
		if errors.As(err, &me) {
			results[i] = partitionResult{retryErr: err, retryData: me.Data(), hasRetry: true, retryTier: tier}
		} else {
			results[i] = partitionResult{retryErr: err, retryData: part.data, hasRetry: true, retryTier: tier}
		}
	}, func(i int) {
		err := ctx.Err()
		_, errLabel := classifyDestinationPrepareError(err)
		e.tel.RecordRetry(ctx, schema.SignalMetrics, errLabel, metadata.RouteModeDynamic)
		results[i] = partitionResult{
			retryErr:  err,
			retryData: byDest[order[i]].data,
			hasRetry:  true,
			retryTier: retryTierSkipped,
		}
	})
	unmWG.Wait()

	var (
		retryErrs []error
		permErrs  []error
		retryMD   = pmetric.NewMetrics()
		hasRetry  bool
	)
	// Emit failed partitions in strict tier order (see routedRetryTier),
	// preserving relative partition order within each tier so stalled or
	// capacity-blocked destinations cannot starve a healthy tail.
	for i := range results {
		if results[i].permErr != nil {
			permErrs = append(permErrs, results[i].permErr)
		}
	}
	for _, tier := range routedRetryTierOrder {
		for i := range results {
			res := &results[i]
			if res.hasRetry && res.retryTier == tier {
				retryErrs = append(retryErrs, res.retryErr)
				res.retryData.ResourceMetrics().MoveAndAppendTo(retryMD.ResourceMetrics())
				hasRetry = true
			}
		}
	}

	if hasRetry {
		return consumererror.NewMetrics(errors.Join(retryErrs...), retryMD)
	}
	if len(permErrs) > 0 {
		return consumererror.NewPermanent(errors.Join(permErrs...))
	}
	return nil
}
