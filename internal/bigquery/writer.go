// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package bigquery wraps the Storage Write API managedwriter client with the
// stream management, request sizing and error classification the exporter
// needs. docs/schema-rationale.md describes the delivery guarantees these
// pieces uphold.
package bigquery // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"cloud.google.com/go/bigquery/storage/managedwriter/adapt"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

// WriterOptions configures one destination stream.
type WriterOptions struct {
	Project string
	Dataset string
	Table   string
	Signal  string

	// Descriptor describes the row message, derived from the destination
	// table's schema.
	Descriptor *descriptorpb.DescriptorProto

	// MaxRequestBytes is our own headroom threshold beneath the API's
	// per-request limit. Requests are split to stay under it.
	MaxRequestBytes int

	// MaxInflightRequests bounds asynchronous appends per stream slot.
	// MaxInflightBytes bounds the total memory held by in-flight appends
	// across the entire stream pool.
	// managedwriter enforces the per-stream limits; the exporter mirrors the
	// per-slot request-count window and enforces the pool-wide byte budget so
	// concurrent calls drain results before they can collectively block inside
	// AppendRows.
	MaxInflightRequests int
	MaxInflightBytes    int

	// StreamPoolSize sets the number of default-stream ManagedStream slots
	// opened per destination table (1..16). Values <= 1 open a single stream.
	StreamPoolSize int

	// TraceID identifies this client to the Write API backend, which makes
	// producer-side attribution possible when the service team is debugging
	// on our behalf.
	TraceID string

	// Observer receives bounded, content-free stream lifecycle telemetry.
	Observer Observer

	// Backpressure optionally adjusts the effective per-request byte split
	// threshold and in-flight dispatch concurrency using AIMD control.
	Backpressure *BackpressureController

	// Multiplexed optionally declares whether the underlying managedwriter
	// client uses multiplexing. When non-nil, Writer skips client reflection.
	Multiplexed *bool

	// Logger optionally receives structured diagnostic logs for stream-level
	// events: server-reported table schema updates (UpdatedSchema), stream
	// creations refused during a recreation cooldown, and failure streaks
	// that use up their single fresh stream, outlive RetryHorizon, or need a
	// fresh stream while RetryDisabled and QuarantineEnabled are both set.
	Logger *zap.Logger

	// OnSchemaUpdate optionally runs whenever an acknowledged
	// AppendRowsResponse advances the writer's observed UpdatedSchema to a new,
	// non-covered schema snapshot.
	//
	// Subset suppression: a notification whose fields (including nested STRUCT
	// subfields) are all already present in the latest recorded schema with
	// matching types, modes, and constraints is treated as stale/out-of-order
	// and suppressed. This prevents older stream slots or late tracked results
	// from regressing state during additive rollouts (ALTER TABLE ... ADD
	// COLUMN), with the deliberate trade-off that a column-only removal
	// (ALTER TABLE ... DROP COLUMN) is a strict subset of the recorded schema
	// and will not fire OnSchemaUpdate or remove the dropped fields from
	// LastUpdatedSchema.
	//
	// Concurrency contract: OnSchemaUpdate is invoked outside all internal
	// writer locks (so calling Writer.LastUpdatedSchema,
	// Writer.LastUpdatedDescriptor, Writer.UpdatedSchemaCount, or
	// Writer.UpdatedSchemaNotifications from inside the callback will not
	// deadlock). Because distinct transitions may complete concurrently across
	// sibling stream slots or background late-result drains, callbacks must be
	// safe for concurrent use, may observe distinct Version values out of order
	// across goroutines, and should remain non-blocking so Append latency is
	// not delayed.
	OnSchemaUpdate func(UpdatedSchemaEvent)

	// RetryHorizon bounds how long a sustained stream outage stays
	// retryable. A failure that needs a fresh stream (Verdict.StreamRecreate)
	// is replayed until the first failure of its streak, the failures since
	// the last clean acknowledgement, is RetryHorizon old. From then on such
	// failures, and stream creations refused during their cooldown, are
	// Permanent, so the caller can quarantine the batch while its own retry
	// budget still has room. Zero keeps them retryable however long the
	// outage lasts, unless RetryDisabled and QuarantineEnabled are both set.
	RetryHorizon time.Duration

	// RetryDisabled declares that the caller never retries a failed batch.
	// With QuarantineEnabled also set, a failure that needs a fresh stream,
	// and a stream creation refused during its cooldown, is then Permanent
	// from the first failure of a streak, so the caller can quarantine the
	// batch instead of returning a retryable error it never replays. The
	// failed stream is still replaced, under the usual cooldown. Without
	// QuarantineEnabled it has no effect: a permanent failure would only
	// tell whatever sent the batch not to retry it, so these failures stay
	// retryable.
	RetryDisabled bool

	// QuarantineEnabled declares that the caller quarantines the rows of a
	// batch that fails permanently, instead of dropping them. A generic
	// FailedPrecondition that also fails the streak's single fresh stream
	// (Verdict.SingleRecreate) is then Permanent, so its rows reach the
	// quarantine table at once. Otherwise it stays retryable until the
	// streak outlives RetryHorizon, so a precondition that clears within
	// the batch's retry budget loses no data. Either way the writer keeps
	// the failing stream instead of recreating it. RetryDisabled takes
	// effect only with QuarantineEnabled.
	QuarantineEnabled bool

	// Now optionally replaces time.Now as the writer's clock for stream
	// recreation cooldowns, RetryHorizon, and append latency. Tests use it to
	// run long outages in virtual time.
	Now func() time.Time

	// OwnedClient instructs Writer to close its client, and every client it
	// dialed for a stream slot, when CloseContext finishes draining all stream
	// generations, constructors, and pending results. Router sets this when
	// RouterOptions.NewClient dials the clients, so eviction and shutdown never
	// leak gRPC connection pools.
	OwnedClient bool

	// recreate optionally supplies an externally owned recreation governor so a
	// destination's cooldown, single-recreate allowance, and RetryHorizon
	// survive LRU/idle writer eviction in Router.
	recreate *recreateGovernor

	// OnTransportInterrupt, when set for a writer that owns an independently
	// cancellable managedwriter.Client (such as the quarantine writer),
	// detaches and cancels that writer's whole transport when stream teardown
	// stalls past stalledRetireInterruptGrace on managedwriter's connection
	// lock. It ends every stream of the writer, so a writer whose slots each
	// own a client (see dialSlotClient) never calls it.
	OnTransportInterrupt func()

	// dialSlotClient and cancelClient, set by Router for simplex writers that
	// own their client, give every stream slot a managedwriter.Client of its
	// own, so that a stalled teardown on one slot can be interrupted without
	// touching the others. Slot 0 uses the client passed to NewWriter, whose
	// context cancelClient cancels. dialSlotClient opens the client of every
	// other slot, and of a slot whose client was interrupted, under the context
	// it is given.
	dialSlotClient func(ctx context.Context) (*managedwriter.Client, error)
	cancelClient   context.CancelFunc
}

// isolatesSlots reports whether every stream slot owns its client.
func (w *Writer) isolatesSlots() bool { return w.dialSlotClient != nil }

// UpdatedSchemaEvent describes a distinct server-reported BigQuery table schema
// update observed on an acknowledged AppendRowsResponse.
type UpdatedSchemaEvent struct {
	Table       string
	Signal      string
	Slot        int
	Version     int64
	FieldCount  int
	AddedFields []string
	Schema      *storagepb.TableSchema
	Descriptor  *descriptorpb.DescriptorProto
	ObservedAt  time.Time
}

// Observer is the delivery-critical stream telemetry surface. The exporter
// implementation records only counts and durations; no payload-derived value
// crosses this boundary.
type Observer interface {
	RecordInflightRequests(context.Context, int64)
	RecordUnresolvedResults(context.Context, int64)
	RecordAppendResultWait(context.Context, time.Duration)
	RecordTimeoutAfterDispatch(context.Context)
	RecordStreamRetirement(context.Context)
	RecordBackpressureLevel(ctx context.Context, signal, table string, level float64)
	RecordEffectiveRequestBytes(ctx context.Context, signal, table string, bytes int64)
	RecordBackpressureEvent(ctx context.Context, signal, table, trigger string)
}

// TableRef renders the fully qualified destination table path.
func (o WriterOptions) TableRef() string {
	return managedwriter.TableParentFromParts(o.Project, o.Dataset, o.Table)
}

// TableID renders the BigQuery-style project.dataset.table identifier used in
// diagnostics.
func (o WriterOptions) TableID() string {
	return fmt.Sprintf("%s.%s.%s", o.Project, o.Dataset, o.Table)
}

// streamFactory creates a managed stream. Swapped out in tests.
type streamFactory func(ctx context.Context, opts ...managedwriter.WriterOption) (stream, error)

// stream is the slice of ManagedStream the writer depends on.
type stream interface {
	AppendRows(ctx context.Context, data [][]byte, opts ...managedwriter.AppendOption) (appendResult, error)
	Close() error
}

// appendResult is the slice of AppendResult the writer depends on.
type appendResult interface {
	Ready() <-chan struct{}
	GetResult(ctx context.Context) (int64, error)
	FullResponse(ctx context.Context) (*storagepb.AppendRowsResponse, error)
}

// Writer owns a pool of default-stream ManagedStream slots per destination table.
type Writer struct {
	opts        WriterOptions
	factory     streamFactory
	ownedClient io.Closer
	lifetimeCtx context.Context
	ownedCtx    context.Context
	ownedCancel context.CancelFunc
	multiplexed bool
	// dialSlotClient is WriterOptions.dialSlotClient when every slot owns its
	// client, and nil otherwise.
	dialSlotClient func(ctx context.Context) (*managedwriter.Client, error)

	// sharedRetireMu serializes shared-connection retirement when a caller
	// constructs a multiplexed managedwriter.Client with StreamPoolSize > 1.
	sharedRetireMu sync.Mutex

	// mu guards writer-wide lifecycle (closed, cancelDone, closeDone, closeErr,
	// ownedCtx, ownedCancel, slots) and the pool-wide in-flight byte budget
	// (inflightBytes, byteSignal). It is never held at the same time as any
	// slot.mu.
	mu            sync.Mutex
	slots         []*streamSlot
	nextSlot      atomic.Uint64
	inflightBytes int
	byteSignal    chan struct{}
	closed        bool
	cancelDone    chan struct{}
	closeDone     chan struct{}
	closeErr      error

	// descriptorWireBytes caches proto.Size(opts.Descriptor) once in NewWriter
	// so Append and envelopeOverheadBytes never re-walk the immutable protobuf
	// descriptor on the hot path.
	descriptorWireBytes       int
	descriptorWireBytesCached bool

	appendWG      sync.WaitGroup
	constructorWG sync.WaitGroup
	drainWG       sync.WaitGroup
	teardownWG    sync.WaitGroup

	// schemaMu serializes distinct AppendRowsResponse.UpdatedSchema transitions.
	// It is only acquired on the rare path when a new, non-duplicate
	// UpdatedSchema arrives and is never held alongside mu or slot.mu.
	schemaMu               sync.Mutex
	latestSchema           atomic.Pointer[updatedSchemaState]
	rawSchemaNotifications atomic.Int64

	// recreate optionally points to a Router-owned per-destination governor so
	// recreation history survives writer eviction. When nil, w.gov() returns
	// the embedded inline recreateGovernor below.
	recreate *recreateGovernor
	recreateGovernor

	// Test-only synchronization hooks; nil in production.
	beforeAcquireSlotStream func(*streamSlot)
	onSlotWait              func()
}

// recreateGovernor holds the stream recreation governor state for one logical
// destination. Static Writers use their embedded inline instance; Routed
// Writers share a Router-owned instance keyed by DestinationKey so eviction
// never resets an active outage streak or RetryHorizon.
type recreateGovernor struct {
	// recreateMu guards the stream recreation governor state below (see
	// immediateStreamRecreates). It may be acquired while holding a slot.mu,
	// and nothing is acquired while it is held.
	recreateMu sync.Mutex
	// consecutiveRecreateFailures counts the counted failures of the current
	// streak, recreateNotBefore is the earliest time a stream creation may
	// start, and recreateOutageSince is when the streak's first failure
	// happened.
	consecutiveRecreateFailures int
	recreateNotBefore           time.Time
	recreateOutageSince         time.Time
	// recreateEpoch advances with every counted failure, and when an
	// uncounted generic FailedPrecondition claims the streak's single fresh
	// stream. Each stream generation records the epoch at which its creation
	// was admitted. recreateStreakID advances whenever a fresh streak begins.
	recreateEpoch    uint64
	recreateStreakID uint64
	// recreateLabel is the label of the streak's latest recreate-governed
	// failure, which refused creations report.
	recreateLabel string
	// singleRecreateSpent records that a generic FailedPrecondition has used
	// the streak's single fresh stream, granted at singleRecreateEpoch, and
	// singleRecreateExhausted that a stream created since failed the same way.
	singleRecreateSpent     bool
	singleRecreateEpoch     uint64
	singleRecreateExhausted bool
	// recreateLastSingle records that the streak's latest recreate-governed
	// failure was a generic FailedPrecondition (Verdict.SingleRecreate).
	recreateLastSingle bool
	// recreateProbeInFlight records that a slot is creating the streak's
	// probe, the one creation admitted at a time once the streak is past its
	// immediate recreations or has exhausted its single fresh stream. The
	// creation clears it when its factory call returns.
	recreateProbeInFlight bool
	// recreateRefusalLoggedFor, recreateHorizonLogged, singleRecreateLogged
	// and recreateRetryDisabledLogged keep each governor warning to one per
	// cooldown window or streak.
	recreateRefusalLoggedFor    time.Time
	recreateHorizonLogged       bool
	singleRecreateLogged        bool
	recreateRetryDisabledLogged bool
	// recreateStreak is set while consecutiveRecreateFailures > 0. The
	// governor refuses no stream creation outside a streak, so neither a clean
	// acknowledgement nor slot selection takes recreateMu then.
	recreateStreak atomic.Bool
}

func (w *Writer) gov() *recreateGovernor {
	if w.recreate != nil {
		return w.recreate
	}
	return &w.recreateGovernor
}

type updatedSchemaState struct {
	schema      *storagepb.TableSchema
	descriptor  *descriptorpb.DescriptorProto
	version     int64
	addedFields []string
	observedAt  time.Time
	slotIndex   int
}

const maxActiveStreamGenerations = 2

var (
	// ErrAttemptEndedBeforeSend is wrapped around the context error of an
	// Append whose context ended before any of its rows were handed to a
	// stream, for example while it waited for a writer, for its client or
	// stream to open, or for a free dispatch window. An Append that sent even
	// one request never returns it.
	ErrAttemptEndedBeforeSend = errors.New("attempt ended before any rows were sent")

	errStreamRetired = errors.New("write stream generation is retired")
	errWriterClosed  = errors.New("writer is closed")
)

// isContextStoppedError reports whether err indicates work stopped by a context
// cancellation or deadline, whether represented as a standard context error or
// as a gRPC Canceled / DeadlineExceeded status.
func isContextStoppedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	s, ok := status.FromError(err)
	return ok && (s.Code() == codes.Canceled || s.Code() == codes.DeadlineExceeded)
}

// MarkEndedBeforeSend wraps err in ErrAttemptEndedBeforeSend when ctx, the
// attempt's context, has ended and err reports work stopped by a context. It
// returns every other error unchanged. Callers use it only for an attempt that
// has sent nothing.
//
// err need not match ctx.Err(). Work that runs under a context of its own, such
// as a client dial or a shared payload upload, is canceled when the attempt's
// deadline passes and so reports context.Canceled (or gRPC codes.Canceled). The
// result reports how the attempt itself ended as well.
func MarkEndedBeforeSend(ctx context.Context, err error) error {
	if ctx == nil || !isContextStoppedError(err) {
		return err
	}
	ended := ctx.Err()
	if ended == nil {
		// On a loaded machine the timer can lag the deadline by milliseconds,
		// and some callers compare the clock instead of waiting for it.
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > 0 {
			return err
		}
		ended = context.DeadlineExceeded
	}
	if !errors.Is(err, ended) {
		err = fmt.Errorf("%w: %w", ended, err)
	}
	return fmt.Errorf("%w: %w", ErrAttemptEndedBeforeSend, err)
}

type streamCreation struct {
	done   chan struct{}
	err    error
	cancel context.CancelFunc
	// aborted is stored before cancel() is called so settleStreamCreation can
	// distinguish an internal abort from a backend cancellation without taking
	// slot.mu.
	aborted   atomic.Bool
	completed bool
	// verdict classifies err when the factory itself failed. The other
	// creation errors (errWriterClosed, errStreamRetired, the lifecycle
	// context's error) are classified before it is consulted.
	verdict         Verdict
	singleExhausted bool
	// recreateEpoch is the writer's recreation epoch when this creation was
	// admitted, and probe whether the governor admitted it as the streak's
	// probe. Neither ever changes.
	recreateEpoch uint64
	probe         bool
}

// streamSlot owns one independent default-stream lifecycle and flow window.
type streamSlot struct {
	index    int
	ownedCtx context.Context
	pending  atomic.Int64

	// mu guards this slot's stream lifecycle (ms, creation, generationSignal,
	// activeGenerations, retiring, closed, transport, closing) and every
	// streamGeneration created on it. It is never held at the same time as
	// Writer.mu.
	mu                sync.Mutex
	ms                *streamGeneration
	creation          *streamCreation
	generationSignal  chan struct{}
	activeGenerations int
	retiring          bool
	closed            bool

	// transport is the client this slot owns when the writer isolates its
	// slots. It is nil until the slot first needs one, and again after an
	// interrupt.
	transport *slotTransport
	// closing is set while a generation's stream closes on transport. No other
	// stream opens on the slot meanwhile, so an interrupt can only reach the
	// stream that is closing.
	closing *transportClose
}

// slotTransport is a managedwriter.Client owned by one stream slot, with the
// cancellation of the context it was dialed under. Only that context ends a send
// blocked on HTTP/2 flow control, and canceling it ends every stream of the
// client.
type slotTransport struct {
	client *managedwriter.Client
	cancel context.CancelFunc
}

func (t *slotTransport) close() error {
	defer t.cancel()
	return t.client.Close()
}

// transportClose tracks one stream closing on its slot's transport.
type transportClose struct {
	done        chan struct{}
	interrupted bool
}

// slotDialError marks a stream creation that failed because its slot could not
// open a client, which is classified like any other client creation failure
// rather than as an append error.
type slotDialError struct{ err error }

func (e *slotDialError) Error() string { return e.err.Error() }
func (e *slotDialError) Unwrap() error { return e.err }

// streamGeneration binds an append result to the exact stream that dispatched
// it. Pointer identity is the generation token: a late failure can retire this
// generation only while it is still its slot's current stream.
type streamGeneration struct {
	stream
	slot *streamSlot
	// transport is the slot-owned client the stream runs on, or nil when the
	// writer's slots share one. It never changes.
	transport      *slotTransport
	createCancel   context.CancelFunc
	users          int
	pending        int
	unresolved     int
	unresolvedDone chan struct{}
	dispatched     int
	slotSignal     chan struct{}
	retired        bool
	slotHeld       bool
	retiredDone    chan struct{}
	// recreateEpoch is the recreation epoch at which this generation's
	// creation was admitted. It never changes.
	recreateEpoch uint64

	teardownMu            sync.Mutex
	teardownStarted       bool
	teardownCompleted     bool
	teardownDeferredBytes int
	teardownDone          chan struct{}
}

// clientUsesMultiplexing reports whether client was constructed with
// managedwriter.WithMultiplexing(). Dedicated (simplex) stream pools do not
// share an underlying connection across ManagedStreams, so retiring one slot
// must never tear down sibling slots.
func clientUsesMultiplexing(client *managedwriter.Client) bool {
	if client == nil {
		return false
	}
	v := reflect.ValueOf(client)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return false
	}
	cfg := v.Elem().FieldByName("cfg")
	if !cfg.IsValid() || cfg.Kind() != reflect.Pointer || cfg.IsNil() {
		return false
	}
	useMultiplex := cfg.Elem().FieldByName("useMultiplex")
	return useMultiplex.IsValid() && useMultiplex.Kind() == reflect.Bool && useMultiplex.Bool()
}

// NewWriter builds a writer whose managed streams retain lifetimeCtx for their
// entire component lifetime.
func NewWriter(
	lifetimeCtx context.Context, client *managedwriter.Client, opts WriterOptions,
) *Writer {
	var multiplexed bool
	if opts.Multiplexed != nil {
		multiplexed = *opts.Multiplexed
	} else {
		multiplexed = clientUsesMultiplexing(client)
	}
	var descriptorWireBytes int
	if opts.Descriptor != nil {
		descriptorWireBytes = descriptorProtoSize(opts.Descriptor)
	}
	isolated := opts.dialSlotClient != nil && opts.cancelClient != nil &&
		opts.OwnedClient && client != nil && !multiplexed
	var ownedClient io.Closer
	if opts.OwnedClient && client != nil && !isolated {
		ownedClient = client
	}
	w := &Writer{
		opts:                      opts,
		ownedClient:               ownedClient,
		lifetimeCtx:               lifetimeCtx,
		multiplexed:               multiplexed,
		descriptorWireBytes:       descriptorWireBytes,
		descriptorWireBytesCached: true,
		recreate:                  opts.recreate,
		factory:                   managedStreamFactory(client),
	}
	w.ensureSlotsLocked()
	if isolated {
		w.dialSlotClient = opts.dialSlotClient
		w.slots[0].transport = &slotTransport{client: client, cancel: opts.cancelClient}
	}
	return w
}

// managedStreamFactory opens streams on client.
func managedStreamFactory(client *managedwriter.Client) streamFactory {
	return func(ctx context.Context, opts ...managedwriter.WriterOption) (stream, error) {
		ms, err := client.NewManagedStream(ctx, opts...)
		if err != nil {
			return nil, err
		}
		return realStream{ms}, nil
	}
}

func (w *Writer) ensureSlotsLocked() []*streamSlot {
	if len(w.slots) == 0 {
		n := max(1, w.opts.StreamPoolSize)
		w.slots = make([]*streamSlot, n)
		for i := range n {
			w.slots[i] = &streamSlot{
				index:  i,
				closed: w.closed,
			}
		}
	}
	return w.slots
}

// writerOptions renders the managedwriter configuration for this destination.
func (w *Writer) writerOptions() []managedwriter.WriterOption {
	return []managedwriter.WriterOption{
		// The default stream is offset-free: at-least-once, no connection or
		// offset bookkeeping.
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithDestinationTable(w.opts.TableRef()),
		managedwriter.WithSchemaDescriptor(w.opts.Descriptor),
		managedwriter.WithMaxInflightRequests(w.opts.MaxInflightRequests),
		managedwriter.WithMaxInflightBytes(w.opts.MaxInflightBytes),
		managedwriter.WithTraceID(w.opts.TraceID),

		// Set explicitly even though write retries are already off by
		// default: retry ownership is a contract and must not depend on a
		// library default. managedwriter owns connection recovery only;
		// exporterhelper owns append replay. Two retriers would multiply
		// attempts and break the duplicate bound.
		managedwriter.EnableWriteRetries(false),
	}
}

// slotReadiness describes how soon a slot can take a dispatch.
type slotReadiness int

const (
	// slotBlocked cannot take a dispatch now: it is closed or retiring, every
	// generation slot is held by a stream that is still draining, or its live
	// stream has no free dispatch window.
	slotBlocked slotReadiness = iota
	// slotCold has no stream and none being created, but may start one.
	slotCold
	// slotCreating has no stream yet; one is being created.
	slotCreating
	// slotLive has a live stream with a free dispatch window.
	slotLive
)

func slotReadinessAndCreation(slot *streamSlot, effectiveInflight int) (slotReadiness, *streamCreation) {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	switch {
	case slot.closed || slot.retiring:
		return slotBlocked, nil
	case slot.ms != nil:
		if slot.ms.retired || slot.ms.dispatched >= effectiveInflight {
			return slotBlocked, nil
		}
		return slotLive, nil
	case slot.activeGenerations >= maxActiveStreamGenerations:
		return slotBlocked, nil
	case slot.creation != nil:
		return slotCreating, slot.creation
	default:
		return slotCold, nil
	}
}

func slotReadinessOf(slot *streamSlot, effectiveInflight int) slotReadiness {
	readiness, _ := slotReadinessAndCreation(slot, effectiveInflight)
	return readiness
}

// slotHasOpenWindow reports whether slot can take a dispatch now, or can start
// a stream that will.
func slotHasOpenWindow(slot *streamSlot, effectiveInflight int) bool {
	return slotReadinessOf(slot, effectiveInflight) != slotBlocked
}

// nextSlotStart returns the index at which the next sub-request begins its
// scan for a slot. The start rotates so equally loaded slots take turns.
func (w *Writer) nextSlotStart(slotCount int) int {
	if slotCount <= 1 {
		return 0
	}
	return int((w.nextSlot.Add(1) - 1) % uint64(slotCount))
}

// anyLiveSlot reports whether some slot has a live stream with a free
// dispatch window.
func anyLiveSlot(slots []*streamSlot, effectiveInflight int) bool {
	for _, s := range slots {
		if slotReadinessOf(s, effectiveInflight) == slotLive {
			return true
		}
	}
	return false
}

// slotHoldsLiveStream reports whether slot holds a live stream, whether or
// not its dispatch window is free.
func slotHoldsLiveStream(slot *streamSlot) bool {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	return !slot.closed && !slot.retiring && slot.ms != nil && !slot.ms.retired
}

// anyLiveStream reports whether some slot holds a live stream, whether or
// not its dispatch window is free.
func anyLiveStream(slots []*streamSlot) bool {
	for _, s := range slots {
		if slotHoldsLiveStream(s) {
			return true
		}
	}
	return false
}

// selectSlot picks the slot for the next sub-request. Scanning from start, it
// takes the first slot that can accept a dispatch and has nothing pending, and
// otherwise the open slot with the fewest pending requests. Equally loaded
// slots therefore take turns, and a pool that has just been created fills
// evenly instead of piling onto its first stream.
//
// A slot whose stream is still being created counts as open only when no slot
// has a live stream with a free window, or when it is waitOn: the slot whose
// creation the caller itself started and may now wait for. Routing any other
// caller into it would park that sub-request behind a stream that may not
// exist before the attempt ends while healthy slots go unused. A slot with no
// stream and no creation stays attractive, because selecting it is what starts
// its creation (see acquireSlotStream).
//
// That changes while the stream recreation governor refuses new streams and
// some slot holds a live stream. A slot without one could then only return
// the refusal, failing a batch that the live stream could take. So every slot
// without a live stream, including one whose stream another caller is
// creating, ranks below every slot holding one, even a slot whose window is
// full: the caller drains its own requests or waits for that window, as it
// would on a single-slot pool. waitOn still counts as open. With no live
// stream in the pool, a cold slot stays open so its creation is refused or
// admitted as the streak's probe, while another caller's in-flight probe ranks
// below cold slots so waiting callers get the refusal instead of parking behind
// it.
func (w *Writer) selectSlot(
	slots []*streamSlot, start int, waitOn *streamCreation,
) *streamSlot {
	if len(slots) == 1 {
		return slots[0]
	}
	// Slots rank by how soon they can take the sub-request, and among equals
	// the slot with fewer pending requests wins.
	const (
		// rankStreamless has no live stream while the governor refuses new
		// ones, so it could only return the refusal.
		rankStreamless = iota
		// rankWaiting cannot take a dispatch now.
		rankWaiting
		// rankOpen can take a dispatch now, or start the stream that will.
		rankOpen
	)
	effectiveInflight := w.EffectiveMaxInflightRequests()
	var liveKnown, anyLive, govKnown, govRefused, hasLive bool
	rank := func(s *streamSlot) int {
		readiness, creation := slotReadinessAndCreation(s, effectiveInflight)
		if readiness == slotLive || (readiness == slotCreating && waitOn != nil && creation == waitOn) {
			return rankOpen
		}
		if !govKnown {
			govRefused = w.creationsRefused()
			if govRefused {
				hasLive = anyLiveStream(slots)
			}
			govKnown = true
		}
		if govRefused && hasLive {
			if readiness == slotBlocked && slotHoldsLiveStream(s) {
				return rankWaiting
			}
			return rankStreamless
		}
		switch readiness {
		case slotCold:
			return rankOpen
		case slotCreating:
			if govRefused {
				return rankWaiting
			}
			if !liveKnown {
				anyLive, liveKnown = anyLiveSlot(slots, effectiveInflight), true
			}
			if !anyLive {
				return rankOpen
			}
		}
		return rankWaiting
	}
	best := slots[start]
	bestRank := rank(best)
	bestPending := best.pending.Load()
	if bestRank == rankOpen && bestPending == 0 {
		return best
	}
	for i := 1; i < len(slots); i++ {
		cand := slots[(start+i)%len(slots)]
		candRank := rank(cand)
		candPending := cand.pending.Load()
		if candRank > bestRank || (candRank == bestRank && candPending < bestPending) {
			best, bestRank, bestPending = cand, candRank, candPending
			if bestRank == rankOpen && bestPending == 0 {
				break
			}
		}
	}
	return best
}

// ensureSlotStream returns the live stream generation for slot, creating it on
// first use.
//
// managedwriter retains the stream-construction context. It must therefore be
// the component-owned lifetime context, never an exporterhelper attempt
// context that is canceled as soon as one Consume call returns.
func (w *Writer) ensureSlotStream(
	ctx context.Context, slot *streamSlot,
) (*streamGeneration, error) {
	gen, _, err := w.acquireSlotStream(ctx, slot, true)
	if err != nil {
		var refusal *recreateRefusal
		if errors.As(err, &refusal) {
			w.logRecreateRefusal(refusal)
		}
	}
	return gen, err
}

// acquireSlotStream returns the live stream generation for slot, starting
// creation when a generation slot is free.
//
// When waitForGenerationSlot is false the call never blocks. A slot without a
// live generation starts creating one if it may, and the call returns
// (nil, creation, nil) — where creation is the active *streamCreation if one is
// in progress — rather than waiting on that creation or on a generation slot
// held by a draining retired stream, so a caller with in-flight work drains one
// result and reselects. Waiting would leave those results unread past the
// attempt deadline, where an acknowledgement is indistinguishable from a lost
// one. The creation belongs to the slot, not to the caller: it outlives the
// call and is reused by whoever needs the slot next.
//
// Starting a creation is subject to the stream recreation governor. While it
// refuses, the call returns the refusal, whether or not it would have waited.
func (w *Writer) acquireSlotStream(
	ctx context.Context, slot *streamSlot, waitForGenerationSlot bool,
) (*streamGeneration, *streamCreation, error) {
	for {
		slot.mu.Lock()
		if slot.closed {
			slot.mu.Unlock()
			return nil, nil, errWriterClosed
		}
		if err := ctx.Err(); err != nil {
			slot.mu.Unlock()
			return nil, nil, err
		}
		if !slot.retiring && slot.ms != nil {
			gen := slot.ms
			gen.users++
			slot.mu.Unlock()
			return gen, nil, nil
		}

		if !slot.retiring && slot.creation == nil && slot.activeGenerations < maxActiveStreamGenerations {
			admission, refusal := w.admitStreamCreation()
			if refusal != nil {
				slot.mu.Unlock()
				return nil, nil, refusal
			}
			w.startSlotStreamCreationLocked(slot, admission)
		}
		if !waitForGenerationSlot {
			var creation *streamCreation
			if !slot.retiring {
				creation = slot.creation
			}
			slot.mu.Unlock()
			return nil, creation, nil
		}
		if !slot.retiring && slot.creation != nil {
			creation := slot.creation
			done := creation.done
			slot.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-done:
				slot.mu.Lock()
				err, verdict, singleExhausted := creation.err, creation.verdict, creation.singleExhausted
				slot.mu.Unlock()
				if err != nil {
					if errors.Is(err, errStreamRetired) {
						continue
					}
					return nil, nil, &streamCreationError{
						table: w.opts.TableID(), verdict: verdict, singleExhausted: singleExhausted, err: err,
					}
				}
				continue
			}
		}

		signal := slot.generationSignalLocked()
		slot.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-signal:
		}
	}
}

func (s *streamSlot) abortStreamCreationLocked(err error) {
	c := s.creation
	if c == nil || c.completed {
		return
	}
	c.aborted.Store(true)
	c.completed = true
	c.err = err
	s.creation = nil
	s.activeGenerations--
	if c.cancel != nil {
		c.cancel()
	}
	close(c.done)
	s.notifyGenerationChangeLocked()
}

func (w *Writer) startSlotStreamCreationLocked(slot *streamSlot, admission streamAdmission) {
	ownedCtx := slot.ownedCtx
	if ownedCtx == nil {
		ownedCtx = context.Background()
	}
	createCtx, createCancel := context.WithCancel(ownedCtx)
	creation := &streamCreation{
		done:          make(chan struct{}),
		cancel:        createCancel,
		recreateEpoch: admission.epoch,
		probe:         admission.probe,
	}
	slot.creation = creation
	slot.activeGenerations++
	w.constructorWG.Add(1)
	go func() {
		defer w.constructorWG.Done()
		ms, transport, err := w.openSlotStream(createCtx, slot)
		// Settle with the governor before taking slot.mu and checking for an
		// abort: a failure counts and a probe makes way for the next creation
		// even when the slot no longer waits for this one.
		verdict, singleExhausted := w.settleStreamCreation(creation, err)
		var (
			discard      stream
			cancelCreate bool
		)

		slot.mu.Lock()
		if creation.aborted.Load() || creation.completed {
			slot.mu.Unlock()
			createCancel()
			if ms != nil {
				_ = ms.Close()
			}
			return
		}
		creation.completed = true
		switch {
		case err != nil:
			creation.err = err
			creation.verdict = verdict
			creation.singleExhausted = singleExhausted
			slot.activeGenerations--
			cancelCreate = true
		case slot.closed || slot.retiring || ownedCtx.Err() != nil:
			discard = ms
			cancelCreate = true
			creation.err = errWriterClosed
			if slot.retiring && !slot.closed {
				creation.err = errStreamRetired
			} else if ctxErr := ownedCtx.Err(); ctxErr != nil {
				creation.err = ctxErr
			}
			slot.activeGenerations--
		default:
			slot.ms = &streamGeneration{
				stream:        ms,
				slot:          slot,
				transport:     transport,
				createCancel:  createCancel,
				slotHeld:      true,
				retiredDone:   make(chan struct{}),
				recreateEpoch: creation.recreateEpoch,
				teardownDone:  make(chan struct{}),
			}
		}
		if slot.creation == creation {
			slot.creation = nil
		}
		close(creation.done)
		slot.notifyGenerationChangeLocked()
		slot.mu.Unlock()

		if cancelCreate {
			createCancel()
		}
		if discard != nil {
			_ = discard.Close()
		}
	}()
}

// openSlotStream opens slot's next stream, on the slot's own client when the
// writer isolates its slots.
func (w *Writer) openSlotStream(
	ctx context.Context, slot *streamSlot,
) (stream, *slotTransport, error) {
	if !w.isolatesSlots() {
		ms, err := w.factory(ctx, w.writerOptions()...)
		return ms, nil, err
	}
	transport, err := w.acquireSlotTransport(ctx, slot)
	if err != nil {
		return nil, nil, err
	}
	ms, err := managedStreamFactory(transport.client)(ctx, w.writerOptions()...)
	return ms, transport, err
}

// acquireSlotTransport returns the client slot owns, dialing one if it has none.
// It first waits for a stream still closing on the slot: until that settles, the
// client may yet be interrupted, and dialing another would hold more
// connections than the destination has slots. The wait is bounded by
// stalledRetireInterruptGrace. A slot creates one stream at a time, so nothing
// else installs a transport meanwhile.
func (w *Writer) acquireSlotTransport(ctx context.Context, slot *streamSlot) (*slotTransport, error) {
	slot.mu.Lock()
	for slot.closing != nil {
		done := slot.closing.done
		slot.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		slot.mu.Lock()
	}
	transport := slot.transport
	slot.mu.Unlock()
	if transport != nil {
		return transport, nil
	}

	// The client outlives this stream, so its context descends from the
	// writer's, and ctx ends only the dial.
	parent := w.lifetimeCtx
	if parent == nil {
		parent = context.Background()
	}
	clientCtx, cancel := context.WithCancel(parent)
	stopDialCancel := context.AfterFunc(ctx, cancel)
	client, err := w.dialSlotClient(clientCtx)
	if !stopDialCancel() && err == nil {
		err = ctx.Err()
	}
	if err == nil && client == nil {
		err = errors.New("no client for stream slot")
	}
	if err != nil {
		cancel()
		if client != nil {
			_ = client.Close()
		}
		return nil, &slotDialError{err: err}
	}
	transport = &slotTransport{client: client, cancel: cancel}
	slot.mu.Lock()
	slot.transport = transport
	slot.mu.Unlock()
	return transport, nil
}

func (w *Writer) ownedContextLocked() context.Context {
	if w.ownedCtx == nil {
		parent := w.lifetimeCtx
		if parent == nil {
			parent = context.Background()
		}
		w.ownedCtx, w.ownedCancel = context.WithCancel(parent)
	}
	return w.ownedCtx
}

func (s *streamSlot) generationSignalLocked() <-chan struct{} {
	if s.generationSignal == nil {
		s.generationSignal = make(chan struct{})
	}
	return s.generationSignal
}

func (s *streamSlot) notifyGenerationChangeLocked() {
	if s.generationSignal != nil {
		close(s.generationSignal)
		s.generationSignal = nil
	}
}

// beginAppend prevents shutdown from starting a Wait while a new append can
// still register work. The WaitGroup Add happens under the same lock that
// closes the writer, so Close's Wait cannot race an Add from a new call.
func (w *Writer) beginAppend() ([]*streamSlot, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, errWriterClosed
	}
	ctx := w.ownedContextLocked()
	slots := w.ensureSlotsLocked()
	for _, slot := range slots {
		if slot.ownedCtx == nil {
			slot.ownedCtx = ctx
		}
	}
	w.appendWG.Add(1)
	return slots, nil
}

// trackResult keeps terminal ownership after an attempt context expires.
// managedwriter's GetResult only reports that caller cancellation; it does not
// make the underlying AppendResult terminal. This waiter lives until the
// result resolves or Writer.Close cancels the component lifecycle context.
func (w *Writer) trackResult(
	slot *streamSlot, gen *streamGeneration, reqBytes int, res appendResult, started time.Time,
) {
	w.drainWG.Add(1)
	slot.mu.Lock()
	gen.unresolved++
	slot.mu.Unlock()
	w.mu.Lock()
	ctx := w.ownedCtx
	w.mu.Unlock()
	w.observeUnresolved(1)
	go func() {
		defer w.drainWG.Done()
		var releaseOnce sync.Once
		release := func() {
			releaseOnce.Do(func() {
				w.observeInflight(-1)
				w.observeUnresolved(-1)
				w.observeResultWait(started)
				w.releaseResult(slot, gen, reqBytes)
				slot.mu.Lock()
				gen.unresolved--
				if gen.unresolved == 0 && gen.unresolvedDone != nil {
					close(gen.unresolvedDone)
					gen.unresolvedDone = nil
				}
				slot.mu.Unlock()
			})
		}
		defer release()

		resp, rerr := res.FullResponse(ctx)
		release()
		if rerr == nil && len(resp.GetRowErrors()) == 0 {
			// A late acknowledgement still proves the stream works.
			w.noteRecreateSuccess()
			if updated := resp.GetUpdatedSchema(); updated != nil {
				w.observeUpdatedSchema(gen, updated)
			}
		}
	}()
}

func (g *streamGeneration) teardownDoneLocked() chan struct{} {
	if g.teardownDone == nil {
		g.teardownDone = make(chan struct{})
	}
	return g.teardownDone
}

func (w *Writer) startGenerationTeardownLocked(gen *streamGeneration) {
	markGenerationRetiredLocked(gen)
	gen.teardownMu.Lock()
	_ = gen.teardownDoneLocked()
	if !gen.teardownStarted {
		gen.teardownStarted = true
		w.teardownWG.Add(1)
	}
	gen.teardownMu.Unlock()
}

func (w *Writer) completeGenerationTeardown(gen *streamGeneration) {
	if gen == nil {
		return
	}
	if gen.createCancel != nil {
		gen.createCancel()
	}
	gen.teardownMu.Lock()
	_ = gen.teardownDoneLocked()
	var (
		deferred  int
		started   bool
		completed bool
	)
	if !gen.teardownCompleted {
		gen.teardownCompleted = true
		deferred = gen.teardownDeferredBytes
		gen.teardownDeferredBytes = 0
		started = gen.teardownStarted
		completed = true
		close(gen.teardownDone)
	}
	gen.teardownMu.Unlock()
	if deferred > 0 {
		w.releaseBytes(deferred)
	}
	if completed && started {
		w.teardownWG.Done()
	}
}

func (w *Writer) waitGenerationTeardown(ctx context.Context, gen *streamGeneration) {
	if gen == nil || ctx.Err() != nil {
		return
	}
	gen.teardownMu.Lock()
	if !gen.teardownStarted || gen.teardownCompleted {
		gen.teardownMu.Unlock()
		return
	}
	done := gen.teardownDoneLocked()
	gen.teardownMu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// stalledRetireInterruptGrace bounds how long stream retirement or shutdown
// waits for managedwriter.ManagedStream.Close before breaking the transport
// under it. A send that has exhausted its HTTP/2 flow-control credit holds the
// connection lock Close needs, and only the client's context ends that send.
//
// A Close that is not blocked returns at once, so the grace only has to outlast
// a process that is not being scheduled. It spans several 100 ms CPU quota
// periods, because a container can be throttled for most of each one, and stays
// short enough that a caller stuck behind a blocked send soon gets its result.
const stalledRetireInterruptGrace = 500 * time.Millisecond

// armWriterInterrupt schedules OnTransportInterrupt for a teardown that is
// about to start, and returns the function that calls it off. A writer that
// isolates its slots breaks only the closing slot's transport instead (see
// closeGeneration).
func (w *Writer) armWriterInterrupt() (disarm func()) {
	interrupt := w.opts.OnTransportInterrupt
	if interrupt == nil || w.isolatesSlots() {
		return func() {}
	}
	timer := time.AfterFunc(stalledRetireInterruptGrace, interrupt)
	return func() { timer.Stop() }
}

// beginTransportCloseLocked records that gen, just detached from s, is about to
// close on the slot's transport.
func (s *streamSlot) beginTransportCloseLocked(gen *streamGeneration) {
	if gen.transport != nil {
		s.closing = &transportClose{done: make(chan struct{})}
	}
}

// interruptTransport breaks transport under the stream closing on it as c. It
// does nothing once that close has settled, because the slot's next stream may
// already be using the transport.
func (s *streamSlot) interruptTransport(transport *slotTransport, c *transportClose) {
	s.mu.Lock()
	if s.closing != c {
		s.mu.Unlock()
		return
	}
	c.interrupted = true
	s.transport = nil
	s.mu.Unlock()
	transport.cancel()
}

// closeGeneration closes a detached generation's stream. When the stream runs on
// a client its slot owns and the close stalls, it interrupts that client alone
// and closes it, leaving the slot to dial another.
func (w *Writer) closeGeneration(gen *streamGeneration) error {
	if gen.transport == nil {
		return gen.Close()
	}
	slot, transport := gen.slot, gen.transport
	slot.mu.Lock()
	closing := slot.closing
	slot.mu.Unlock()

	timer := time.AfterFunc(stalledRetireInterruptGrace, func() {
		slot.interruptTransport(transport, closing)
	})
	err := gen.Close()
	timer.Stop()

	slot.mu.Lock()
	if closing.interrupted {
		// Release the connection before the slot may dial its replacement.
		slot.mu.Unlock()
		_ = transport.close()
		slot.mu.Lock()
	}
	slot.closing = nil
	close(closing.done)
	slot.mu.Unlock()
	return err
}

// closeTransport closes the client the slot still owns, if any.
func (s *streamSlot) closeTransport() error {
	s.mu.Lock()
	transport := s.transport
	s.transport = nil
	s.mu.Unlock()
	if transport == nil {
		return nil
	}
	return transport.close()
}

func (w *Writer) closeGenerationsWithInterrupt(gens ...*streamGeneration) {
	if len(gens) == 0 {
		return
	}
	defer w.armWriterInterrupt()()
	for _, g := range gens {
		_ = w.closeGeneration(g)
	}
}

func (w *Writer) retireSlotGeneration(slot *streamSlot, gen *streamGeneration) {
	if slot == nil || gen == nil {
		return
	}
	slot.mu.Lock()
	if slot.ms != gen {
		slot.mu.Unlock()
		return
	}
	slot.ms = nil
	slot.beginTransportCloseLocked(gen)
	w.startGenerationTeardownLocked(gen)
	slot.releaseGenerationSlotLocked(gen)
	slot.notifyGenerationChangeLocked()
	slot.mu.Unlock()
	w.closeGenerationsWithInterrupt(gen)
	w.completeGenerationTeardown(gen)
	if w.opts.Observer != nil {
		w.opts.Observer.RecordStreamRetirement(context.Background())
	}
}

// sharedRetireDrainTimeout bounds how long retireSharedMultiplexedPool waits
// for tracked unresolved results after detaching all slots before releasing
// slot creation so a permanently hung RPC cannot deadlock future appends.
var sharedRetireDrainTimeout = 5 * time.Second

func (w *Writer) generationUnresolved(slot *streamSlot, gen *streamGeneration) int {
	if slot == nil || gen == nil {
		return 0
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()
	return gen.unresolved
}

// retireStream tears down gen only if it is still current on its slot. Another
// append on this slot may already have retired gen and installed a replacement;
// a late result from the old generation must not close that replacement.
//
// On a dedicated (simplex) stream pool (!w.multiplexed), each slot owns an
// independent connection and retireStream closes only slot's generation.
//
// When a caller constructs a managedwriter.Client with WithMultiplexing() and
// StreamPoolSize > 1, closing one slot's ManagedStream detaches that slot from
// multiConn without closing multiConn while sibling slots remain attached, and
// a concurrent replacement stream created before all siblings detach would
// attach to the same stalled multiConn. retireSharedMultiplexedPool therefore
// quiesces replacement creation across all slots, detaches and closes every
// attached slot together so multiConn closes, and releases the barrier once
// tracked unresolved results on the retired generation finish draining.
func (w *Writer) retireStream(slot *streamSlot, gen *streamGeneration) {
	if slot == nil || gen == nil {
		return
	}
	if !w.multiplexed {
		w.retireSlotGeneration(slot, gen)
		return
	}
	w.mu.Lock()
	slots := w.ensureSlotsLocked()
	w.mu.Unlock()
	if len(slots) <= 1 {
		w.retireSlotGeneration(slot, gen)
		return
	}
	w.retireSharedMultiplexedPool(slots, slot, gen)
}

// retirementTearsDown reports whether retiring gen now would cut off one of
// the requests in inflight. A shared multiplexed pool of more than one slot
// retires every slot's stream together.
func (w *Writer) retirementTearsDown(gen *streamGeneration, inflight []pendingAppend, slots int) bool {
	if w.multiplexed && slots > 1 {
		return len(inflight) > 0
	}
	for _, p := range inflight {
		if p.gen == gen {
			return true
		}
	}
	return false
}

func (w *Writer) waitGenerationUnresolved(
	ctx context.Context, deadline time.Time, gen *streamGeneration,
) bool {
	if gen == nil || gen.slot == nil {
		return true
	}
	slot := gen.slot
	for {
		slot.mu.Lock()
		if gen.unresolved == 0 {
			slot.mu.Unlock()
			return true
		}
		if gen.unresolvedDone == nil {
			gen.unresolvedDone = make(chan struct{})
		}
		done := gen.unresolvedDone
		slot.mu.Unlock()

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return w.generationUnresolved(slot, gen) == 0
		}
		timer := time.NewTimer(remaining)
		select {
		case <-done:
			timer.Stop()
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
			return w.generationUnresolved(slot, gen) == 0
		}
	}
}

func (w *Writer) waitGenerationsUnresolved(gens ...*streamGeneration) {
	w.mu.Lock()
	ctx := w.ownedCtx
	w.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	deadline := time.Now().Add(sharedRetireDrainTimeout)
	for _, g := range gens {
		if g == nil {
			continue
		}
		if !w.waitGenerationUnresolved(ctx, deadline, g) {
			return
		}
	}
}

func (w *Writer) retireSharedMultiplexedPool(
	slots []*streamSlot, slot *streamSlot, gen *streamGeneration,
) {
	slot.mu.Lock()
	isCurrent := slot.ms == gen
	unresolved := gen.unresolved
	slot.mu.Unlock()
	if !isCurrent {
		if unresolved > 0 {
			w.waitGenerationsUnresolved(gen)
		}
		return
	}

	w.sharedRetireMu.Lock()
	defer w.sharedRetireMu.Unlock()

	slot.mu.Lock()
	isCurrent = slot.ms == gen
	unresolved = gen.unresolved
	slot.mu.Unlock()
	if !isCurrent {
		if unresolved > 0 {
			w.waitGenerationsUnresolved(gen)
		}
		return
	}

	for _, s := range slots {
		s.mu.Lock()
		s.retiring = true
		s.abortStreamCreationLocked(errStreamRetired)
		s.mu.Unlock()
	}
	defer func() {
		for _, s := range slots {
			s.mu.Lock()
			s.retiring = false
			s.notifyGenerationChangeLocked()
			s.mu.Unlock()
		}
	}()

	detached := make([]*streamGeneration, 0, len(slots))
	hasUnresolved := w.generationUnresolved(slot, gen) > 0
	for _, s := range slots {
		s.mu.Lock()
		if g := s.ms; g != nil {
			s.ms = nil
			w.startGenerationTeardownLocked(g)
			s.releaseGenerationSlotLocked(g)
			if g.unresolved > 0 {
				hasUnresolved = true
			}
			detached = append(detached, g)
		}
		s.mu.Unlock()
	}

	w.closeGenerationsWithInterrupt(detached...)
	if w.opts.Observer != nil {
		for range detached {
			w.opts.Observer.RecordStreamRetirement(context.Background())
		}
	}
	for _, g := range detached {
		w.completeGenerationTeardown(g)
	}

	if hasUnresolved {
		waitList := make([]*streamGeneration, 0, len(detached)+1)
		waitList = append(waitList, gen)
		waitList = append(waitList, detached...)
		w.waitGenerationsUnresolved(waitList...)
	}
}

func markGenerationRetiredLocked(gen *streamGeneration) {
	if gen.retired {
		return
	}
	gen.retired = true
	if gen.retiredDone != nil {
		close(gen.retiredDone)
	}
}

// EffectiveMaxRequestBytes returns the current request split threshold,
// reading from the adaptive BackpressureController when configured.
func (w *Writer) EffectiveMaxRequestBytes() int {
	if w.opts.Backpressure != nil {
		if n := w.opts.Backpressure.EffectiveRequestBytes(); n > 0 {
			return n
		}
	}
	return w.opts.MaxRequestBytes
}

// EffectiveMaxInflightRequests returns the current concurrent dispatch limit,
// reading from the adaptive BackpressureController when configured.
func (w *Writer) EffectiveMaxInflightRequests() int {
	if w.opts.Backpressure != nil {
		if n := w.opts.Backpressure.EffectiveInflightRequests(); n >= 1 {
			return n
		}
	}
	if w.opts.MaxInflightRequests >= 1 {
		return w.opts.MaxInflightRequests
	}
	return 1
}

func slotSignalLocked(gen *streamGeneration) <-chan struct{} {
	if gen.slotSignal == nil {
		gen.slotSignal = make(chan struct{})
	}
	return gen.slotSignal
}

func (w *Writer) notifySlotChangeLocked(gen *streamGeneration) {
	if gen.slotSignal != nil {
		close(gen.slotSignal)
		gen.slotSignal = nil
	}
}

func (w *Writer) byteSignalLocked() <-chan struct{} {
	if w.byteSignal == nil {
		w.byteSignal = make(chan struct{})
	}
	return w.byteSignal
}

func (w *Writer) tryAcquireBytes(reqBytes int) bool {
	if reqBytes <= 0 {
		return true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.inflightBytes+reqBytes > w.opts.MaxInflightBytes && w.inflightBytes != 0 {
		return false
	}
	w.inflightBytes += reqBytes
	return true
}

func streamRetiredOrClosedErr(slot *streamSlot) error {
	if slot != nil {
		slot.mu.Lock()
		closed := slot.closed
		slot.mu.Unlock()
		if closed {
			return errWriterClosed
		}
	}
	return errStreamRetired
}

func (w *Writer) waitForBytes(ctx context.Context, gen *streamGeneration, reqBytes int) error {
	if reqBytes <= 0 {
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case <-gen.retiredDone:
			return streamRetiredOrClosedErr(gen.slot)
		default:
		}
		w.mu.Lock()
		if w.inflightBytes+reqBytes <= w.opts.MaxInflightBytes || w.inflightBytes == 0 {
			w.inflightBytes += reqBytes
			w.mu.Unlock()
			return nil
		}
		sig := w.byteSignalLocked()
		w.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-gen.retiredDone:
			return streamRetiredOrClosedErr(gen.slot)
		case <-sig:
		}
	}
}

func (w *Writer) releaseBytes(reqBytes int) {
	if reqBytes <= 0 {
		return
	}
	w.mu.Lock()
	w.inflightBytes -= reqBytes
	if w.byteSignal != nil {
		close(w.byteSignal)
		w.byteSignal = nil
	}
	w.mu.Unlock()
}

func (w *Writer) tryAcquireDispatchSlot(
	ctx context.Context, slot *streamSlot, gen *streamGeneration, reqBytes int,
) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	slot.mu.Lock()
	if slot.closed {
		slot.mu.Unlock()
		return false, errWriterClosed
	}
	if gen.retired {
		slot.mu.Unlock()
		return false, errStreamRetired
	}
	if gen.dispatched >= w.EffectiveMaxInflightRequests() {
		slot.mu.Unlock()
		return false, nil
	}
	gen.dispatched++
	slot.mu.Unlock()

	if !w.tryAcquireBytes(reqBytes) {
		slot.mu.Lock()
		gen.dispatched--
		w.notifySlotChangeLocked(gen)
		slot.mu.Unlock()
		return false, nil
	}
	slot.pending.Add(1)
	return true, nil
}

func (w *Writer) waitForDispatchSlot(
	ctx context.Context, slot *streamSlot, gen *streamGeneration, reqBytes int,
) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		bpSig := w.opts.Backpressure.RecoverySignal()
		slot.mu.Lock()
		if slot.closed {
			slot.mu.Unlock()
			return errWriterClosed
		}
		if gen.retired {
			slot.mu.Unlock()
			return errStreamRetired
		}
		if gen.dispatched < w.EffectiveMaxInflightRequests() {
			gen.dispatched++
			slot.mu.Unlock()
			if err := w.waitForBytes(ctx, gen, reqBytes); err != nil {
				slot.mu.Lock()
				gen.dispatched--
				w.notifySlotChangeLocked(gen)
				slot.mu.Unlock()
				return err
			}
			slot.pending.Add(1)
			return nil
		}
		sig := slotSignalLocked(gen)
		slot.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-gen.retiredDone:
			return streamRetiredOrClosedErr(slot)
		case <-sig:
		case <-bpSig:
		}
	}
}

func (w *Writer) releaseBytesAfterGenTeardown(gen *streamGeneration, reqBytes int) {
	if reqBytes <= 0 {
		return
	}
	if gen != nil {
		gen.teardownMu.Lock()
		if gen.teardownStarted && !gen.teardownCompleted {
			gen.teardownDeferredBytes += reqBytes
			gen.teardownMu.Unlock()
			return
		}
		gen.teardownMu.Unlock()
	}
	w.releaseBytes(reqBytes)
}

func (w *Writer) releaseDispatchSlot(slot *streamSlot, gen *streamGeneration, reqBytes int) {
	slot.pending.Add(-1)
	w.releaseBytesAfterGenTeardown(gen, reqBytes)
	slot.mu.Lock()
	gen.dispatched--
	w.notifySlotChangeLocked(gen)
	slot.mu.Unlock()
}

func (w *Writer) registerResult(slot *streamSlot, gen *streamGeneration) {
	slot.mu.Lock()
	gen.pending++
	slot.mu.Unlock()
}

func (w *Writer) releaseResult(slot *streamSlot, gen *streamGeneration, reqBytes int) {
	slot.pending.Add(-1)
	w.releaseBytes(reqBytes)
	slot.mu.Lock()
	gen.pending--
	gen.dispatched--
	w.notifySlotChangeLocked(gen)
	slot.releaseGenerationSlotLocked(gen)
	slot.mu.Unlock()
}

func (w *Writer) releaseGenerationUser(slot *streamSlot, gen *streamGeneration) {
	slot.mu.Lock()
	gen.users--
	slot.releaseGenerationSlotLocked(gen)
	slot.mu.Unlock()
}

func (w *Writer) releaseRetiredSlotGen(slot *streamSlot, gen *streamGeneration) bool {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if !gen.retired {
		return false
	}
	gen.users--
	slot.releaseGenerationSlotLocked(gen)
	return true
}

// releaseRetiredSlotGens drops cached user references to stream generations
// that have already been retired so a caller blocked on another slot or
// draining in-flight work does not pin activeGenerations until Append returns.
func (w *Writer) releaseRetiredSlotGens(slots []*streamSlot, slotGens []*streamGeneration) {
	for i, g := range slotGens {
		if g != nil && w.releaseRetiredSlotGen(slots[i], g) {
			slotGens[i] = nil
		}
	}
}

func (s *streamSlot) releaseGenerationSlotLocked(gen *streamGeneration) {
	if !gen.slotHeld || !gen.retired || gen.users != 0 || gen.pending != 0 {
		return
	}
	gen.slotHeld = false
	s.activeGenerations--
	s.notifyGenerationChangeLocked()
}

func (w *Writer) observeInflight(delta int64) {
	if w.opts.Observer != nil {
		w.opts.Observer.RecordInflightRequests(context.Background(), delta)
	}
}

func (w *Writer) observeUnresolved(delta int64) {
	if w.opts.Observer != nil {
		w.opts.Observer.RecordUnresolvedResults(context.Background(), delta)
	}
}

func (w *Writer) now() time.Time {
	if w.opts.Now != nil {
		return w.opts.Now()
	}
	if w.opts.Backpressure != nil && w.opts.Backpressure.now != nil {
		return w.opts.Backpressure.now()
	}
	return time.Now()
}

func (w *Writer) usesWallClock() bool {
	return w.opts.Now == nil && (w.opts.Backpressure == nil || w.opts.Backpressure.opts.Now == nil)
}

func (w *Writer) observeResultWaitDuration(elapsed time.Duration) {
	if w.opts.Observer != nil {
		if elapsed < 0 {
			elapsed = 0
		}
		w.opts.Observer.RecordAppendResultWait(context.Background(), elapsed)
	}
}

func (w *Writer) observeResultWait(started time.Time) {
	if w.opts.Observer != nil {
		w.observeResultWaitDuration(w.now().Sub(started))
	}
}

func (w *Writer) observeTimeoutAfterDispatch() {
	if w.opts.Observer != nil {
		w.opts.Observer.RecordTimeoutAfterDispatch(context.Background())
	}
}

func (w *Writer) observeBackpressureTransition(trigger string) {
	if w.opts.Observer == nil || w.opts.Backpressure == nil {
		return
	}
	ctx := context.Background()
	w.opts.Observer.RecordBackpressureEvent(ctx, w.opts.Signal, w.opts.Table, trigger)
	w.opts.Observer.RecordBackpressureLevel(ctx, w.opts.Signal, w.opts.Table, w.opts.Backpressure.Level())
	w.opts.Observer.RecordEffectiveRequestBytes(ctx, w.opts.Signal, w.opts.Table, int64(w.opts.Backpressure.EffectiveRequestBytes()))
}

// isBackpressureThrottle reports whether a non-permanent server failure should
// step the adaptive controller down. Client-side attempt expiries
// (attemptEnded == true) are routed to OnSlowAck in recordFailureFeedback
// before reaching this switch, so LabelUncertainAck here applies only to
// server-returned codes.DeadlineExceeded when the caller's context is still live.
func isBackpressureThrottle(v Verdict) bool {
	if v.Class == Permanent {
		return false
	}
	switch v.Label {
	case LabelQuota, LabelOversizeRequest, LabelUnavailable, LabelUncertainAck:
		return true
	default:
		return false
	}
}

// recordFailureFeedback updates the adaptive backpressure controller after a
// sub-request failure. Client-side attempt expiry (attemptEnded) is measured
// only by elapsed latency so callers with nearly-spent deadlines do not pin
// the controller at its floor, and sibling stream teardown is ignored.
func (w *Writer) recordFailureFeedback(
	v Verdict, attemptEnded, siblingTeardown bool, elapsed time.Duration,
) {
	bp := w.opts.Backpressure
	if bp == nil || siblingTeardown {
		return
	}
	if attemptEnded {
		if bp.OnSlowAck(elapsed) {
			w.observeBackpressureTransition("latency")
		}
		return
	}
	if !isBackpressureThrottle(v) {
		return
	}
	if bp.OnThrottle() {
		w.observeBackpressureTransition("throttle")
	}
}

func (w *Writer) recordCleanOrSlowAck(elapsed time.Duration, gen *streamGeneration) {
	bp := w.opts.Backpressure
	if bp == nil {
		return
	}
	if bp.LatencyThreshold() > 0 && elapsed > bp.LatencyThreshold() {
		if bp.OnSlowAck(elapsed) {
			w.observeBackpressureTransition("latency")
		}
		return
	}
	if bp.OnCleanAck(elapsed) {
		// The larger window applies to every slot's live generation. gen may
		// already be retired and draining while callers wait for a slot on a
		// current generation, so wake those waiters too rather than leaving
		// them until the next slot release. Only current generations can be
		// live; waiters on retired ones have already left through retiredDone.
		if gen != nil && gen.slot != nil {
			gen.slot.mu.Lock()
			w.notifySlotChangeLocked(gen)
			gen.slot.mu.Unlock()
		}
		w.mu.Lock()
		slots := w.ensureSlotsLocked()
		w.mu.Unlock()
		for _, s := range slots {
			s.mu.Lock()
			if cur := s.ms; cur != nil && cur != gen {
				w.notifySlotChangeLocked(cur)
			}
			s.mu.Unlock()
		}
		w.observeBackpressureTransition("recovery")
	}
}

func (w *Writer) finishResult(
	slot *streamSlot, gen *streamGeneration, reqBytes int, elapsed time.Duration,
) {
	w.observeInflight(-1)
	w.observeResultWaitDuration(elapsed)
	w.releaseResult(slot, gen, reqBytes)
}

func (w *Writer) classifyFailure(
	ctx context.Context, err error, slot *streamSlot, gen *streamGeneration, req requestSlice, postDispatch bool,
) (Verdict, bool, bool, bool) {
	verdict, attemptEnded, siblingTeardown, shouldRetire, _ := w.classifyFailureOutcome(ctx, err, slot, gen, req, postDispatch)
	return verdict, attemptEnded, siblingTeardown, shouldRetire
}

func (w *Writer) classifyFailureOutcome(
	ctx context.Context, err error, slot *streamSlot, gen *streamGeneration, req requestSlice, postDispatch bool,
) (Verdict, bool, bool, bool, bool) {
	verdict, attemptEnded := w.classifyAppendFailure(ctx, err, req)
	siblingTeardown := false
	if !attemptEnded && verdict.Label != LabelShutdown && isTeardown(err) && w.isRetired(slot, gen) {
		// Another attempt retired this generation and closed the connection
		// under this request. It may already have reached the service, so the
		// outcome is as ambiguous as an expired attempt's and its replay can
		// duplicate.
		verdict = Verdict{Class: Uncertain, Owner: OwnerExporterHelper, Label: LabelUncertainAck}
		siblingTeardown = true
	} else if !attemptEnded && postDispatch && verdict.Class == Retryable &&
		(verdict.Label == LabelShutdown || isPostDispatchTeardown(err)) {
		// Once AppendRows succeeded, a writer shutdown, stream EOF, or
		// managedwriter reconnect cancellation happened after the request
		// entered the stream. The service may already have applied the rows, so
		// count the replay in the duplicate bound while retaining the
		// diagnostic label.
		verdict.Class = Uncertain
	}
	retireForRecreate := verdict.StreamRecreate
	singleExhausted := false
	if retireForRecreate {
		var epoch uint64
		if gen != nil {
			epoch = gen.recreateEpoch
		}
		verdict, retireForRecreate, singleExhausted = w.governRecreateOutcome(verdict, epoch)
	}
	shouldRetire := retireForRecreate || attemptEnded || verdict.Class == Uncertain
	return verdict, attemptEnded, siblingTeardown, shouldRetire, singleExhausted
}

// classifyDispatchFailure classifies the failure of a request whose
// AppendRows call was made but left no result to track, and reports whether
// the verdict requires retiring the generation.
//
// A shutdown here is uncertain, unlike one before AppendRows: Writer.Close
// cancels the lifecycle context and closes the stream without waiting for a
// call that is already inside AppendRows, so managedwriter can return the
// closed stream's io.EOF or the canceled context, or report success on a
// generation Close has retired, for a request the service already received.
func (w *Writer) classifyDispatchFailure(
	ctx context.Context, err error, slot *streamSlot, gen *streamGeneration, req requestSlice,
) (Verdict, bool, bool, bool) {
	verdict, attemptEnded, siblingTeardown, shouldRetire, _ := w.classifyDispatchFailureOutcome(ctx, err, slot, gen, req)
	return verdict, attemptEnded, siblingTeardown, shouldRetire
}

func (w *Writer) classifyDispatchFailureOutcome(
	ctx context.Context, err error, slot *streamSlot, gen *streamGeneration, req requestSlice,
) (Verdict, bool, bool, bool, bool) {
	verdict, attemptEnded, siblingTeardown, shouldRetire, singleExhausted := w.classifyFailureOutcome(ctx, err, slot, gen, req, false)
	if !attemptEnded && verdict.Class == Retryable && verdict.Label == LabelShutdown {
		verdict.Class = Uncertain
		shouldRetire = true
		singleExhausted = false
	}
	return verdict, attemptEnded, siblingTeardown, shouldRetire, singleExhausted
}

// deliveryRank orders verdicts by what a batch still owes its rows:
// uncertain rows may already be applied and are replayed with duplicate
// accounting, retryable rows (including stream-recreation verdicts whose
// unacknowledged rows must be replayed on a fresh stream) certainly were not
// and are replayed, and only permanently rejected rows may be dropped.
func deliveryRank(v Verdict) int {
	switch {
	case v.Class == Uncertain:
		return 2
	case v.Class == Retryable || v.StreamRecreate:
		return 1
	default:
		return 0
	}
}

func (w *Writer) isRetired(slot *streamSlot, gen *streamGeneration) bool {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	return gen.retired
}

func (w *Writer) hasCurrentStream() bool {
	w.mu.Lock()
	slots := w.ensureSlotsLocked()
	w.mu.Unlock()
	for _, slot := range slots {
		slot.mu.Lock()
		has := slot.ms != nil
		slot.mu.Unlock()
		if has {
			return true
		}
	}
	return false
}

func (w *Writer) isCurrentStream(s stream) bool {
	w.mu.Lock()
	slots := w.ensureSlotsLocked()
	w.mu.Unlock()
	for _, slot := range slots {
		slot.mu.Lock()
		match := slot.ms != nil && slot.ms.stream == s
		slot.mu.Unlock()
		if match {
			return true
		}
	}
	return false
}

// lifecycleEnded reports whether Close has begun or the writer's lifecycle
// context has ended. Close marks the writer closed and retires every
// generation before it cancels that context, so a request it retires in
// between still sees a live context.
func (w *Writer) lifecycleEnded() bool {
	w.mu.Lock()
	closed := w.closed
	ownedCtx := w.ownedCtx
	if ownedCtx == nil {
		ownedCtx = w.lifetimeCtx
	}
	w.mu.Unlock()
	return closed || (ownedCtx != nil && ownedCtx.Err() != nil)
}

func (w *Writer) isShutdownTeardown(ctx context.Context, err error) bool {
	if ctx != nil && ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return false
	}
	return isTeardown(err) && w.lifecycleEnded()
}

func (w *Writer) classifyPreDispatchFailure(ctx context.Context, err error) (Verdict, bool) {
	var (
		refusal     *recreateRefusal
		creationErr *streamCreationError
	)
	switch {
	case errors.Is(err, errWriterClosed) || w.isShutdownTeardown(ctx, err):
		// Nothing was sent. The batch goes back to exporterhelper: a permanent
		// verdict would drop telemetry the persistent queue could keep.
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelShutdown}, false
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelCanceled}, false
	case errors.Is(err, errStreamRetired):
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelInvalidStream}, false
	case errors.As(err, &refusal):
		return refusal.verdict, refusal.singleExhausted
	case errors.As(err, &creationErr) && creationErr.verdict != (Verdict{}):
		// The governor classified the factory's error, and counted it against
		// the failure streak, when the creation finished.
		return creationErr.verdict, creationErr.singleExhausted
	default:
		return Classify(err), false
	}
}

// The stream recreation governor bounds how often a writer rebuilds streams
// during a sustained outage. A failure that needs a fresh stream
// (Verdict.StreamRecreate) retires the stream, and the replayed batch creates
// another, so a deleted table would otherwise cost a stream for every batch,
// as fast as exporterhelper retries. The governor counts these failures since
// the last clean acknowledgement, in one streak shared by every slot:
//
//   - The first immediateStreamRecreates failures of a streak allow an
//     immediate recreation. Each later failure starts a cooldown, from
//     streamRecreateCooldownBase doubling up to streamRecreateCooldownMax,
//     inside which stream creation is refused with a retryable error before
//     it reaches the factory. Once a cooldown has passed, creations probe
//     the table one at a time: at most one probe creation is in flight, and
//     the slots that ask meanwhile are refused the same way. A probe makes
//     way for the next as soon as its factory call returns. One that fails
//     with an error needing no fresh stream does not count, but restarts
//     the current cooldown, so such errors reach the factory at most once
//     per cooldown. A probe admitted before the streak's latest epoch
//     advance (see Writer.recreateEpoch), even in an earlier streak,
//     restarts nothing: whatever advanced the epoch is newer news of the
//     outage, and the streak's latest counted failure already set the
//     cooldown.
//   - Requests that fail together on one stream generation count once: a
//     failure counts only on a stream whose creation was admitted after the
//     streak's latest counted failure. A failed creation counts like a
//     failure on the stream it would have created, as soon as the factory
//     returns, whether or not anyone still waits for it.
//   - Once the streak is WriterOptions.RetryHorizon old, these failures and
//     refused creations are Permanent, so the exporter quarantines the batch
//     while exporterhelper's retry budget still has room. With
//     WriterOptions.RetryDisabled and WriterOptions.QuarantineEnabled they
//     are Permanent from the start, because nothing would replay them.
//     Without quarantine they stay retryable, because a permanent error
//     would only tell whatever sent the batch not to retry it. Either way
//     one creation per cooldown still goes ahead, so a recovered table ends
//     the streak. A Permanent failure ends its batch's dispatch, and the
//     stream is retired only once the batch's requests already sent on it
//     are answered: one cut off by the retirement would come back
//     uncertain and send the batch back for a replay instead of to the
//     quarantine table.
//   - A FailedPrecondition that names no stream-scoped cause
//     (Verdict.SingleRecreate) gets one fresh stream per streak. When a
//     stream created since then fails the same way, a fresh one would fail
//     too, so the writer keeps the failing stream: the pool recovers on
//     that stream's next clean append. Stream creation then waits at least
//     streamRecreateCooldownBase, so a slot without a stream, such as a
//     cold slot of a larger pool, probes whether the precondition has
//     cleared at most once per cooldown. With
//     WriterOptions.QuarantineEnabled the batch fails permanently, and so
//     do the creations refused while the streak's latest counted failure is
//     such a precondition. Without it both go back for retry, until the
//     streak outlives the retry horizon, so a precondition that clears
//     within the batch's retry budget loses no data.
//
// While the governor refuses new streams, slot selection prefers a slot that
// holds a live stream, even one with no free window, to a slot that would
// have to start a stream (see Writer.selectSlot), so batches keep going to
// the streams the pool still has.
//
// A clean acknowledgement ends the streak, even one that arrives after its
// attempt stopped waiting for it.
const (
	immediateStreamRecreates   = 2
	streamRecreateCooldownBase = time.Second
	streamRecreateCooldownMax  = 30 * time.Second
)

// Governor warnings. Each is logged at most once per cooldown window or
// streak, with only the table, signal, failure label, and timings as fields.
const (
	recreateCoolingDownWarning   = "write stream recreation is cooling down after consecutive failures; returning the batch for retry"
	recreateHorizonWarning       = "write stream outage outlived the retry horizon; failing batches permanently until an append succeeds"
	singleRecreateWarning        = "write stream failed a precondition again on a fresh stream; failing batches permanently without recreating the stream until an append succeeds"
	singleRecreateRetryWarning   = "write stream failed a precondition again on a fresh stream; returning batches for retry without recreating the stream until an append succeeds"
	recreateRetryDisabledWarning = "write stream needs recreation and retries are disabled; failing batches permanently until an append succeeds"
)

// streamRecreateCooldown returns how long stream creation waits after the
// given number of consecutive stream recreation failures.
func streamRecreateCooldown(consecutive int) time.Duration {
	if consecutive <= immediateStreamRecreates {
		return 0
	}
	d := streamRecreateCooldownBase
	for i := immediateStreamRecreates + 1; i < consecutive; i++ {
		d *= 2
		if d >= streamRecreateCooldownMax {
			return streamRecreateCooldownMax
		}
	}
	return min(d, streamRecreateCooldownMax)
}

type recreateRefusalWarnKind uint8

const (
	recreateRefusalWarnNone recreateRefusalWarnKind = iota
	recreateRefusalWarnRetryDisabled
	recreateRefusalWarnHorizon
	recreateRefusalWarnSingleRecreate
	recreateRefusalWarnCoolingDown
)

// recreateRefusal is returned in place of a stream creation the governor
// does not admit, and carries the verdict for the refused batch along with
// any warning deferred until the refusal actually terminates dispatch.
type recreateRefusal struct {
	verdict         Verdict
	singleExhausted bool
	msg             string
	warnKind        recreateRefusalWarnKind
	streakID        uint64
	notBefore       time.Time
	warn            *recreateWarning
}

func (r *recreateRefusal) Error() string { return r.msg }

// streamCreationError reports a failed stream creation with the verdict the
// governor reached for it when the factory returned.
type streamCreationError struct {
	table           string
	verdict         Verdict
	singleExhausted bool
	err             error
}

func (e *streamCreationError) Error() string {
	return fmt.Sprintf("creating write stream for %s: %v", e.table, e.err)
}

func (e *streamCreationError) Unwrap() error { return e.err }

// recreateWarning is a governor warning decided under recreateMu and logged
// after it is released.
type recreateWarning struct {
	msg         string
	label       string
	consecutive int
	outage      time.Duration
	retryAfter  time.Duration
}

// streamAdmission is the governor's leave for a slot to start creating a
// stream: the recreation epoch to record on the creation, and whether the
// creation is the streak's probe, the one creation allowed at a time once a
// streak is past its immediate recreations or has exhausted its single fresh
// stream.
type streamAdmission struct {
	epoch uint64
	probe bool
}

// admitStreamCreation decides whether a slot may start creating a stream. It
// returns the admission to record on the creation, or else the refusal to
// return in its place. Any warning carried on the refusal is deduplicated and
// emitted by logRecreateRefusal only if the refusal terminates dispatch, so an
// internally rerouted refusal neither logs spuriously nor suppresses a later
// terminal warning.
//
// A refusal is Permanent when retries are disabled and the caller
// quarantines, when the streak has outlived the retry horizon, or when its
// latest recreate-governed failure found the single fresh stream failing the
// same precondition and the caller quarantines. Otherwise it is retryable: the
// batch waits out the cooldown, or the probe another slot is running.
func (w *Writer) admitStreamCreation() (streamAdmission, *recreateRefusal) {
	now := w.now()
	g := w.gov()
	g.recreateMu.Lock()
	defer g.recreateMu.Unlock()
	if refused, probe := w.creationGateLocked(g, now); !refused {
		if probe {
			g.recreateProbeInFlight = true
		}
		return streamAdmission{epoch: g.recreateEpoch, probe: probe}, nil
	}
	coolingDown := now.Before(g.recreateNotBefore)
	label := g.recreateLabel
	if label == "" {
		label = LabelInvalidStream
	}
	table, consecutive := w.opts.TableID(), g.consecutiveRecreateFailures
	streakID, notBefore := g.recreateStreakID, g.recreateNotBefore
	outage := g.outageLocked(now)
	singleExhausted := g.singleRecreateExhausted && g.recreateLastSingle
	terminal := func(msg string, kind recreateRefusalWarnKind, warning string) (streamAdmission, *recreateRefusal) {
		return streamAdmission{}, &recreateRefusal{
			verdict:         Verdict{Class: Permanent, Owner: OwnerExporter, Label: label},
			singleExhausted: singleExhausted,
			msg:             msg,
			warnKind:        kind,
			streakID:        streakID,
			warn:            &recreateWarning{msg: warning, label: label, consecutive: consecutive, outage: outage},
		}
	}
	switch {
	case w.opts.RetryDisabled && w.opts.QuarantineEnabled:
		return terminal(fmt.Sprintf("write stream recreation for %s is refused after %d consecutive failures because retries are disabled",
			table, consecutive), recreateRefusalWarnRetryDisabled, recreateRetryDisabledWarning)
	case w.horizonExpiredLocked(g, now):
		return terminal(fmt.Sprintf("write stream outage on %s outlived the %s retry horizon after %d consecutive failures",
			table, w.opts.RetryHorizon, consecutive), recreateRefusalWarnHorizon, recreateHorizonWarning)
	case g.singleRecreateExhausted && g.recreateLastSingle && w.opts.QuarantineEnabled:
		return terminal(fmt.Sprintf("write stream for %s failed a precondition again on a fresh stream; not recreating it after %d consecutive failures",
			table, consecutive), recreateRefusalWarnSingleRecreate, singleRecreateWarning)
	case !coolingDown:
		return streamAdmission{}, &recreateRefusal{
			verdict:         Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: label},
			singleExhausted: singleExhausted,
			msg: fmt.Sprintf("write stream recreation for %s is waiting on another stream creation after %d consecutive failures",
				table, consecutive),
		}
	}
	wait := notBefore.Sub(now)
	return streamAdmission{}, &recreateRefusal{
		verdict:         Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: label},
		singleExhausted: singleExhausted,
		msg: fmt.Sprintf("write stream recreation for %s is cooling down after %d consecutive failures; retry in %s",
			table, consecutive, wait),
		warnKind:  recreateRefusalWarnCoolingDown,
		streakID:  streakID,
		notBefore: notBefore,
		warn: &recreateWarning{
			msg:         recreateCoolingDownWarning,
			label:       label,
			consecutive: consecutive,
			outage:      outage,
			retryAfter:  wait,
		},
	}
}

// logRecreateRefusal commits the one-per-streak/cooldown dedup state for
// refusal and emits its warning. Call only when refusal terminates dispatch,
// without holding any slot.mu.
func (w *Writer) logRecreateRefusal(refusal *recreateRefusal) {
	if refusal == nil || refusal.warn == nil || refusal.warnKind == recreateRefusalWarnNone {
		return
	}
	var warn *recreateWarning
	g := w.gov()
	g.recreateMu.Lock()
	if g.consecutiveRecreateFailures > 0 && g.recreateStreakID == refusal.streakID {
		switch refusal.warnKind {
		case recreateRefusalWarnRetryDisabled:
			if !g.recreateRetryDisabledLogged {
				g.recreateRetryDisabledLogged = true
				warn = refusal.warn
			}
		case recreateRefusalWarnHorizon:
			if !g.recreateHorizonLogged {
				g.recreateHorizonLogged = true
				warn = refusal.warn
			}
		case recreateRefusalWarnSingleRecreate:
			if !g.singleRecreateLogged {
				g.singleRecreateLogged = true
				warn = refusal.warn
			}
		case recreateRefusalWarnCoolingDown:
			if g.recreateNotBefore.Equal(refusal.notBefore) && !g.recreateRefusalLoggedFor.Equal(refusal.notBefore) {
				g.recreateRefusalLoggedFor = refusal.notBefore
				warn = refusal.warn
			}
		}
	}
	g.recreateMu.Unlock()
	w.logRecreateWarning(warn)
}

// creationGateLocked reports whether the governor refuses a stream creation
// at now: inside a cooldown, or while the streak's probe is being created
// once its creations are gated to one probe at a time. probe reports whether
// a creation it admits is that probe. The caller holds g.recreateMu.
func (w *Writer) creationGateLocked(g *recreateGovernor, now time.Time) (refused, probe bool) {
	probe = g.consecutiveRecreateFailures > immediateStreamRecreates || g.singleRecreateExhausted
	refused = now.Before(g.recreateNotBefore) || (probe && g.recreateProbeInFlight)
	return refused, probe
}

// creationsRefused reports whether the governor would refuse a stream
// creation now. It refuses none outside a streak, so the check takes no lock
// then.
func (w *Writer) creationsRefused() bool {
	refused, _ := w.creationRefusalWait()
	return refused
}

// ImmediateStreamRecreatesExhausted reports whether the active stream
// recreation failure streak has already exhausted its immediate recreation
// allowance (for example, a freshly created stream opened after the streak
// began also failed with a stream-recreation verdict). Retiring any number of
// pre-existing streams opened before the streak started keeps this false; a
// subsequent failure on a newly created stream turns it true before the next
// creation would enter governor cooldown. A clean acknowledgement ends the
// streak so it returns false again.
func (w *Writer) ImmediateStreamRecreatesExhausted() bool {
	g := w.gov()
	if !g.recreateStreak.Load() {
		return false
	}
	g.recreateMu.Lock()
	exhausted := g.consecutiveRecreateFailures >= immediateStreamRecreates
	g.recreateMu.Unlock()
	return exhausted
}

// singleRecreateExhaustedActive reports whether the governor is still in the
// exhausted bare-precondition state (not cleared by a clean acknowledgement or
// superseded by a non-SingleRecreate failure).
func (w *Writer) singleRecreateExhaustedActive() bool {
	g := w.gov()
	if !g.recreateStreak.Load() {
		return false
	}
	g.recreateMu.Lock()
	active := g.singleRecreateExhausted && g.recreateLastSingle
	g.recreateMu.Unlock()
	return active
}

// creationRefusalWait reports whether the governor refuses stream creation now
// and, when a cooldown alone is holding creations back (no probe in flight),
// how long remains until that cooldown expires.
func (w *Writer) creationRefusalWait() (refused bool, retryAfter time.Duration) {
	g := w.gov()
	if !g.recreateStreak.Load() {
		return false, 0
	}
	now := w.now()
	g.recreateMu.Lock()
	defer g.recreateMu.Unlock()
	refused, probe := w.creationGateLocked(g, now)
	if !refused {
		return false, 0
	}
	if (!probe || !g.recreateProbeInFlight) && now.Before(g.recreateNotBefore) {
		return true, g.recreateNotBefore.Sub(now)
	}
	return true, 0
}

// outageLocked returns how long the current streak has lasted, never less
// than zero, even if the clock stepped back since it began. The caller holds
// g.recreateMu.
func (g *recreateGovernor) outageLocked(now time.Time) time.Duration {
	return max(now.Sub(g.recreateOutageSince), 0)
}

// horizonExpiredLocked reports whether the current streak has outlived
// WriterOptions.RetryHorizon. The caller holds g.recreateMu.
func (w *Writer) horizonExpiredLocked(g *recreateGovernor, now time.Time) bool {
	return w.opts.RetryHorizon > 0 && g.consecutiveRecreateFailures > 0 &&
		g.outageLocked(now) >= w.opts.RetryHorizon
}

// governRecreate counts a stream recreation failure on a stream whose
// creation was admitted at genEpoch. It returns the verdict for the failed
// batch and whether the stream must still be retired.
func (w *Writer) governRecreate(v Verdict, genEpoch uint64) (Verdict, bool) {
	v, retire, _ := w.governRecreateOutcome(v, genEpoch)
	return v, retire
}

func (w *Writer) governRecreateOutcome(v Verdict, genEpoch uint64) (Verdict, bool, bool) {
	now := w.now()
	g := w.gov()
	g.recreateMu.Lock()
	v, retire, singleExhausted, warn := w.governRecreateLocked(g, v, genEpoch, now)
	g.recreateMu.Unlock()
	w.logRecreateWarning(warn)
	return v, retire, singleExhausted
}

// governRecreateLocked is governRecreateOutcome for a caller that holds
// g.recreateMu. It also returns the warning to log once g.recreateMu is
// released.
func (w *Writer) governRecreateLocked(g *recreateGovernor, v Verdict, genEpoch uint64, now time.Time) (Verdict, bool, bool, *recreateWarning) {
	retire := true
	singleExhausted := false
	var warn *recreateWarning
	counted := g.consecutiveRecreateFailures == 0 || genEpoch == g.recreateEpoch
	if counted {
		if g.consecutiveRecreateFailures == 0 {
			g.recreateOutageSince = now
			g.recreateStreakID++
		}
		g.consecutiveRecreateFailures++
		g.recreateEpoch++
		g.recreateNotBefore = now.Add(streamRecreateCooldown(g.consecutiveRecreateFailures))
		g.recreateLabel = v.Label
		g.recreateLastSingle = v.SingleRecreate
		g.recreateStreak.Store(true)
	}
	if v.SingleRecreate {
		switch {
		case g.singleRecreateExhausted || (g.singleRecreateSpent && genEpoch >= g.singleRecreateEpoch):
			if !g.singleRecreateExhausted {
				// The fresh stream failed too. Hold every slot off for at
				// least one cooldown, so the pool's other slots do not open
				// streams of their own that would fail the same way.
				g.singleRecreateExhausted = true
				if floor := now.Add(streamRecreateCooldownBase); g.recreateNotBefore.Before(floor) {
					g.recreateNotBefore = floor
				}
			}
			g.recreateLabel = v.Label
			g.recreateLastSingle = true
			retire = false
			singleExhausted = true
			// The stream is kept either way. The batch fails permanently
			// only when the caller quarantines it, or once the streak has
			// outlived the retry horizon.
			msg, logged := singleRecreateRetryWarning, &g.singleRecreateLogged
			v = Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: v.Label}
			switch {
			case w.opts.QuarantineEnabled:
				v.Class, v.Owner, msg = Permanent, OwnerExporter, singleRecreateWarning
			case w.horizonExpiredLocked(g, now):
				v.Class, v.Owner = Permanent, OwnerExporter
				msg, logged = recreateHorizonWarning, &g.recreateHorizonLogged
			}
			if !*logged {
				*logged = true
				warn = &recreateWarning{msg: msg}
			}
		case !g.singleRecreateSpent:
			if !counted {
				// The failing stream predates the streak's latest counted
				// failure, and so may streams other slots have open at the
				// current epoch. Advance the epoch, so only a stream created
				// from now on counts as the fresh one. At worst this leaves
				// one failure of the streak uncounted.
				g.recreateEpoch++
			}
			g.singleRecreateSpent = true
			g.singleRecreateEpoch = g.recreateEpoch
		}
	}
	if v.StreamRecreate {
		switch {
		case w.opts.RetryDisabled && w.opts.QuarantineEnabled:
			v = Verdict{Class: Permanent, Owner: OwnerExporter, Label: v.Label}
			if !g.recreateRetryDisabledLogged {
				g.recreateRetryDisabledLogged = true
				warn = &recreateWarning{msg: recreateRetryDisabledWarning}
			}
		case w.horizonExpiredLocked(g, now):
			v = Verdict{Class: Permanent, Owner: OwnerExporter, Label: v.Label}
			if !g.recreateHorizonLogged {
				g.recreateHorizonLogged = true
				warn = &recreateWarning{msg: recreateHorizonWarning}
			}
		}
	}
	if warn != nil {
		warn.label = v.Label
		warn.consecutive = g.consecutiveRecreateFailures
		warn.outage = g.outageLocked(now)
	}
	return v, retire, singleExhausted, warn
}

// settleStreamCreation reports a stream creation to the governor as soon as
// the factory returns err for it. A failure that needs a fresh stream counts
// against the streak like one whose appends fail, and a probe makes way for
// the next. A probe that fails otherwise while the streak lasts does not
// count, but restarts the cooldown if it has passed, so the next probe waits
// the streak's current step; cancellation returned after an internal abort
// (abortStreamCreationLocked) still releases the probe without restarting a
// cooldown step. A probe admitted before the streak's latest epoch advance,
// even in an earlier streak, restarts nothing: whatever advanced the epoch is
// newer news of the outage, and the streak's latest counted failure already
// set the cooldown. It returns the verdict for a non-nil err.
func (w *Writer) settleStreamCreation(creation *streamCreation, err error) (Verdict, bool) {
	var (
		v               Verdict
		singleExhausted bool
		dialErr         *slotDialError
	)
	switch {
	case errors.As(err, &dialErr):
		v = ClassifyClientError(dialErr.err)
	case err != nil:
		v = Classify(err)
	}
	if !v.StreamRecreate && !creation.probe {
		return v, false
	}
	now := w.now()
	var warn *recreateWarning
	g := w.gov()
	g.recreateMu.Lock()
	switch {
	case v.StreamRecreate:
		v, _, singleExhausted, warn = w.governRecreateLocked(g, v, creation.recreateEpoch, now)
	case err != nil && (!creation.aborted.Load() || v.Label != LabelCanceled) &&
		creation.recreateEpoch == g.recreateEpoch &&
		g.consecutiveRecreateFailures > 0 && !now.Before(g.recreateNotBefore):
		step := max(streamRecreateCooldown(g.consecutiveRecreateFailures), streamRecreateCooldownBase)
		g.recreateNotBefore = now.Add(step)
	}
	if creation.probe {
		g.recreateProbeInFlight = false
	}
	g.recreateMu.Unlock()
	w.logRecreateWarning(warn)
	return v, singleExhausted
}

// noteRecreateSuccess ends the failure streak on a clean acknowledgement. The
// next failure recreates its stream at once, under a fresh retry horizon and
// with a fresh single recreation for a generic FailedPrecondition. A probe
// still being created keeps its claim until the factory returns.
func (w *Writer) noteRecreateSuccess() {
	g := w.gov()
	if !g.recreateStreak.Load() {
		return
	}
	now := w.now()
	g.recreateMu.Lock()
	consecutive := g.consecutiveRecreateFailures
	label := g.recreateLabel
	outage := g.outageLocked(now)
	g.consecutiveRecreateFailures = 0
	g.recreateNotBefore = time.Time{}
	g.recreateOutageSince = time.Time{}
	g.recreateLabel = ""
	g.recreateLastSingle = false
	g.singleRecreateSpent = false
	g.singleRecreateEpoch = 0
	g.singleRecreateExhausted = false
	g.recreateRefusalLoggedFor = time.Time{}
	g.recreateHorizonLogged = false
	g.singleRecreateLogged = false
	g.recreateRetryDisabledLogged = false
	g.recreateStreak.Store(false)
	g.recreateMu.Unlock()
	if consecutive > immediateStreamRecreates && w.opts.Logger != nil {
		w.opts.Logger.Info("write stream recovered after consecutive recreation failures",
			w.recreateLogFields(label, consecutive, outage)...)
	}
}

func (w *Writer) recreateLogFields(label string, consecutive int, outage time.Duration) []zap.Field {
	fields := []zap.Field{
		zap.String("table", w.opts.TableID()),
		zap.String("signal", w.opts.Signal),
		zap.String("error_code", label),
		zap.Int("consecutive_failures", consecutive),
		zap.Duration("outage", outage),
	}
	if w.opts.RetryHorizon > 0 {
		fields = append(fields, zap.Duration("retry_horizon", w.opts.RetryHorizon))
	}
	return fields
}

func (w *Writer) logRecreateWarning(warn *recreateWarning) {
	if warn == nil || w.opts.Logger == nil {
		return
	}
	fields := w.recreateLogFields(warn.label, warn.consecutive, warn.outage)
	if warn.retryAfter > 0 {
		fields = append(fields, zap.Duration("retry_after", warn.retryAfter))
	}
	w.opts.Logger.Warn(warn.msg, fields...)
}

// RowError identifies a row the service rejected within an append.
type RowError struct {
	// Index is the row's position within the request that carried it.
	Index int64
	// Code is the service's row-error code, a bounded enum.
	Code string
	// Message is the service's description. It can echo field names but not
	// values; callers must not log it verbatim without sanitizing.
	Message string
}

// AppendOutcome reports what happened to one Append call.
type AppendOutcome struct {
	// AcknowledgedRows counts rows the service confirmed.
	AcknowledgedRows int
	// AckedRanges records the half-open [start, end) batch row index intervals
	// of sub-requests that the service acknowledged, in sub-request completion
	// order.
	AckedRanges [][2]int
	// RowErrors lists rows the service rejected, indexed within the batch
	// passed to Append and recorded in sub-request completion order.
	RowErrors []RowError
	// Verdict classifies the batch's transport-level failures, if any. With
	// several requests it is the failure that still owes its rows the most:
	// uncertain over retryable over permanent.
	Verdict Verdict
	// Err is the first transport-level error, kept for diagnosis.
	Err error
	// SingleRecreateExhausted reports that a generic FailedPrecondition
	// (Verdict.SingleRecreate) also failed the streak's single fresh stream,
	// or was refused by the governor while that streak remains exhausted, even
	// when Verdict.Class stays Retryable because QuarantineEnabled is false
	// and RetryHorizon has not expired.
	SingleRecreateExhausted bool
}

// IsAcked reports whether rowIndex (in the batch passed to Append) belongs to a
// sub-request that the service acknowledged.
func (o AppendOutcome) IsAcked(rowIndex int) bool {
	for _, r := range o.AckedRanges {
		if rowIndex >= r[0] && rowIndex < r[1] {
			return true
		}
	}
	return false
}

// requestSlice records one split sub-request alongside its wire size and the
// byte split limit under which it was formed.
type requestSlice struct {
	rows            [][]byte
	bytes           int
	splitLimitBytes int
}

// pendingAppend tracks one in-flight AppendRows sub-request and records its
// completion time when Ready() is observed closed at dispatch, multiplexed-wait,
// and drain poll boundaries, reducing inflation of acknowledgement latency from
// subsequent local dispatch or drain work without spawning per-request watcher
// goroutines. It is owned solely by the goroutine executing Writer.Append.
type pendingAppend struct {
	slot              *streamSlot
	gen               *streamGeneration
	reqBytes          int
	res               appendResult
	req               requestSlice
	start             int
	count             int
	dispatched        time.Time
	completedUnixNano int64
}

func stampNano(t time.Time) int64 {
	if ns := t.UnixNano(); ns != 0 {
		return ns
	}
	return 1
}

func (p *pendingAppend) pollReady(nowFn func() time.Time) bool {
	if p.completedUnixNano != 0 {
		return true
	}
	ready := p.res.Ready()
	if ready == nil {
		return false
	}
	select {
	case <-ready:
		p.completedUnixNano = stampNano(nowFn())
		return true
	default:
		return false
	}
}

func (p *pendingAppend) ackDuration(nowFn func() time.Time) time.Duration {
	p.pollReady(nowFn)
	if p.completedUnixNano != 0 {
		if d := time.Duration(p.completedUnixNano - p.dispatched.UnixNano()); d >= 0 {
			return d
		}
		return 0
	}
	if d := nowFn().Sub(p.dispatched); d >= 0 {
		return d
	}
	return 0
}

func pollInflightReady(inflight []pendingAppend, nowFn func() time.Time) {
	for i := range inflight {
		inflight[i].pollReady(nowFn)
	}
}

// firstReadyInflight polls every in-flight entry (stamping completion times on
// all ready entries) and returns the lowest ready index, or -1 if none is ready.
func firstReadyInflight(inflight []pendingAppend, nowFn func() time.Time) int {
	first := -1
	for i := range inflight {
		if inflight[i].pollReady(nowFn) && first < 0 {
			first = i
		}
	}
	return first
}

func removeInflight(inflight []pendingAppend, idx int) (pendingAppend, []pendingAppend) {
	p := inflight[idx]
	copy(inflight[idx:], inflight[idx+1:])
	inflight[len(inflight)-1] = pendingAppend{}
	return p, inflight[:len(inflight)-1]
}

// waitAnyChannel blocks until any non-nil channel in signals closes, wake
// receives a tick, or ctx is canceled, returning true if ctx.Done() fired.
// It never spawns goroutines.
func waitAnyChannel(ctx context.Context, signals []<-chan struct{}, wake <-chan time.Time) (ctxDone bool) {
	if len(signals) <= 8 {
		var (
			ch    [8]<-chan struct{}
			valid int
		)
		for i, s := range signals {
			if s != nil {
				ch[i] = s
				valid++
			}
		}
		if valid == 0 && wake == nil {
			return false
		}
		ctxCh := ctx.Done()
		select {
		case <-ch[0]:
			return false
		case <-ch[1]:
			return false
		case <-ch[2]:
			return false
		case <-ch[3]:
			return false
		case <-ch[4]:
			return false
		case <-ch[5]:
			return false
		case <-ch[6]:
			return false
		case <-ch[7]:
			return false
		case <-wake:
			return false
		case <-ctxCh:
			return true
		}
	}

	cases := make([]reflect.SelectCase, 0, len(signals)+2)
	for _, s := range signals {
		if s != nil {
			cases = append(cases, reflect.SelectCase{
				Dir:  reflect.SelectRecv,
				Chan: reflect.ValueOf(s),
			})
		}
	}
	if wake != nil {
		cases = append(cases, reflect.SelectCase{
			Dir:  reflect.SelectRecv,
			Chan: reflect.ValueOf(wake),
		})
	}
	if len(cases) == 0 {
		return false
	}
	ctxIdx := -1
	if ctxCh := ctx.Done(); ctxCh != nil {
		ctxIdx = len(cases)
		cases = append(cases, reflect.SelectCase{
			Dir:  reflect.SelectRecv,
			Chan: reflect.ValueOf(ctxCh),
		})
	}
	chosen, _, _ := reflect.Select(cases)
	return chosen == ctxIdx
}

// waitForAnySlotOrBytes blocks until any slot in a multi-slot pool becomes
// available for dispatch, pool-wide byte budget frees up, or ctx ends. Waiting
// across all pool slots prevents a caller with no in-flight requests from
// parking exclusively behind one stalled slot while healthy siblings finish.
//
// A slot without a stream is available only if it may start one. While the
// stream recreation governor refuses new streams and another slot holds a
// live stream, selectSlot would pick that live stream again, so the caller
// waits for its window instead of spinning between the two.
func (w *Writer) waitForAnySlotOrBytes(
	ctx context.Context, slots []*streamSlot, reqBytes int,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if reqBytes > 0 {
		w.mu.Lock()
		if w.closed {
			w.mu.Unlock()
			return errWriterClosed
		}
		if w.inflightBytes+reqBytes > w.opts.MaxInflightBytes && w.inflightBytes != 0 {
			sig := w.byteSignalLocked()
			w.mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-sig:
				return nil
			}
		}
		w.mu.Unlock()
	}

	var sigBuf [8]<-chan struct{}
	signals := sigBuf[:0]
	bpSig := w.opts.Backpressure.RecoverySignal()
	allClosed := true
	// cold records a slot that may start a stream if the governor lets it,
	// and live a slot holding a live stream. Outside a streak the governor
	// refuses nothing, so a cold slot is available at once.
	streak := w.gov().recreateStreak.Load()
	var cold, live bool
	for _, s := range slots {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			continue
		}
		allClosed = false
		switch {
		case !s.retiring && s.ms != nil && !s.ms.retired && s.ms.dispatched < w.EffectiveMaxInflightRequests():
			s.mu.Unlock()
			return nil
		case !s.retiring && s.ms == nil && s.creation == nil && s.activeGenerations < maxActiveStreamGenerations:
			if !streak {
				s.mu.Unlock()
				return nil
			}
			cold = true
			sig := s.generationSignalLocked()
			s.mu.Unlock()
			signals = append(signals, sig)
		case s.ms != nil && !s.ms.retired:
			live = live || !s.retiring
			sig := slotSignalLocked(s.ms)
			retiredDone := s.ms.retiredDone
			s.mu.Unlock()
			signals = append(signals, sig, retiredDone)
		case s.creation != nil:
			done := s.creation.done
			s.mu.Unlock()
			signals = append(signals, done)
		default:
			sig := s.generationSignalLocked()
			s.mu.Unlock()
			signals = append(signals, sig)
		}
	}
	if allClosed {
		return errWriterClosed
	}
	var wake <-chan time.Time
	if cold {
		if !live {
			return nil
		}
		refused, retryAfter := w.creationRefusalWait()
		if !refused {
			return nil
		}
		if retryAfter > 0 && w.usesWallClock() {
			timer := time.NewTimer(retryAfter)
			defer timer.Stop()
			wake = timer.C
		}
	}
	if len(signals) == 0 && wake == nil {
		return nil
	}
	if bpSig != nil {
		signals = append(signals, bpSig)
	}
	if w.onSlotWait != nil {
		w.onSlotWait()
	}
	if waitAnyChannel(ctx, signals, wake) {
		return ctx.Err()
	}
	return nil
}

// waitAnyInflightReady blocks until any in-flight result's Ready() channel
// closes or ctx is canceled. It never spawns goroutines.
func waitAnyInflightReady(ctx context.Context, inflight []pendingAppend) (readyIdx int, ctxDone bool) {
	if len(inflight) <= 8 {
		var (
			rch        [8]<-chan struct{}
			validReady int
		)
		for i := range inflight {
			if ch := inflight[i].res.Ready(); ch != nil {
				rch[i] = ch
				validReady++
			}
		}
		if validReady == 0 {
			return 0, false
		}
		ctxCh := ctx.Done()
		select {
		case <-rch[0]:
			return 0, false
		case <-rch[1]:
			return 1, false
		case <-rch[2]:
			return 2, false
		case <-rch[3]:
			return 3, false
		case <-rch[4]:
			return 4, false
		case <-rch[5]:
			return 5, false
		case <-rch[6]:
			return 6, false
		case <-rch[7]:
			return 7, false
		case <-ctxCh:
			return -1, true
		}
	}

	cases := make([]reflect.SelectCase, 0, len(inflight)+1)
	inflightIndices := make([]int, 0, len(inflight))
	for i := range inflight {
		if ch := inflight[i].res.Ready(); ch != nil {
			cases = append(cases, reflect.SelectCase{
				Dir:  reflect.SelectRecv,
				Chan: reflect.ValueOf(ch),
			})
			inflightIndices = append(inflightIndices, i)
		}
	}
	if len(cases) == 0 {
		return 0, false
	}
	ctxIdx := -1
	if ctxCh := ctx.Done(); ctxCh != nil {
		ctxIdx = len(cases)
		cases = append(cases, reflect.SelectCase{
			Dir:  reflect.SelectRecv,
			Chan: reflect.ValueOf(ctxCh),
		})
	}
	chosen, _, _ := reflect.Select(cases)
	if chosen == ctxIdx {
		return -1, true
	}
	return inflightIndices[chosen], false
}

func popNextReadyOrWait(
	ctx context.Context, inflight []pendingAppend, nowFn func() time.Time,
) (pendingAppend, []pendingAppend) {
	if idx := firstReadyInflight(inflight, nowFn); idx >= 0 {
		return removeInflight(inflight, idx)
	}
	if len(inflight) == 1 || ctx.Err() != nil {
		return removeInflight(inflight, 0)
	}
	readyIdx, _ := waitAnyInflightReady(ctx, inflight)
	if idx := firstReadyInflight(inflight, nowFn); idx >= 0 {
		return removeInflight(inflight, idx)
	}
	if readyIdx >= 0 && readyIdx < len(inflight) {
		return removeInflight(inflight, readyIdx)
	}
	return removeInflight(inflight, 0)
}

// Append splits rows into requests under the size threshold and sends them,
// then waits for every acknowledgement.
//
// Requests are dispatched up to the configured flow-control window before a
// result is awaited. Rows that do not fit any request are reported as row
// errors rather than failing the batch.
func (w *Writer) Append(ctx context.Context, rows [][]byte) AppendOutcome {
	if len(rows) == 0 {
		return AppendOutcome{}
	}
	slots, err := w.beginAppend()
	if err != nil {
		v, singleExhausted := w.classifyPreDispatchFailure(ctx, err)
		return AppendOutcome{Verdict: v, Err: err, SingleRecreateExhausted: singleExhausted}
	}
	defer w.appendWG.Done()

	var slotGenBuf [16]*streamGeneration
	slotGens := slotGenBuf[:len(slots)]
	if len(slots) > len(slotGenBuf) {
		slotGens = make([]*streamGeneration, len(slots))
	}
	defer func() {
		for i, g := range slotGens {
			if g != nil {
				w.releaseGenerationUser(slots[i], g)
			}
		}
	}()

	if len(slots) == 1 {
		gen, serr := w.ensureSlotStream(ctx, slots[0])
		if serr != nil {
			v, singleExhausted := w.classifyPreDispatchFailure(ctx, serr)
			return AppendOutcome{
				Verdict:                 v,
				Err:                     MarkEndedBeforeSend(ctx, serr),
				SingleRecreateExhausted: singleExhausted,
			}
		}
		slotGens[0] = gen
	}

	requests := splitRequestSlicesWithEnvelope(rows, w.EffectiveMaxRequestBytes(), w.envelopeOverheadBytes())

	var inflightBuf [8]pendingAppend
	inflight := inflightBuf[:0]
	out := AppendOutcome{}
	// fail folds one request's failure into the batch. Err keeps the first
	// failure for diagnosis, but the verdict follows delivery precedence
	// across every request: the exporter drops all rows of a permanent batch,
	// so one request's permanent rejection must not decide for rows another
	// request still owes.
	fail := func(v Verdict, err error, singleExhausted bool) {
		if out.Err == nil {
			out.Err = err
			out.Verdict = v
			out.SingleRecreateExhausted = singleExhausted
			return
		}
		rank, curRank := deliveryRank(v), deliveryRank(out.Verdict)
		switch {
		case rank > curRank:
			out.Verdict = v
			out.SingleRecreateExhausted = singleExhausted
		case rank == curRank && singleExhausted && !out.SingleRecreateExhausted:
			out.Verdict = v
			out.Err = err
			out.SingleRecreateExhausted = true
		}
	}
	// Once the batch must be replayed anyway, dispatching more of it would
	// only send those rows twice. Until then, a permanent rejection of one
	// request does not keep the others from being sent, unless it retired
	// their stream (see stopDispatch).
	replayOwed := func() bool {
		return out.Err != nil && (out.Verdict.Class != Permanent || out.Verdict.StreamRecreate)
	}
	// stopDispatch ends the batch's dispatch once a request's failure
	// requires retiring its stream: the rest would go out on a stream known
	// to fail, or on a fresh one whose failure would count against the
	// streak again. A batch that fails permanently has its unsent rows
	// quarantined with the rest.
	stopDispatch := false
	// doomed records the streams on which one of the batch's requests drew
	// a terminal verdict: a stream outage the stream recreation governor
	// failed permanently. deferred records the retirements that wait until
	// the batch's requests already sent on a stream are answered.
	type doomedStream struct {
		gen *streamGeneration
		v   Verdict
	}
	type retirement struct {
		slot *streamSlot
		gen  *streamGeneration
	}
	var (
		doomed   []doomedStream
		deferred []retirement
	)
	// doomedVerdict returns the terminal verdict an answer drew on gen, if
	// any.
	doomedVerdict := func(gen *streamGeneration) (Verdict, bool) {
		for _, d := range doomed {
			if d.gen == gen {
				return d.v, true
			}
		}
		return Verdict{}, false
	}
	// retire retires the stream a request of the batch failed on, and
	// reports whether it did so at once. A terminal verdict waits while the
	// batch has requests in flight that the retirement would cut off: each
	// would come back uncertain, which outranks the permanent verdict and
	// sends the batch back for a replay instead of to the quarantine table.
	retire := func(slot *streamSlot, gen *streamGeneration, v Verdict) bool {
		stopDispatch = true
		if v.Class != Permanent || v.StreamRecreate || !w.retirementTearsDown(gen, inflight, len(slots)) {
			w.retireStream(slot, gen)
			return true
		}
		for _, r := range deferred {
			if r.gen == gen {
				return false
			}
		}
		deferred = append(deferred, retirement{slot: slot, gen: gen})
		return false
	}
	drainOne := func(p pendingAppend) {
		p.pollReady(w.now)
		pollInflightReady(inflight, w.now)
		// A result that has already arrived is read under a context that
		// cannot end. GetResult picks pseudo-randomly between a ready result
		// and a finished context, so with the attempt context over it would
		// report an acknowledged request as attempt-ended half the time,
		// retire the healthy stream that served it and replay rows the
		// service already holds. Only a result still outstanding when the
		// attempt ends is ambiguous.
		readCtx := ctx
		if ready := p.res.Ready(); ready != nil {
			select {
			case <-ready:
				readCtx = context.Background()
			default:
			}
		}
		resp, rerr := p.res.FullResponse(readCtx)
		p.pollReady(w.now)
		pollInflightReady(inflight, w.now)
		elapsed := p.ackDuration(w.now)
		// Row errors normally arrive alongside rerr, and the whole sub-request
		// is not appended when any row in it fails. Check resp.GetRowErrors()
		// even if a malformed backend omitted rerr so rejected rows are never
		// falsely acknowledged, and fail the sub-request with a protocol error
		// whenever any RowError entry is nil or out of [0, p.count).
		rowErrs, invalidRowErrs := extractRowErrorsFromResponse(resp, p.start, p.count)
		if invalidRowErrs > 0 {
			rerr = &rowErrorProtocolError{
				cause:   rerr,
				invalid: invalidRowErrs,
				count:   p.count,
			}
		} else if len(rowErrs) > 0 {
			w.finishResult(p.slot, p.gen, p.reqBytes, elapsed)
			out.RowErrors = append(out.RowErrors, rowErrs...)
			return
		}
		if rerr != nil {
			v, attemptEnded, siblingTeardown, shouldRetire, singleExhausted := w.classifyFailureOutcome(ctx, rerr, p.slot, p.gen, p.req, true)
			if invalidRowErrs > 0 && !attemptEnded && !siblingTeardown && v.Class != Uncertain {
				var epoch uint64
				if p.gen != nil {
					epoch = p.gen.recreateEpoch
				}
				v, shouldRetire, singleExhausted = w.governRecreateOutcome(Verdict{
					Class:          Retryable,
					Owner:          OwnerExporterHelper,
					Label:          LabelInternal,
					StreamRecreate: true,
				}, epoch)
			}
			if siblingTeardown {
				// A stream answers its requests in the order they were sent,
				// so a request still unanswered when another of the batch drew
				// a terminal verdict there went out after that one and would
				// have drawn the same answer. Another caller retiring the
				// stream meanwhile leaves it no less doomed.
				if doomedV, ok := doomedVerdict(p.gen); ok {
					v = doomedV
					singleExhausted = false
				}
			}
			if attemptEnded {
				w.trackResult(p.slot, p.gen, p.reqBytes, p.res, p.dispatched)
			} else {
				w.finishResult(p.slot, p.gen, p.reqBytes, elapsed)
			}
			if shouldRetire {
				if invalidRowErrs == 0 {
					if _, ok := doomedVerdict(p.gen); !ok && v.Class == Permanent && !v.StreamRecreate {
						doomed = append(doomed, doomedStream{gen: p.gen, v: v})
					}
				}
				retire(p.slot, p.gen, v)
			}
			if attemptEnded {
				w.observeTimeoutAfterDispatch()
			}
			w.recordFailureFeedback(v, attemptEnded, siblingTeardown, elapsed)
			// Keep draining all other results already dispatched by this call.
			fail(v, rerr, singleExhausted)
			return
		}
		w.finishResult(p.slot, p.gen, p.reqBytes, elapsed)
		w.recordCleanOrSlowAck(elapsed, p.gen)
		w.noteRecreateSuccess()
		if updated := resp.GetUpdatedSchema(); updated != nil {
			w.observeUpdatedSchema(p.gen, updated)
		}
		out.AcknowledgedRows += p.count
		out.AckedRanges = append(out.AckedRanges, [2]int{p.start, p.start + p.count})
	}

	offset := 0
	// sent records that a request of the batch was handed to a stream.
	sent := false
dispatch:
	for _, req := range requests {
		start := offset
		offset += len(req.rows)
		reqBytes := w.boundedRequestBytes(req.rows)
		var (
			slot *streamSlot
			gen  *streamGeneration
			// slotStart is where this sub-request's slot scan begins. It is
			// drawn once, so a retry after draining reconsiders the slot the
			// first pass chose instead of advancing the rotation.
			slotStart = -1
			// kicked is the specific creation this sub-request started or
			// observed on a slot without a live stream and could not wait for
			// because results were in flight. Pinning the *streamCreation
			// (rather than just the *streamSlot) ensures an unrelated
			// replacement creation started later on the same slot cannot
			// inherit the pin once in-flight results drain.
			kicked *streamCreation
		)
		for {
			if stopDispatch || replayOwed() {
				break dispatch
			}
			w.releaseRetiredSlotGens(slots, slotGens)
			if slotStart < 0 {
				slotStart = w.nextSlotStart(len(slots))
			}
			var waitOn *streamCreation
			if len(inflight) == 0 {
				waitOn = kicked
			}
			slot = w.selectSlot(slots, slotStart, waitOn)
			gen = slotGens[slot.index]
			if gen == nil {
				if w.beforeAcquireSlotStream != nil {
					w.beforeAcquireSlotStream(slot)
				}
				var (
					kickedCreation *streamCreation
					serr           error
				)
				gen, kickedCreation, serr = w.acquireSlotStream(ctx, slot, len(inflight) == 0)
				if serr != nil {
					var refusal *recreateRefusal
					if errors.As(serr, &refusal) {
						if len(slots) > 1 && anyLiveStream(slots) {
							if err := ctx.Err(); err != nil {
								v, se := w.classifyPreDispatchFailure(ctx, err)
								fail(v, err, se)
								break dispatch
							}
							kicked = nil
							continue
						}
						w.logRecreateRefusal(refusal)
					}
					v, se := w.classifyPreDispatchFailure(ctx, serr)
					fail(v, serr, se)
					break dispatch
				}
				if gen == nil {
					kicked = kickedCreation
					w.releaseRetiredSlotGens(slots, slotGens)
					var p pendingAppend
					p, inflight = popNextReadyOrWait(ctx, inflight, w.now)
					drainOne(p)
					continue
				}
				slotGens[slot.index] = gen
			}
			acquired, acquireErr := w.tryAcquireDispatchSlot(ctx, slot, gen, reqBytes)
			if acquireErr != nil {
				if errors.Is(acquireErr, errStreamRetired) {
					w.releaseRetiredSlotGens(slots, slotGens)
					continue
				}
				v, se := w.classifyPreDispatchFailure(ctx, acquireErr)
				fail(v, acquireErr, se)
				break dispatch
			}
			if acquired {
				break
			}
			if len(inflight) > 0 {
				w.releaseRetiredSlotGens(slots, slotGens)
				var p pendingAppend
				p, inflight = popNextReadyOrWait(ctx, inflight, w.now)
				drainOne(p)
				continue
			}
			w.releaseRetiredSlotGens(slots, slotGens)
			if len(slots) > 1 {
				if waitErr := w.waitForAnySlotOrBytes(ctx, slots, reqBytes); waitErr != nil {
					v, se := w.classifyPreDispatchFailure(ctx, waitErr)
					fail(v, waitErr, se)
					break dispatch
				}
				continue
			}
			if acquireErr := w.waitForDispatchSlot(ctx, slot, gen, reqBytes); acquireErr != nil {
				v, se := w.classifyPreDispatchFailure(ctx, acquireErr)
				fail(v, acquireErr, se)
				break dispatch
			}
			break
		}
		pollInflightReady(inflight, w.now)
		dispatched := w.now()
		sent = true
		res, aerr := gen.AppendRows(ctx, req.rows)
		pollInflightReady(inflight, w.now)
		if aerr == nil {
			// managedwriter's AppendRows can report success for a request it
			// never sent when the call races the end of the attempt or the
			// stream's closure, and nothing ever resolves that AppendResult.
			// Tracking it would pin this generation's window slot forever, so
			// such a success is as ambiguous as the attempt error itself.
			if err := ctx.Err(); err != nil {
				aerr = err
			} else if w.isRetired(slot, gen) {
				aerr = errStreamRetired
			}
		}
		if aerr != nil {
			// AppendRows can return the attempt-context error after handing a
			// request to the bidirectional stream. Its acknowledgement is then
			// ambiguous, and this generation cannot safely be reused. Retire
			// the stream before releasing the dispatch slot and byte budget so
			// teardown completes before a sibling slot can reuse those bytes.
			// A terminal verdict instead waits while the batch has requests
			// in flight on the stream (see retire).
			v, attemptEnded, siblingTeardown, shouldRetire, singleExhausted := w.classifyDispatchFailureOutcome(ctx, aerr, slot, gen, req)
			if shouldRetire && retire(slot, gen, v) {
				w.waitGenerationTeardown(ctx, gen)
			}
			if attemptEnded {
				w.observeTimeoutAfterDispatch()
			}
			w.releaseDispatchSlot(slot, gen, reqBytes)
			w.recordFailureFeedback(v, attemptEnded, siblingTeardown, w.now().Sub(dispatched))
			fail(v, aerr, singleExhausted)
			continue
		}
		w.registerResult(slot, gen)
		w.observeInflight(1)
		p := pendingAppend{
			slot: slot, gen: gen, reqBytes: reqBytes,
			res: res, req: req, start: start, count: len(req.rows), dispatched: dispatched,
		}
		p.pollReady(w.now)
		inflight = append(inflight, p)
	}

	w.releaseRetiredSlotGens(slots, slotGens)
	for len(inflight) > 0 {
		var p pendingAppend
		p, inflight = popNextReadyOrWait(ctx, inflight, w.now)
		drainOne(p)
	}
	// The batch no longer waits on any request it sent, so the retirements
	// that waited for them go ahead.
	for _, r := range deferred {
		if !w.isRetired(r.slot, r.gen) {
			w.retireStream(r.slot, r.gen)
		}
	}
	if !sent {
		out.Err = MarkEndedBeforeSend(ctx, out.Err)
	}
	if out.SingleRecreateExhausted && (out.AcknowledgedRows > 0 || !w.singleRecreateExhaustedActive()) {
		out.SingleRecreateExhausted = false
	}
	return out
}

// classifyAppendFailure distinguishes an ordinary server failure from the
// attempt context ending after AppendRows was invoked. Cancellation at that
// point has the same delivery ambiguity as a deadline: the server may have
// applied the rows even though the caller did not observe the acknowledgement.
// Once the writer's lifecycle has ended, which starts when Close begins, a
// teardown failure is shutdown however managedwriter reports it.
func (w *Writer) classifyAppendFailure(ctx context.Context, err error, req requestSlice) (Verdict, bool) {
	ctxErr := ctx.Err()
	if ctxErr != nil && errors.Is(err, ctxErr) {
		return Verdict{Class: Uncertain, Owner: OwnerExporterHelper, Label: LabelUncertainAck}, true
	}
	if isTeardown(err) && w.lifecycleEnded() {
		return Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelShutdown}, false
	}
	return ClassifySubRequest(err, len(req.rows), w.canSplitSmaller(req)), false
}

// canSplitSmaller reports whether replaying req at a lower split threshold can
// split its rows into smaller sub-requests. It checks both the current global
// threshold and the splitLimitBytes under which req was originally formed so an
// in-flight request is not permanently rejected when a sibling caller reaches
// the floor first.
func (w *Writer) canSplitSmaller(req requestSlice) bool {
	if len(req.rows) <= 1 || w.opts.Backpressure == nil {
		return false
	}
	floor := w.opts.Backpressure.MinRequestBytes()
	if w.opts.Backpressure.EffectiveRequestBytes() > floor {
		return true
	}
	return req.splitLimitBytes > floor && req.bytes > floor
}

// isTeardown reports whether err is how managedwriter fails a request whose
// stream or connection was closed under it, rather than a status the service
// returned: a cancellation, as a context error or a gRPC status; the io.EOF or
// io.ErrUnexpectedEOF it records for a closed stream; or a plain error from its
// writer bookkeeping.
func isTeardown(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	s, ok := status.FromError(err)
	return !ok || s.Code() == codes.Canceled
}

// isPostDispatchTeardown reports connection EOF or stream-cancellation errors
// returned after AppendRows already handed rows to the bidirectional stream.
func isPostDispatchTeardown(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.Canceled) {
		return true
	}
	s, ok := status.FromError(err)
	return ok && s.Code() == codes.Canceled
}

// rowErrorProtocolError wraps a malformed RowErrors payload from an
// AppendRowsResponse. It preserves the underlying RPC error via Unwrap while
// passing through only Uncertain or Canceled gRPC statuses and mapping all
// other causes (permanent, stream-recreate, retryable, or nil) to
// codes.Internal so status.Code aligns with the LabelInternal verdict.
type rowErrorProtocolError struct {
	cause   error
	invalid int
	count   int
}

func (e *rowErrorProtocolError) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("bigquery writer: append response contained %d invalid row error(s) for %d-row sub-request: %v", e.invalid, e.count, e.cause)
	}
	return fmt.Sprintf("bigquery writer: append response contained %d invalid row error(s) for %d-row sub-request", e.invalid, e.count)
}

func (e *rowErrorProtocolError) Unwrap() error {
	return e.cause
}

func (e *rowErrorProtocolError) GRPCStatus() *status.Status {
	if e.cause != nil {
		if s, ok := status.FromError(e.cause); ok {
			if v := Classify(e.cause); v.Class == Uncertain || s.Code() == codes.Canceled {
				return s
			}
		} else if errors.Is(e.cause, context.DeadlineExceeded) {
			return status.New(codes.DeadlineExceeded, e.Error())
		} else if errors.Is(e.cause, context.Canceled) {
			return status.New(codes.Canceled, e.Error())
		}
	}
	return status.New(codes.Internal, e.Error())
}

// extractRowErrorsFromResponse pulls per-row failures out of a response,
// translating request-local indices into batch-local ones. Every wire RowError
// must be non-nil with 0 <= index < count; if any entry violates those bounds
// (or base < 0, count <= 0, or base > math.MaxInt-count), it returns nil and
// the count of invalid entries so the caller fails the entire sub-request
// rather than trusting a corrupted row-error payload, overflowing batch
// indices, or aliasing into another sub-request's rows.
func extractRowErrorsFromResponse(resp *storagepb.AppendRowsResponse, base, count int) ([]RowError, int) {
	if resp == nil {
		return nil, 0
	}
	rowErrors := resp.GetRowErrors()
	if len(rowErrors) == 0 {
		return nil, 0
	}
	if base < 0 || count <= 0 || base > math.MaxInt-count {
		return nil, len(rowErrors)
	}
	out := make([]RowError, 0, len(rowErrors))
	invalid := 0
	for _, re := range rowErrors {
		if re == nil {
			invalid++
			continue
		}
		idx := re.GetIndex()
		if idx < 0 || idx >= int64(count) {
			invalid++
			continue
		}
		out = append(out, RowError{
			Index:   int64(base) + idx,
			Code:    re.GetCode().String(),
			Message: re.GetMessage(),
		})
	}
	if invalid > 0 {
		return nil, invalid
	}
	return out, 0
}

func (w *Writer) observeUpdatedSchema(gen *streamGeneration, updated *storagepb.TableSchema) {
	if updated == nil || len(updated.GetFields()) == 0 {
		return
	}

	if cur := w.latestSchema.Load(); cur != nil && (proto.Equal(cur.schema, updated) || isSchemaCoveredBy(updated, cur.schema)) {
		w.rawSchemaNotifications.Add(1)
		return
	}

	w.schemaMu.Lock()
	prev := w.latestSchema.Load()
	if prev != nil && (proto.Equal(prev.schema, updated) || isSchemaCoveredBy(updated, prev.schema)) {
		w.schemaMu.Unlock()
		w.rawSchemaNotifications.Add(1)
		return
	}

	clonedSchema := proto.CloneOf(updated)
	adaptSchema := schemaForDescriptorAdapt(clonedSchema)
	var (
		derivedDesc *descriptorpb.DescriptorProto
		deriveErr   error
	)
	if rawDesc, err := adapt.StorageSchemaToProto2Descriptor(adaptSchema, "root"); err != nil {
		deriveErr = err
	} else if md, ok := rawDesc.(protoreflect.MessageDescriptor); !ok {
		deriveErr = fmt.Errorf("derived descriptor is %T, not a message descriptor", rawDesc)
	} else if normalized, err := adapt.NormalizeDescriptor(md); err != nil {
		deriveErr = err
	} else {
		derivedDesc = normalized
	}

	added := diffAddedFields(prev, w.opts.Descriptor, clonedSchema)
	slotIdx := -1
	if gen != nil && gen.slot != nil {
		slotIdx = gen.slot.index
	}
	observedAt := w.now()
	var version int64 = 1
	if prev != nil {
		version = prev.version + 1
	}
	next := &updatedSchemaState{
		schema:      clonedSchema,
		descriptor:  derivedDesc,
		version:     version,
		addedFields: added,
		observedAt:  observedAt,
		slotIndex:   slotIdx,
	}
	w.latestSchema.Store(next)
	w.rawSchemaNotifications.Add(1)
	w.schemaMu.Unlock()

	if w.opts.Logger != nil {
		fields := []zap.Field{
			zap.String("table", w.opts.TableID()),
			zap.String("signal", w.opts.Signal),
			zap.Int("slot", slotIdx),
			zap.Int("field_count", len(clonedSchema.GetFields())),
			zap.Strings("added_fields", added),
			zap.Int64("schema_update_version", version),
		}
		if deriveErr != nil {
			fields = append(fields, zap.NamedError("descriptor_adapt_error", deriveErr))
		}
		w.opts.Logger.Info("observed BigQuery table schema update on write stream", fields...)
	}
	if w.opts.OnSchemaUpdate != nil {
		var clonedDesc *descriptorpb.DescriptorProto
		if derivedDesc != nil {
			clonedDesc = proto.CloneOf(derivedDesc)
		}
		w.opts.OnSchemaUpdate(UpdatedSchemaEvent{
			Table:       w.opts.TableID(),
			Signal:      w.opts.Signal,
			Slot:        slotIdx,
			Version:     version,
			FieldCount:  len(clonedSchema.GetFields()),
			AddedFields: append([]string(nil), added...),
			Schema:      proto.CloneOf(clonedSchema),
			Descriptor:  clonedDesc,
			ObservedAt:  observedAt,
		})
	}
}

func effectiveFieldMode(m storagepb.TableFieldSchema_Mode) storagepb.TableFieldSchema_Mode {
	if m == storagepb.TableFieldSchema_MODE_UNSPECIFIED {
		return storagepb.TableFieldSchema_NULLABLE
	}
	return m
}

func schemaForDescriptorAdapt(ts *storagepb.TableSchema) *storagepb.TableSchema {
	out := proto.CloneOf(ts)
	normalizeUnspecifiedFieldModes(out.GetFields())
	return out
}

func normalizeUnspecifiedFieldModes(fields []*storagepb.TableFieldSchema) {
	for _, f := range fields {
		if f == nil {
			continue
		}
		if f.GetMode() == storagepb.TableFieldSchema_MODE_UNSPECIFIED {
			f.Mode = storagepb.TableFieldSchema_NULLABLE
		}
		if len(f.GetFields()) > 0 {
			normalizeUnspecifiedFieldModes(f.GetFields())
		}
	}
}

// isSchemaCoveredBy reports whether every field (and nested STRUCT subfield) in
// candidate already exists in current with identical BigQuery column type,
// mode, constraints, default value expression, timestamp precision, and range
// element type (matching field names case-insensitively). It suppresses stale
// or subset UpdatedSchema notifications arriving out of order across concurrent
// stream-pool slots or late tracked results, while returning false whenever any
// column's type, mode, or constraint changed incompatibly.
func isSchemaCoveredBy(candidate, current *storagepb.TableSchema) bool {
	if candidate == nil || current == nil {
		return candidate == current
	}
	candFields := candidate.GetFields()
	curFields := current.GetFields()
	if len(candFields) == 0 {
		return len(curFields) == 0
	}
	return isFieldsCoveredBy(candFields, curFields)
}

func isFieldsCoveredBy(candFields, curFields []*storagepb.TableFieldSchema) bool {
	if len(candFields) == 0 {
		return true
	}
	if len(candFields) > len(curFields) {
		return false
	}
	if len(curFields) <= 8 {
		for i, cf := range candFields {
			if cf == nil {
				return false
			}
			// Reject duplicate candidate field names so two colliding fields
			// cannot match a single destination field.
			for j := range i {
				if strings.EqualFold(candFields[j].GetName(), cf.GetName()) {
					return false
				}
			}
			var match *storagepb.TableFieldSchema
			for _, tf := range curFields {
				if tf != nil && strings.EqualFold(tf.GetName(), cf.GetName()) {
					match = tf
					break
				}
			}
			if match == nil || !fieldAttributesMatch(cf, match) {
				return false
			}
		}
		return true
	}

	curByName := make(map[string]*storagepb.TableFieldSchema, len(curFields))
	for _, tf := range curFields {
		if tf == nil {
			continue
		}
		curByName[strings.ToLower(tf.GetName())] = tf
	}
	seenCand := make(map[string]struct{}, len(candFields))
	for _, cf := range candFields {
		if cf == nil {
			return false
		}
		key := strings.ToLower(cf.GetName())
		if _, dup := seenCand[key]; dup {
			return false
		}
		seenCand[key] = struct{}{}
		match := curByName[key]
		if match == nil || !fieldAttributesMatch(cf, match) {
			return false
		}
	}
	return true
}

func fieldAttributesMatch(cand, cur *storagepb.TableFieldSchema) bool {
	if cand.GetType() != cur.GetType() ||
		effectiveFieldMode(cand.GetMode()) != effectiveFieldMode(cur.GetMode()) ||
		cand.GetMaxLength() != cur.GetMaxLength() ||
		cand.GetPrecision() != cur.GetPrecision() ||
		cand.GetScale() != cur.GetScale() ||
		cand.GetDefaultValueExpression() != cur.GetDefaultValueExpression() ||
		!proto.Equal(cand.GetTimestampPrecision(), cur.GetTimestampPrecision()) ||
		!proto.Equal(cand.GetRangeElementType(), cur.GetRangeElementType()) {
		return false
	}
	return isFieldsCoveredBy(cand.GetFields(), cur.GetFields())
}

func diffAddedFields(
	prev *updatedSchemaState,
	initialDesc *descriptorpb.DescriptorProto,
	next *storagepb.TableSchema,
) []string {
	switch {
	case prev != nil && prev.schema != nil:
		return diffSchemaFields("", prev.schema.GetFields(), next.GetFields())
	case initialDesc != nil:
		return diffInitialDescriptorFields(initialDesc, next.GetFields())
	default:
		return nil
	}
}

func diffInitialDescriptorFields(
	initialDesc *descriptorpb.DescriptorProto,
	nextFields []*storagepb.TableFieldSchema,
) []string {
	if md := resolveInitialMessageDescriptor(initialDesc); md != nil {
		return diffMessageDescriptorFields("", md, nextFields)
	}
	return diffDescriptorProtoFields("", initialDesc, nil, nextFields)
}

func resolveInitialMessageDescriptor(dp *descriptorpb.DescriptorProto) protoreflect.MessageDescriptor {
	if dp == nil || dp.GetName() == "" {
		return nil
	}
	fdp := &descriptorpb.FileDescriptorProto{
		Name:        proto.String("initial_writer_schema.proto"),
		Syntax:      proto.String("proto2"),
		MessageType: []*descriptorpb.DescriptorProto{proto.CloneOf(dp)},
	}
	fd, err := protodesc.NewFile(fdp, nil)
	if err != nil {
		return nil
	}
	return fd.Messages().ByName(protoreflect.Name(dp.GetName()))
}

func diffMessageDescriptorFields(
	prefix string,
	prevMsg protoreflect.MessageDescriptor,
	nextFields []*storagepb.TableFieldSchema,
) []string {
	prevFields := prevMsg.Fields()
	prevByName := make(map[string]protoreflect.FieldDescriptor, prevFields.Len())
	for i := range prevFields.Len() {
		fd := prevFields.Get(i)
		prevByName[strings.ToLower(string(fd.Name()))] = fd
	}
	var added []string
	for _, nf := range nextFields {
		if nf == nil {
			continue
		}
		path := prefix + nf.GetName()
		pf, exists := prevByName[strings.ToLower(nf.GetName())]
		if !exists {
			added = append(added, path)
			continue
		}
		if len(nf.GetFields()) > 0 {
			if pf.Kind() == protoreflect.MessageKind && pf.Message() != nil {
				added = append(added, diffMessageDescriptorFields(path+".", pf.Message(), nf.GetFields())...)
			} else {
				added = append(added, diffSchemaFields(path+".", nil, nf.GetFields())...)
			}
		}
	}
	return added
}

func diffDescriptorProtoFields(
	prefix string,
	prevMsg *descriptorpb.DescriptorProto,
	ancestors []*descriptorpb.DescriptorProto,
	nextFields []*storagepb.TableFieldSchema,
) []string {
	prevByName := make(map[string]*descriptorpb.FieldDescriptorProto, len(prevMsg.GetField()))
	for _, f := range prevMsg.GetField() {
		if f != nil {
			prevByName[strings.ToLower(f.GetName())] = f
		}
	}
	scope := make([]*descriptorpb.DescriptorProto, len(ancestors)+1)
	copy(scope, ancestors)
	scope[len(ancestors)] = prevMsg

	var added []string
	for _, nf := range nextFields {
		if nf == nil {
			continue
		}
		path := prefix + nf.GetName()
		pf, exists := prevByName[strings.ToLower(nf.GetName())]
		if !exists {
			added = append(added, path)
			continue
		}
		if len(nf.GetFields()) > 0 {
			if nested := resolveNestedDescriptorProto(scope, pf.GetTypeName()); nested != nil {
				added = append(added, diffDescriptorProtoFields(path+".", nested, scope, nf.GetFields())...)
			} else if pf.GetType() != descriptorpb.FieldDescriptorProto_TYPE_MESSAGE {
				added = append(added, diffSchemaFields(path+".", nil, nf.GetFields())...)
			}
		}
	}
	return added
}

func resolveNestedDescriptorProto(
	scope []*descriptorpb.DescriptorProto,
	typeName string,
) *descriptorpb.DescriptorProto {
	trimmed := strings.TrimPrefix(typeName, ".")
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, ".")
	walkNested := func(base *descriptorpb.DescriptorProto, names []string) *descriptorpb.DescriptorProto {
		cur := base
		for _, name := range names {
			var next *descriptorpb.DescriptorProto
			for _, nt := range cur.GetNestedType() {
				if nt.GetName() == name {
					next = nt
					break
				}
			}
			if next == nil {
				return nil
			}
			cur = next
		}
		return cur
	}
	if len(scope) > 0 && parts[0] == scope[0].GetName() {
		if len(parts) == 1 {
			return scope[0]
		}
		if found := walkNested(scope[0], parts[1:]); found != nil {
			return found
		}
	}
	for i := len(scope) - 1; i >= 0; i-- {
		if found := walkNested(scope[i], parts); found != nil {
			return found
		}
	}
	return nil
}

func diffSchemaFields(prefix string, prevFields, nextFields []*storagepb.TableFieldSchema) []string {
	prevByName := make(map[string]*storagepb.TableFieldSchema, len(prevFields))
	for _, f := range prevFields {
		if f != nil {
			prevByName[strings.ToLower(f.GetName())] = f
		}
	}
	var added []string
	for _, nf := range nextFields {
		if nf == nil {
			continue
		}
		path := prefix + nf.GetName()
		pf, exists := prevByName[strings.ToLower(nf.GetName())]
		if !exists {
			added = append(added, path)
			continue
		}
		if len(nf.GetFields()) > 0 {
			added = append(added, diffSchemaFields(path+".", pf.GetFields(), nf.GetFields())...)
		}
	}
	return added
}

// LastUpdatedSchema returns a defensive clone of the most recent
// AppendRowsResponse.UpdatedSchema observed on an acknowledged append, or nil
// if none has been received (empty TableSchema notifications with no fields
// are ignored).
//
// Because stale/subset UpdatedSchema notifications are suppressed to keep
// additive rollouts (ALTER TABLE ... ADD COLUMN) monotonic across stream
// slots, a column-only removal (ALTER TABLE ... DROP COLUMN) produces a strict
// subset of the recorded schema and does not advance LastUpdatedSchema (the
// previously recorded fields remain present).
func (w *Writer) LastUpdatedSchema() *storagepb.TableSchema {
	st := w.latestSchema.Load()
	if st == nil || st.schema == nil {
		return nil
	}
	return proto.CloneOf(st.schema)
}

// LastUpdatedDescriptor returns a defensive clone of the self-contained
// normalized proto2 row descriptor derived from LastUpdatedSchema, or nil if
// no schema update has been received or descriptor adaptation did not succeed.
func (w *Writer) LastUpdatedDescriptor() *descriptorpb.DescriptorProto {
	st := w.latestSchema.Load()
	if st == nil || st.descriptor == nil {
		return nil
	}
	return proto.CloneOf(st.descriptor)
}

// UpdatedSchemaCount returns the number of distinct server-reported
// UpdatedSchema transitions observed on acknowledged appends. It is read from
// the same atomic snapshot as LastUpdatedSchema and LastUpdatedDescriptor so
// callers never observe an incremented count paired with an older or nil
// schema.
func (w *Writer) UpdatedSchemaCount() int64 {
	st := w.latestSchema.Load()
	if st == nil {
		return 0
	}
	return st.version
}

// UpdatedSchemaNotifications returns the total number of acknowledged
// AppendRowsResponse messages that carried a non-nil, non-empty UpdatedSchema,
// including duplicate or stale-subset notifications across stream slots or
// repeated responses.
func (w *Writer) UpdatedSchemaNotifications() int64 {
	return w.rawSchemaNotifications.Load()
}

// requestEnvelopeOverheadBytes reserves space in each AppendRows request for
// outer protobuf framing outside ProtoRows.serialized_rows.
const requestEnvelopeOverheadBytes = 64

// rowWireBytes returns the protobuf wire size of one serialized row inside
// ProtoRows.serialized_rows (1-byte field tag + varint length prefix + payload).
func rowWireBytes(row []byte) int {
	return 1 + protowire.SizeVarint(uint64(len(row))) + len(row)
}

// descriptorProtoSize wraps proto.Size for DescriptorProto sizing so unit tests
// can verify that NewWriter computes the wire size once and Append never
// re-walks the descriptor.
var descriptorProtoSize = func(d *descriptorpb.DescriptorProto) int {
	return proto.Size(d)
}

// tableRefWireLen returns len(managedwriter.TableParentFromParts(project, dataset, table))
// without allocating a formatted string on the hot path.
func tableRefWireLen(project, dataset, table string) int {
	return len("projects/") + len(project) + len("/datasets/") + len(dataset) + len("/tables/") + len(table)
}

// envelopeOverheadBytes returns the conservative AppendRowsRequest wire
// framing overhead outside ProtoRows.serialized_rows, including the write
// stream name, schema descriptor, and trace ID that managedwriter sends on the
// wire.
func (w *Writer) envelopeOverheadBytes() int {
	size := requestEnvelopeOverheadBytes
	if w.opts.Descriptor != nil {
		if w.descriptorWireBytesCached {
			size += w.descriptorWireBytes + 16
		} else {
			size += descriptorProtoSize(w.opts.Descriptor) + 16
		}
	}
	if w.opts.Table != "" {
		size += tableRefWireLen(w.opts.Project, w.opts.Dataset, w.opts.Table) + len("/streams/_default") + 8
	}
	if w.opts.TraceID != "" {
		size += len(w.opts.TraceID) + 8
	}
	return size
}

func (w *Writer) requestWireBytes(req [][]byte) int {
	size := w.envelopeOverheadBytes()
	for _, row := range req {
		size += rowWireBytes(row)
	}
	return size
}

// boundedRequestBytes returns the full unclipped conservative wire-byte
// reservation for req when pool-wide byte budgeting is active. Reservations
// are never clipped to MaxInflightBytes: a single sub-request whose wire size
// exceeds MaxInflightBytes waits until inflightBytes == 0 and then holds its
// full byte count exclusively while in flight.
func (w *Writer) boundedRequestBytes(req [][]byte) int {
	if w.opts.MaxInflightBytes <= 0 {
		return 0
	}
	return w.requestWireBytes(req)
}

// SplitRequests groups serialized rows into requests that stay under the size
// threshold, accounting for per-row ProtoRows wire framing and a fixed
// per-request envelope reserve.
//
// A row larger than the threshold on its own is emitted as a single-row
// request: the caller is responsible for rejecting oversized rows before this
// point, and silently dropping one here would lose data without a count.
func SplitRequests(rows [][]byte, maxBytes int) [][][]byte {
	slices := splitRequestSlices(rows, maxBytes)
	out := make([][][]byte, len(slices))
	for i, s := range slices {
		out[i] = s.rows
	}
	return out
}

func splitRequestSlices(rows [][]byte, maxBytes int) []requestSlice {
	return splitRequestSlicesWithEnvelope(rows, maxBytes, requestEnvelopeOverheadBytes)
}

func splitRequestSlicesWithEnvelope(rows [][]byte, maxBytes, envelopeBytes int) []requestSlice {
	if len(rows) == 0 {
		return nil
	}
	if envelopeBytes < requestEnvelopeOverheadBytes {
		envelopeBytes = requestEnvelopeOverheadBytes
	}
	if maxBytes <= 0 {
		size := envelopeBytes
		for _, row := range rows {
			size += rowWireBytes(row)
		}
		return []requestSlice{{rows: rows, bytes: size, splitLimitBytes: maxBytes}}
	}
	envelope := envelopeBytes
	if maxBytes <= envelope {
		envelope = 0
	}
	var (
		out     []requestSlice
		current [][]byte
		size    = envelope
	)
	for _, row := range rows {
		n := rowWireBytes(row)
		if len(current) > 0 && size+n > maxBytes {
			out = append(out, requestSlice{
				rows:            current,
				bytes:           size,
				splitLimitBytes: maxBytes,
			})
			current, size = nil, envelope
		}
		current = append(current, row)
		size += n
	}
	if len(current) > 0 {
		out = append(out, requestSlice{
			rows:            current,
			bytes:           size,
			splitLimitBytes: maxBytes,
		})
	}
	return out
}

// Close shuts all stream slots down and waits for all background constructors,
// in-flight appends, drainers, and teardowns to finish.
func (w *Writer) Close() error {
	return w.CloseContext(context.Background())
}

// CloseContext initiates shutdown of all stream slots and waits for teardown
// until it completes or ctx expires. Cancellation is always signaled to slots,
// constructors, and stream lifecycles synchronously before waiting, even when
// ctx is already canceled.
func (w *Writer) CloseContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	w.mu.Lock()
	if w.closed {
		cancelDone := w.cancelDone
		done := w.closeDone
		w.mu.Unlock()
		if cancelDone != nil {
			<-cancelDone
		}
		return w.waitCloseDone(ctx, done)
	}
	w.closed = true
	cancelDone := make(chan struct{})
	w.cancelDone = cancelDone
	done := make(chan struct{})
	w.closeDone = done
	slots := w.ensureSlotsLocked()
	cancel := w.ownedCancel
	if w.byteSignal != nil {
		close(w.byteSignal)
		w.byteSignal = nil
	}
	w.mu.Unlock()

	var gens []*streamGeneration
	for _, slot := range slots {
		slot.mu.Lock()
		slot.closed = true
		slot.abortStreamCreationLocked(errWriterClosed)
		if gen := slot.ms; gen != nil {
			slot.ms = nil
			slot.beginTransportCloseLocked(gen)
			w.startGenerationTeardownLocked(gen)
			slot.releaseGenerationSlotLocked(gen)
			gens = append(gens, gen)
		}
		slot.notifyGenerationChangeLocked()
		slot.mu.Unlock()
	}

	if cancel != nil {
		cancel()
	}
	for _, gen := range gens {
		if gen.createCancel != nil {
			gen.createCancel()
		}
	}
	close(cancelDone)

	finishClose := func() {
		var errs []error
		if len(gens) > 0 {
			func() {
				defer w.armWriterInterrupt()()
				if len(gens) == 1 {
					if err := w.closeGeneration(gens[0]); err != nil {
						errs = append(errs, err)
					}
					w.completeGenerationTeardown(gens[0])
				} else {
					genErrs := make([]error, len(gens))
					var genWG sync.WaitGroup
					genWG.Add(len(gens))
					for i, gen := range gens {
						go func(idx int, g *streamGeneration) {
							defer genWG.Done()
							genErrs[idx] = w.closeGeneration(g)
							w.completeGenerationTeardown(g)
						}(i, gen)
					}
					genWG.Wait()
					errs = genErrs
				}
			}()
		}
		w.constructorWG.Wait()
		// All Append calls must finish registering any asynchronous result owner
		// before cancellation and Wait; this ordering avoids Add/Wait races.
		w.appendWG.Wait()
		w.drainWG.Wait()
		w.teardownWG.Wait()
		for _, slot := range slots {
			if err := slot.closeTransport(); err != nil {
				errs = append(errs, err)
			}
		}
		if w.ownedClient != nil {
			if err := w.ownedClient.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		err := errors.Join(errs...)
		w.mu.Lock()
		w.closeErr = err
		w.mu.Unlock()
		close(done)
	}

	if ctx.Done() == nil {
		finishClose()
		w.mu.Lock()
		err := w.closeErr
		w.mu.Unlock()
		return err
	}

	go finishClose()
	return w.waitCloseDone(ctx, done)
}

func (w *Writer) waitCloseDone(ctx context.Context, done <-chan struct{}) error {
	if done != nil {
		select {
		case <-done:
			w.mu.Lock()
			err := w.closeErr
			w.mu.Unlock()
			return err
		default:
		}
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	w.mu.Lock()
	err := w.closeErr
	w.mu.Unlock()
	return err
}

// realStream adapts *managedwriter.ManagedStream to the stream interface.
type realStream struct{ ms *managedwriter.ManagedStream }

func (r realStream) AppendRows(ctx context.Context, data [][]byte, opts ...managedwriter.AppendOption) (appendResult, error) {
	return r.ms.AppendRows(ctx, data, opts...)
}

const errMsgWriterNotAttached = "writer not currently attached"

// maxCloseErrorDepth bounds close-error recursion; deeper chains fail closed.
const maxCloseErrorDepth = 64

// isExpectedStreamCloseError matches managedwriter's expected terminal close
// sentinels (io.EOF, context.Canceled, and the exact non-multiplexed detach
// message) through single-error wrappers and multi-error joins. Every non-nil
// child of a multi-error reached during traversal must match, so multi-error
// wrappers are inspected before custom Is, single-error Unwrap, and Error()
// to prevent an expected branch or first-child message from masking unrelated
// siblings. For a single-error wrapper, its own matching Is is authoritative
// and stops traversal before unwrapping any inner errors.Join or multi-error;
// otherwise single-error wrappers are unwrapped before matching bare Error().
func isExpectedStreamCloseError(err error) bool {
	return isExpectedStreamCloseErrorDepth(err, 0)
}

func isExpectedStreamCloseErrorDepth(err error, depth int) bool {
	if err == nil || depth > maxCloseErrorDepth {
		return false
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		hasChild := false
		for _, sub := range multi.Unwrap() {
			if sub == nil {
				continue
			}
			hasChild = true
			if !isExpectedStreamCloseErrorDepth(sub, depth+1) {
				return false
			}
		}
		return hasChild
	}
	if matcher, ok := err.(interface{ Is(error) bool }); ok {
		if matcher.Is(io.EOF) || matcher.Is(context.Canceled) {
			return true
		}
	}
	if inner := errors.Unwrap(err); inner != nil {
		return isExpectedStreamCloseErrorDepth(inner, depth+1)
	}
	//nolint:errorlint // Unwrap() []error, Is(error), and Unwrap() error are already handled above.
	return err == io.EOF || err == context.Canceled || err.Error() == errMsgWriterNotAttached
}

// normalizeStreamCloseError maps expected managedwriter terminal close states
// to nil so clean shutdown is not reported as a failure. managedwriter records
// io.EOF for an intentionally closed stream, context.Canceled after
// Writer.CloseContext cancels the lifecycle context, and "writer not currently
// attached" in non-multiplexed mode when an in-flight ManagedStream.AppendRows
// already self-closed on <-ms.ctx.Done() before Close() ran.
func normalizeStreamCloseError(err error) error {
	if err == nil || isExpectedStreamCloseError(err) {
		return nil
	}
	return err
}

// Close reports a stream's expected terminal state as success.
func (r realStream) Close() error {
	return normalizeStreamCloseError(r.ms.Close())
}
