// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.uber.org/zap"
)

// DestinationKey uniquely identifies a BigQuery table managed by Router.
type DestinationKey struct {
	Project string
	Dataset string
	Table   string
}

// TableID returns the canonical "project.dataset.table" identifier for k.
func (k DestinationKey) TableID() string {
	return k.Project + "." + k.Dataset + "." + k.Table
}

// routedWriter is the narrow writer surface managed by Router. *Writer
// satisfies it directly; tests may substitute an in-memory fake via
// RouterOptions.NewWriter.
type routedWriter interface {
	Append(ctx context.Context, rows [][]byte) AppendOutcome
	Close() error
	CloseContext(ctx context.Context) error
}

// RouterOptions configures a bounded LRU pool of per-destination Writers.
type RouterOptions struct {
	// Base carries the shared WriterOptions template. Project, Dataset, and
	// Table are overwritten for each destination writer.
	Base WriterOptions
	// MaxDestinations bounds the number of concurrently live (unclosed)
	// destination writers managed by the pool. Values <= 0 default to 64.
	MaxDestinations int
	// IdleTTL evicts and closes idle destination writers after this duration.
	// Values <= 0 disable idle expiration.
	IdleTTL time.Duration
	// SweepInterval overrides how often the idle janitor checks for expired
	// writers. When <= 0, a bounded fraction of IdleTTL is used.
	SweepInterval time.Duration
	// AllowedDestinations optionally bounds the Router's persistent
	// per-destination recreation governor state to the finite configured
	// allowlist. When empty, governors are allocated lazily and pruned on
	// eviction once their outage streak has cleared.
	AllowedDestinations []DestinationKey
	// Now optionally replaces time.Now for LRU timestamps and idle expiration.
	Now func() time.Time
	// NewClient optionally constructs dedicated managedwriter.Clients outside
	// the router mutex, preventing a stalled GetWriteStream RPC on one cold
	// destination from holding a shared client mutex across sibling
	// destinations. When non-nil, Router marks Base.OwnedClient=true so each
	// destination Writer closes its own clients upon eviction or router
	// shutdown. When nil, all writers share NewRouter's client.
	//
	// Router calls it once to open a destination. A simplex Writer then calls
	// it once more for every further stream slot it uses, and again for a slot
	// whose client it had to interrupt, always after closing the old one. A
	// destination therefore never holds more than max(1, Base.StreamPoolSize)
	// clients, and each client needs a single connection. The client must stop
	// when ctx is canceled.
	NewClient func(ctx context.Context, dest DestinationKey) (*managedwriter.Client, error)
	// NewWriter optionally replaces NewWriter for unit testing.
	NewWriter func(ctx context.Context, client *managedwriter.Client, opts WriterOptions) routedWriter
}

const (
	defaultRouterMaxDestinations = 64
	maxRouterSweepInterval       = 30 * time.Second
	minRouterSweepInterval       = 10 * time.Millisecond
)

var (
	// ErrRouterPoolCapacityWait is wrapped around context cancellation or
	// deadline errors when Router.Acquire times out waiting for pool capacity
	// (liveWriters at maxDestinations) without obtaining a writer lease.
	ErrRouterPoolCapacityWait = errors.New("bigquery router: timed out waiting for writer pool capacity")
	errRouterClosed           = errors.New("writer is closed")
	errLeaseReleased          = errors.New("writer lease is released")
)

type routerEntry struct {
	key             DestinationKey
	clientCtx       context.Context
	clientCancel    context.CancelFunc
	dialCancel      context.CancelFunc
	dialDone        chan struct{}
	dialing         bool
	writer          routedWriter
	initErr         error
	initPanic       any
	ready           chan struct{}
	elem            *list.Element
	lastUsed        time.Time
	inFlight        int
	evicted         bool
	evicting        bool
	closingReserved bool
	closed          bool
	closeReason     string
}

// WriterLease pins a routed destination writer for the duration of an Append
// call so concurrent LRU eviction or idle expiration never closes the writer
// while Append is still in flight.
type WriterLease struct {
	router   *Router
	entry    *routerEntry
	released atomic.Bool
}

// Append delegates to the leased destination writer.
func (l *WriterLease) Append(ctx context.Context, rows [][]byte) AppendOutcome {
	if l == nil {
		return AppendOutcome{
			Err:     errRouterClosed,
			Verdict: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelShutdown},
		}
	}
	if l.released.Load() {
		return AppendOutcome{
			Err:     errLeaseReleased,
			Verdict: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelShutdown},
		}
	}
	if l.entry == nil || l.entry.writer == nil {
		return AppendOutcome{
			Err:     errRouterClosed,
			Verdict: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelShutdown},
		}
	}
	return l.entry.writer.Append(ctx, rows)
}

// Release releases the lease, wakes any Acquire waiters blocked at capacity,
// and closes the writer if shutdown detached it while this lease was active.
func (l *WriterLease) Release() {
	if l == nil || l.router == nil || l.entry == nil {
		return
	}
	if l.released.CompareAndSwap(false, true) {
		l.router.release(l.entry)
	}
}

// Router manages a bounded LRU pool of per-destination Writers (using either
// clients of their own via RouterOptions.NewClient or a shared client passed to
// NewRouter). Evicted and idle writers are always closed outside the pool
// mutex and only when no leases are in flight. The total number of live
// (unclosed) writers — resident plus draining/closing — never exceeds
// MaxDestinations, capping open streams at
// MaxDestinations * effective stream_pool_size.
type Router struct {
	lifetimeCtx     context.Context
	evictCtx        context.Context
	evictCancel     context.CancelFunc
	client          *managedwriter.Client
	baseOpts        WriterOptions
	maxDestinations int
	idleTTL         time.Duration
	now             func() time.Time
	newClient       func(ctx context.Context, dest DestinationKey) (*managedwriter.Client, error)
	newWriter       func(ctx context.Context, client *managedwriter.Client, opts WriterOptions) routedWriter

	mu                sync.Mutex
	entries           map[DestinationKey]*routerEntry
	opening           map[DestinationKey]chan struct{}
	closingCount      map[DestinationKey]int
	allowedDests      map[DestinationKey]struct{}
	governors         map[DestinationKey]*recreateGovernor
	lru               *list.List
	liveWriters       int
	inFlightEvictions int
	waitCh            chan struct{}
	closed            bool
	shutdownCtx       context.Context
	shutdownCloseErrs []error

	// Test-only hooks for deterministic synchronization without sleeps.
	onCoalesceWait          func(DestinationKey)
	onClosingWait           func(DestinationKey)
	onCapacityWait          func(DestinationKey)
	onBeforeInitFailRelease func(DestinationKey)

	activeLeases sync.WaitGroup
	closeWG      sync.WaitGroup

	stopOnce    sync.Once
	stopCh      chan struct{}
	janitorDone chan struct{}
}

// NewRouter creates a bounded LRU pool of per-destination Writers. Callers
// must call Close or CloseContext when done.
func NewRouter(ctx context.Context, client *managedwriter.Client, opts RouterOptions) *Router {
	if ctx == nil {
		ctx = context.Background()
	}
	maxDest := opts.MaxDestinations
	if maxDest <= 0 {
		maxDest = defaultRouterMaxDestinations
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = opts.Base.Now
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	factory := opts.NewWriter
	if factory == nil {
		factory = func(wCtx context.Context, c *managedwriter.Client, wOpts WriterOptions) routedWriter {
			return NewWriter(wCtx, c, wOpts)
		}
	}
	evictCtx, evictCancel := context.WithCancel(ctx)
	r := &Router{
		lifetimeCtx:     ctx,
		evictCtx:        evictCtx,
		evictCancel:     evictCancel,
		client:          client,
		baseOpts:        opts.Base,
		maxDestinations: maxDest,
		idleTTL:         opts.IdleTTL,
		now:             nowFn,
		newClient:       opts.NewClient,
		newWriter:       factory,
		entries:         make(map[DestinationKey]*routerEntry, min(maxDest, 64)),
		opening:         make(map[DestinationKey]chan struct{}),
		closingCount:    make(map[DestinationKey]int),
		governors:       make(map[DestinationKey]*recreateGovernor, len(opts.AllowedDestinations)),
		lru:             list.New(),
		waitCh:          make(chan struct{}),
		stopCh:          make(chan struct{}),
	}
	if len(opts.AllowedDestinations) > 0 {
		r.allowedDests = make(map[DestinationKey]struct{}, len(opts.AllowedDestinations))
		for _, dest := range opts.AllowedDestinations {
			if _, exists := r.allowedDests[dest]; exists {
				continue
			}
			r.allowedDests[dest] = struct{}{}
			r.governors[dest] = &recreateGovernor{}
		}
	}
	if opts.IdleTTL > 0 {
		interval := opts.SweepInterval
		if interval <= 0 {
			interval = min(opts.IdleTTL/2, maxRouterSweepInterval)
			if interval < minRouterSweepInterval {
				interval = minRouterSweepInterval
			}
		}
		r.janitorDone = make(chan struct{})
		go r.runJanitor(interval)
	}
	return r
}

func (r *Router) notifyLocked() {
	close(r.waitCh)
	r.waitCh = make(chan struct{})
}

func (r *Router) runJanitor(interval time.Duration) {
	defer close(r.janitorDone)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case <-r.lifetimeCtx.Done():
			return
		case <-ticker.C:
			r.SweepIdle(r.lifetimeCtx)
		}
	}
}

// Len returns the number of currently resident (non-evicted) destination
// entries in the pool.
func (r *Router) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.entries)
}

// ActiveStreamCount returns the upper-bound stream count across ALL live
// (unclosed) destination writers — resident plus draining/closing — multiplied
// by effective stream_pool_size.
func (r *Router) ActiveStreamCount() int {
	poolSize := r.baseOpts.StreamPoolSize
	if poolSize < 1 {
		poolSize = 1
	}
	r.mu.Lock()
	live := r.liveWriters
	r.mu.Unlock()
	return live * poolSize
}

// SweepIdle evicts and closes all resident entries that have no in-flight
// appends and have been idle for at least IdleTTL.
func (r *Router) SweepIdle(ctx context.Context) {
	if r.idleTTL <= 0 {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	toClose := r.collectExpiredLocked(r.now())
	r.mu.Unlock()
	r.closeEntries(ctx, toClose, "idle_ttl")
}

func (r *Router) collectExpiredLocked(now time.Time) []*routerEntry {
	if r.idleTTL <= 0 {
		return nil
	}
	var toClose []*routerEntry
	for elem := r.lru.Back(); elem != nil; {
		prev := elem.Prev()
		e := elem.Value.(*routerEntry)
		if e.inFlight == 0 && !e.dialing && now.Sub(e.lastUsed) >= r.idleTTL {
			r.lru.Remove(elem)
			delete(r.entries, e.key)
			e.elem = nil
			e.evicted = true
			if !e.closed {
				e.closed = true
				if !e.evicting {
					e.evicting = true
					r.inFlightEvictions++
				}
				if !e.closingReserved {
					e.closingReserved = true
					r.closingCount[e.key]++
				}
				r.closeWG.Add(1)
				toClose = append(toClose, e)
			}
		}
		elem = prev
	}
	return toClose
}

// Acquire returns a pinned lease for dest's Writer, creating one on miss.
// When all MaxDestinations slots are occupied by live writers, Acquire first
// evicts and closes an idle (inFlight == 0) LRU entry; if all slots are
// currently busy or closing, it waits bounded by ctx.Done() or Router close
// rather than exceeding MaxDestinations or opening duplicate writers for dest.
func (r *Router) Acquire(ctx context.Context, dest DestinationKey) (*WriterLease, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var (
		amOpener          bool
		myOpenCh          chan struct{}
		muHeld            bool
		waitedForCapacity bool
	)
	capacityWaitErr := func(ctxErr error) error {
		return fmt.Errorf("%w: %w", ErrRouterPoolCapacityWait, ctxErr)
	}
	lockMu := func() {
		r.mu.Lock()
		muHeld = true
	}
	unlockMu := func() {
		muHeld = false
		r.mu.Unlock()
	}
	releaseOpenerLocked := func() {
		if amOpener {
			delete(r.opening, dest)
			close(myOpenCh)
			amOpener = false
			myOpenCh = nil
		}
	}
	defer func() {
		if amOpener {
			if !muHeld {
				r.mu.Lock()
				muHeld = true
			}
			releaseOpenerLocked()
		}
		if muHeld {
			muHeld = false
			r.mu.Unlock()
		}
	}()

	for {
		lockMu()
		if r.closed {
			releaseOpenerLocked()
			unlockMu()
			return nil, errRouterClosed
		}
		if err := ctx.Err(); err != nil {
			releaseOpenerLocked()
			unlockMu()
			if waitedForCapacity {
				return nil, capacityWaitErr(err)
			}
			return nil, err
		}
		now := r.now()

		if e, ok := r.entries[dest]; ok {
			releaseOpenerLocked()
			r.lru.MoveToFront(e.elem)
			e.inFlight++
			e.lastUsed = now
			r.activeLeases.Add(1)
			unlockMu()
			return r.waitForEntry(ctx, e, false, waitedForCapacity, capacityWaitErr)
		}

		// Coalesce concurrent misses for the same uncached destination behind
		// one in-flight opener so N simultaneous Acquires evict at most 1 idle
		// writer instead of N idle writers.
		if !amOpener {
			if openCh, inProgress := r.opening[dest]; inProgress {
				hook := r.onCoalesceWait
				unlockMu()
				// r.opening[dest] is only visible across an unlock while the
				// opener is blocked waiting for pool capacity, so coalescing
				// here is a capacity wait.
				waitedForCapacity = true
				if hook != nil {
					hook(dest)
				}
				select {
				case <-openCh:
					continue
				case <-ctx.Done():
					return nil, capacityWaitErr(ctx.Err())
				}
			}
		}

		// Never open a second concurrent writer for the same destination while
		// a previous writer for dest is still finishing CloseContext.
		if r.closingCount[dest] > 0 {
			ch := r.waitCh
			hook := r.onClosingWait
			unlockMu()
			if hook != nil {
				hook(dest)
			}
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				if waitedForCapacity {
					return nil, capacityWaitErr(ctx.Err())
				}
				return nil, ctx.Err()
			}
		}

		if !amOpener {
			myOpenCh = make(chan struct{})
			r.opening[dest] = myOpenCh
			amOpener = true
		}

		if r.liveWriters >= r.maxDestinations {
			// Only start a new eviction when in-flight evictions will not
			// already free enough slots for all active openers. This prevents
			// both wakeups from unrelated releases and abandoned-opener
			// handoffs from evicting additional healthy idle writers.
			freeAfterEvictions := r.maxDestinations - (r.liveWriters - r.inFlightEvictions)
			if freeAfterEvictions < len(r.opening) {
				if expired := r.collectExpiredLocked(now); len(expired) > 0 {
					ch := r.waitCh
					unlockMu()
					for _, exp := range expired {
						go r.closeOne(r.evictCtx, exp, "idle_ttl")
					}
					waitedForCapacity = true
					select {
					case <-ch:
						continue
					case <-ctx.Done():
						return nil, capacityWaitErr(ctx.Err())
					}
				}
				if victim := r.pickIdleEvictionVictimLocked(); victim != nil {
					r.lru.Remove(victim.elem)
					delete(r.entries, victim.key)
					victim.elem = nil
					victim.evicted = true
					victim.closed = true
					if !victim.evicting {
						victim.evicting = true
						r.inFlightEvictions++
					}
					if !victim.closingReserved {
						victim.closingReserved = true
						r.closingCount[victim.key]++
					}
					r.closeWG.Add(1)
					ch := r.waitCh
					unlockMu()
					go r.closeOne(r.evictCtx, victim, "lru_capacity")
					waitedForCapacity = true
					select {
					case <-ch:
						continue
					case <-ctx.Done():
						return nil, capacityWaitErr(ctx.Err())
					}
				}
			}
			ch := r.waitCh
			hook := r.onCapacityWait
			unlockMu()
			waitedForCapacity = true
			if hook != nil {
				hook(dest)
			}
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return nil, capacityWaitErr(ctx.Err())
			}
		}

		clientCtx, clientCancel := context.WithCancel(r.evictCtx)
		if r.newClient != nil {
			// Run the cold client dial decoupled from any individual caller's
			// context so canceling or timing out the opener never aborts a
			// shared dial while coalesced healthy waiters remain. The dial is
			// canceled only when the last active waiter leaves or on Router
			// close. The first client serves slot 0 only, so slotCtx can end
			// without ending the destination's lifetime context.
			slotCtx, slotCancel := context.WithCancel(clientCtx)
			entry := &routerEntry{
				key:          dest,
				clientCtx:    clientCtx,
				clientCancel: clientCancel,
				dialCancel:   slotCancel,
				dialDone:     make(chan struct{}),
				dialing:      true,
				ready:        make(chan struct{}),
				lastUsed:     now,
				inFlight:     1,
			}
			entry.elem = r.lru.PushFront(entry)
			r.entries[dest] = entry
			r.liveWriters++
			liveAfter := r.liveWriters
			gov := r.governorForLocked(dest)
			r.activeLeases.Add(1)
			r.closeWG.Add(1)
			releaseOpenerLocked()
			unlockMu()

			go r.runColdDial(slotCtx, entry, dest, slotCancel, gov, liveAfter)
			return r.waitForEntry(ctx, entry, true, waitedForCapacity, capacityWaitErr)
		}

		entry := &routerEntry{
			key:          dest,
			clientCtx:    clientCtx,
			clientCancel: clientCancel,
			ready:        make(chan struct{}),
			lastUsed:     now,
			inFlight:     1,
		}
		entry.elem = r.lru.PushFront(entry)
		r.entries[dest] = entry
		r.liveWriters++
		liveAfter := r.liveWriters
		gov := r.governorForLocked(dest)
		r.activeLeases.Add(1)
		releaseOpenerLocked()
		unlockMu()

		var (
			readyClosed  bool
			entrySettled bool
		)
		defer func() {
			if entrySettled {
				return
			}
			clientCancel()
			if !muHeld {
				lockMu()
			}
			if !entry.closed {
				if !entry.evicting {
					entry.evicting = true
					r.inFlightEvictions++
				}
				if !entry.closingReserved {
					entry.closingReserved = true
					r.closingCount[dest]++
				}
			}
			if entry.elem != nil {
				r.lru.Remove(entry.elem)
				entry.elem = nil
			}
			if r.entries[dest] == entry {
				delete(r.entries, dest)
			}
			entry.evicted = true
			if entry.closeReason == "" {
				entry.closeReason = "client_init_error"
			}
			if !readyClosed {
				entry.initErr = errors.New("router destination initialization panicked")
				close(entry.ready)
				readyClosed = true
			}
			r.notifyLocked()
			unlockMu()
			r.release(entry)
		}()

		wOpts := r.baseOpts
		wOpts.Project = dest.Project
		wOpts.Dataset = dest.Dataset
		wOpts.Table = dest.Table
		wOpts.OwnedClient = false
		wOpts.recreate = gov
		w := r.newWriter(clientCtx, r.client, wOpts)

		lockMu()
		entry.writer = w
		close(entry.ready)
		readyClosed = true
		wasClosed := r.closed
		unlockMu()
		entrySettled = true
		if wasClosed {
			r.release(entry)
			return nil, errRouterClosed
		}

		if r.baseOpts.Logger != nil {
			r.baseOpts.Logger.Info("activated routed destination writer",
				zap.String("destination", dest.TableID()),
				zap.Int("active_destinations", liveAfter),
				zap.Int("max_destinations", r.maxDestinations),
			)
		}

		return &WriterLease{router: r, entry: entry}, nil
	}
}

func (r *Router) waitForEntry(
	ctx context.Context,
	e *routerEntry,
	isOpener bool,
	waitedForCapacity bool,
	capacityWaitErr func(error) error,
) (*WriterLease, error) {
	select {
	case <-e.ready:
		if e.initPanic != nil && isOpener {
			r.release(e)
			panic(e.initPanic)
		}
		if e.initErr != nil {
			r.release(e)
			return nil, e.initErr
		}
		return &WriterLease{router: r, entry: e}, nil
	case <-ctx.Done():
		_, dialReady := r.releaseDialWaiter(e)
		if dialReady && e.initErr != nil {
			if waitedForCapacity && isContextStoppedError(e.initErr) {
				return nil, capacityWaitErr(ctx.Err())
			}
			return nil, e.initErr
		}
		if waitedForCapacity {
			return nil, capacityWaitErr(ctx.Err())
		}
		return nil, ctx.Err()
	}
}

func (r *Router) runColdDial(
	slotCtx context.Context,
	entry *routerEntry,
	dest DestinationKey,
	slotCancel context.CancelFunc,
	gov *recreateGovernor,
	liveAfter int,
) {
	defer r.closeWG.Done()
	defer close(entry.dialDone)

	var (
		createdClient *managedwriter.Client
		clientOwned   bool
		readyClosed   bool
		settled       bool
	)
	defer func() {
		if settled {
			return
		}
		rec := recover()
		slotCancel()
		entry.clientCancel()
		if createdClient != nil && !clientOwned {
			_ = createdClient.Close()
		}
		r.mu.Lock()
		if !entry.closed {
			if !entry.evicting && !r.closed {
				entry.evicting = true
				r.inFlightEvictions++
			}
			if !entry.closingReserved {
				entry.closingReserved = true
				r.closingCount[dest]++
			}
		}
		if entry.elem != nil {
			r.lru.Remove(entry.elem)
			entry.elem = nil
		}
		if r.entries[dest] == entry {
			delete(r.entries, dest)
		}
		entry.evicted = true
		entry.dialing = false
		if entry.closeReason == "" {
			entry.closeReason = "client_init_error"
		}
		if !readyClosed {
			entry.initErr = errors.New("router destination initialization panicked")
			entry.initPanic = rec
			close(entry.ready)
			readyClosed = true
		}
		r.notifyLocked()
		r.mu.Unlock()
		r.finishAbandonedDialClose(entry, dest)
	}()

	c, cErr := r.newClient(slotCtx, dest)
	if cErr != nil {
		slotCancel()
		entry.clientCancel()
		if c != nil {
			_ = c.Close()
		}
		r.failColdDial(entry, dest, cErr, true, &readyClosed)
		settled = true
		return
	}
	createdClient = c
	ownedClient := c != nil

	// Check before constructing a Writer whether the last waiter,
	// CloseContext, or router lifetime context already abandoned this entry
	// while NewClient was finishing.
	r.mu.Lock()
	abandoned := entry.evicted || r.closed || slotCtx.Err() != nil
	wasClosed := r.closed
	r.mu.Unlock()
	if abandoned {
		slotCancel()
		entry.clientCancel()
		if createdClient != nil {
			_ = createdClient.Close()
			createdClient = nil
		}
		err := context.Canceled
		if wasClosed {
			err = errRouterClosed
		} else if slotErr := slotCtx.Err(); slotErr != nil {
			err = slotErr
		}
		r.failColdDial(entry, dest, err, false, &readyClosed)
		settled = true
		return
	}

	wOpts := r.baseOpts
	wOpts.Project = dest.Project
	wOpts.Dataset = dest.Dataset
	wOpts.Table = dest.Table
	wOpts.OwnedClient = ownedClient
	wOpts.recreate = gov
	if ownedClient {
		// Every slot of a simplex writer dials a client of its own, so a
		// blocked send on one slot never costs the destination or its other
		// slots. A multiplexed writer has one client for all of them, and
		// can only be interrupted as a whole.
		wOpts.cancelClient = slotCancel
		wOpts.dialSlotClient = func(dialCtx context.Context) (*managedwriter.Client, error) {
			return r.newClient(dialCtx, dest)
		}
		wOpts.OnTransportInterrupt = func() {
			r.interruptEntry(entry)
		}
	}
	w := r.newWriter(entry.clientCtx, c, wOpts)
	clientOwned = ownedClient

	r.mu.Lock()
	entry.writer = w
	entry.dialing = false
	wasClosed = r.closed
	evicted := entry.evicted
	if wasClosed {
		entry.initErr = errRouterClosed
	} else if evicted {
		entry.initErr = context.Canceled
	}
	close(entry.ready)
	readyClosed = true
	r.notifyLocked()
	r.mu.Unlock()
	settled = true

	if wasClosed || evicted {
		r.finishAbandonedDialClose(entry, dest)
		return
	}

	if r.baseOpts.Logger != nil {
		r.baseOpts.Logger.Info("activated routed destination writer",
			zap.String("destination", dest.TableID()),
			zap.Int("active_destinations", liveAfter),
			zap.Int("max_destinations", r.maxDestinations),
		)
	}
}

func (r *Router) failColdDial(
	entry *routerEntry,
	dest DestinationKey,
	initErr error,
	runFailHook bool,
	readyClosed *bool,
) {
	r.mu.Lock()
	if !entry.closed {
		if !entry.evicting && !r.closed {
			entry.evicting = true
			r.inFlightEvictions++
		}
		if !entry.closingReserved {
			entry.closingReserved = true
			r.closingCount[dest]++
		}
	}
	if entry.elem != nil {
		r.lru.Remove(entry.elem)
		entry.elem = nil
	}
	if r.entries[dest] == entry {
		delete(r.entries, dest)
	}
	entry.evicted = true
	entry.dialing = false
	if entry.closeReason == "" {
		entry.closeReason = "client_init_error"
	}
	if r.closed && isContextStoppedError(initErr) {
		initErr = errRouterClosed
	}
	entry.initErr = initErr
	var hook func(DestinationKey)
	if runFailHook {
		hook = r.onBeforeInitFailRelease
	}
	r.notifyLocked()
	r.mu.Unlock()

	if hook != nil {
		hook(dest)
	}
	close(entry.ready)
	*readyClosed = true

	r.finishAbandonedDialClose(entry, dest)
}

func (r *Router) finishAbandonedDialClose(entry *routerEntry, dest DestinationKey) {
	r.mu.Lock()
	var (
		shouldClose bool
		closeCtx    context.Context
		reason      string
	)
	if entry.inFlight == 0 && entry.evicted && !entry.closed {
		entry.closed = true
		if !entry.closingReserved {
			entry.closingReserved = true
			r.closingCount[dest]++
		}
		r.closeWG.Add(1)
		shouldClose = true
		if r.closed {
			closeCtx = r.shutdownCtx
			reason = "shutdown"
		} else {
			closeCtx = r.evictCtx
			reason = entry.closeReason
			if reason == "" {
				reason = "client_init_error"
			}
		}
	}
	r.mu.Unlock()
	if !shouldClose {
		return
	}
	if closeCtx == nil {
		closeCtx = r.evictCtx
	}
	if err := r.closeOneErr(closeCtx, entry, reason); err != nil {
		r.mu.Lock()
		if r.closed {
			r.shutdownCloseErrs = append(r.shutdownCloseErrs, err)
		}
		r.mu.Unlock()
	}
}

func (r *Router) governorForLocked(dest DestinationKey) *recreateGovernor {
	if gov, ok := r.governors[dest]; ok {
		return gov
	}
	if len(r.allowedDests) > 0 {
		// Keep governor storage strictly bounded by the configured allowlist.
		return &recreateGovernor{}
	}
	gov := &recreateGovernor{}
	r.governors[dest] = gov
	return gov
}

func (r *Router) pickIdleEvictionVictimLocked() *routerEntry {
	for elem := r.lru.Back(); elem != nil; elem = elem.Prev() {
		e := elem.Value.(*routerEntry)
		if e.inFlight == 0 && !e.dialing {
			return e
		}
	}
	return nil
}

// interruptEntry detaches e from the resident pool (keeping its liveWriters
// slot reserved until teardown completes) and cancels e's per-destination
// transport context so a stalled managedwriter Send or Close unblocks promptly
// without affecting any sibling destination. It ends every stream of e's writer,
// so it serves only multiplexed writers, whose streams share one client; a
// simplex writer interrupts the stalled slot's own client instead.
func (r *Router) interruptEntry(e *routerEntry) {
	if e == nil {
		return
	}
	r.mu.Lock()
	var (
		closeNow bool
		reason   string
	)
	if r.entries[e.key] == e {
		if e.elem != nil {
			r.lru.Remove(e.elem)
			e.elem = nil
		}
		delete(r.entries, e.key)
	}
	e.evicted = true
	if e.closeReason == "" {
		e.closeReason = "transport_interrupt"
	}
	if !e.closed {
		if !e.evicting {
			e.evicting = true
			r.inFlightEvictions++
		}
		if !e.closingReserved {
			e.closingReserved = true
			r.closingCount[e.key]++
		}
		if e.inFlight == 0 && !e.dialing {
			e.closed = true
			r.closeWG.Add(1)
			closeNow = true
			reason = e.closeReason
		}
	}
	r.notifyLocked()
	r.mu.Unlock()

	if e.clientCancel != nil {
		e.clientCancel()
	}
	if closeNow {
		go r.closeOne(r.evictCtx, e, reason)
	}
}

func (r *Router) release(e *routerEntry) {
	_, _ = r.releaseEntry(e, false)
}

func (r *Router) releaseDialWaiter(e *routerEntry) (abortedDial, dialReady bool) {
	return r.releaseEntry(e, true)
}

func (r *Router) releaseEntry(e *routerEntry, fromDialWait bool) (abortedDial, dialReady bool) {
	defer r.activeLeases.Done()
	r.mu.Lock()
	e.inFlight--
	e.lastUsed = r.now()
	var (
		shouldClose bool
		asyncClose  bool
		closeCtx    context.Context
		reason      string
		dialCancel  context.CancelFunc
		dialDone    chan struct{}
	)
	if e.inFlight == 0 {
		if fromDialWait && e.dialing {
			if e.elem != nil {
				r.lru.Remove(e.elem)
				e.elem = nil
			}
			if r.entries[e.key] == e {
				delete(r.entries, e.key)
			}
			e.evicted = true
			if e.closeReason == "" {
				e.closeReason = "client_init_canceled"
			}
			if !e.closed {
				if !e.evicting && !r.closed {
					e.evicting = true
					r.inFlightEvictions++
				}
				if !e.closingReserved {
					e.closingReserved = true
					r.closingCount[e.key]++
				}
			}
			dialCancel = e.dialCancel
			dialDone = e.dialDone
			abortedDial = true
			dialReady = true
		} else if e.evicted && !e.closed {
			e.closed = true
			if !e.closingReserved {
				e.closingReserved = true
				r.closingCount[e.key]++
			}
			r.closeWG.Add(1)
			shouldClose = true
			if r.closed {
				closeCtx = r.shutdownCtx
				reason = "shutdown"
			} else {
				closeCtx = r.evictCtx
				reason = e.closeReason
				if reason == "" {
					reason = "evicted"
				}
				if e.writer != nil {
					if !e.evicting {
						e.evicting = true
						r.inFlightEvictions++
					}
					asyncClose = true
				}
			}
		}
		r.notifyLocked()
	}
	r.mu.Unlock()

	if abortedDial {
		if dialCancel != nil {
			dialCancel()
		}
		if dialDone != nil {
			<-dialDone
		}
		return true, true
	}

	if shouldClose {
		if closeCtx == nil {
			closeCtx = r.evictCtx
		}
		if asyncClose {
			go r.closeOne(closeCtx, e, reason)
			return false, false
		}
		if err := r.closeOneErr(closeCtx, e, reason); err != nil {
			r.mu.Lock()
			if r.closed {
				r.shutdownCloseErrs = append(r.shutdownCloseErrs, err)
			}
			r.mu.Unlock()
		}
		return false, fromDialWait && e.dialDone != nil
	}
	return false, false
}

func (r *Router) closeOne(ctx context.Context, e *routerEntry, reason string) {
	_ = r.closeOneErr(ctx, e, reason)
}

func (r *Router) closeOneErr(ctx context.Context, e *routerEntry, reason string) error {
	defer r.closeWG.Done()
	var remaining int
	defer func() {
		r.mu.Lock()
		hadWriter := e.writer != nil
		r.liveWriters--
		if e.evicting {
			r.inFlightEvictions--
			e.evicting = false
		}
		remaining = r.liveWriters
		if e.closingReserved {
			e.closingReserved = false
			r.closingCount[e.key]--
			if r.closingCount[e.key] <= 0 {
				delete(r.closingCount, e.key)
				if len(r.allowedDests) == 0 {
					if _, resident := r.entries[e.key]; !resident {
						if gov := r.governors[e.key]; gov != nil && !gov.recreateStreak.Load() {
							delete(r.governors, e.key)
						}
					}
				}
			}
		}
		r.notifyLocked()
		r.mu.Unlock()
		if r.baseOpts.Logger != nil && reason != "shutdown" && hadWriter {
			r.baseOpts.Logger.Info("evicted routed destination writer",
				zap.String("destination", e.key.TableID()),
				zap.String("reason", reason),
				zap.Int("active_destinations", remaining),
				zap.Int("max_destinations", r.maxDestinations),
			)
		}
	}()
	<-e.ready
	if e.dialCancel != nil {
		e.dialCancel()
	}
	if e.clientCancel != nil {
		e.clientCancel()
	}
	var closeErr error
	if e.writer != nil {
		closeErr = e.writer.CloseContext(ctx)
	}
	return closeErr
}

func (r *Router) closeEntries(ctx context.Context, entries []*routerEntry, reason string) {
	for _, e := range entries {
		r.closeOne(ctx, e, reason)
	}
}

// Append acquires a lease for dest, runs Append, and releases the lease.
func (r *Router) Append(ctx context.Context, dest DestinationKey, rows [][]byte) AppendOutcome {
	lease, err := r.Acquire(ctx, dest)
	if err != nil {
		err = MarkEndedBeforeSend(ctx, err)
		switch {
		case errors.Is(err, errRouterClosed):
			return AppendOutcome{
				Err:     err,
				Verdict: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelShutdown},
			}
		case errors.Is(err, context.DeadlineExceeded):
			return AppendOutcome{
				Err:     err,
				Verdict: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable},
			}
		case errors.Is(err, context.Canceled):
			return AppendOutcome{
				Err:     err,
				Verdict: Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelCanceled},
			}
		default:
			return AppendOutcome{
				Err:     err,
				Verdict: ClassifyClientError(err),
			}
		}
	}
	defer lease.Release()
	return lease.Append(ctx, rows)
}

// Close drains and closes all routed writers and stops the idle janitor.
func (r *Router) Close() error {
	return r.CloseContext(context.Background())
}

// SetOnCapacityWait registers an optional callback invoked whenever Acquire
// enters a pool-capacity wait for a destination.
func (r *Router) SetOnCapacityWait(fn func(DestinationKey)) {
	r.mu.Lock()
	r.onCapacityWait = fn
	r.mu.Unlock()
}

// CloseContext stops the idle janitor, detaches all resident destination
// writers, closes idle writers concurrently under ctx, and waits for in-flight
// leases and deferred closes to complete (bounded by ctx).
func (r *Router) CloseContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	stopCancel := context.AfterFunc(ctx, r.evictCancel)
	defer stopCancel()

	r.stopOnce.Do(func() {
		close(r.stopCh)
	})

	r.mu.Lock()
	r.closed = true
	r.shutdownCtx = ctx
	r.notifyLocked()
	var (
		toClose     []*routerEntry
		dialCancels []context.CancelFunc
	)
	for elem := r.lru.Front(); elem != nil; {
		next := elem.Next()
		e := elem.Value.(*routerEntry)
		r.lru.Remove(elem)
		delete(r.entries, e.key)
		e.elem = nil
		e.evicted = true
		if e.dialing && e.dialCancel != nil {
			dialCancels = append(dialCancels, e.dialCancel)
		}
		if e.inFlight == 0 && !e.dialing && !e.closed {
			e.closed = true
			if !e.closingReserved {
				e.closingReserved = true
				r.closingCount[e.key]++
			}
			r.closeWG.Add(1)
			toClose = append(toClose, e)
		}
		elem = next
	}
	r.mu.Unlock()

	for _, cancel := range dialCancels {
		cancel()
	}

	var (
		errMu     sync.Mutex
		errs      []error
		toCloseWG sync.WaitGroup
	)
	for _, e := range toClose {
		toCloseWG.Add(1)
		go func(entry *routerEntry) {
			defer toCloseWG.Done()
			if err := r.closeOneErr(ctx, entry, "shutdown"); err != nil {
				errMu.Lock()
				errs = append(errs, err)
				errMu.Unlock()
			}
		}(e)
	}

	done := make(chan struct{})
	go func() {
		if r.janitorDone != nil {
			<-r.janitorDone
		}
		r.activeLeases.Wait()
		toCloseWG.Wait()
		r.closeWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		r.evictCancel()
	case <-ctx.Done():
		r.evictCancel()
		errMu.Lock()
		errs = append(errs, ctx.Err())
		errMu.Unlock()
	}

	r.mu.Lock()
	deferredErrs := append([]error(nil), r.shutdownCloseErrs...)
	r.mu.Unlock()

	errMu.Lock()
	errs = append(errs, deferredErrs...)
	joined := errors.Join(errs...)
	errMu.Unlock()
	return joined
}
