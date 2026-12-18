// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/oauth2"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

// FaultEventKind identifies a deterministic fault category supported by
// -fault-schedule during multi-signal soak runs.
type FaultEventKind string

const (
	// FaultKindWrite429 injects a BigQuery Storage Write API HTTP 429 /
	// RESOURCE_EXHAUSTED throttle fault.
	FaultKindWrite429 FaultEventKind = "write_429"
	// FaultKindWrite503 injects a BigQuery Storage Write API HTTP 503 /
	// UNAVAILABLE transient error.
	FaultKindWrite503 FaultEventKind = "write_503"
	// FaultKindGCS429 injects a Cloud Storage offload HTTP 429 throttle fault.
	FaultKindGCS429 FaultEventKind = "gcs_429"
	// FaultKindGCS503 injects a Cloud Storage offload HTTP 503 transient fault.
	FaultKindGCS503 FaultEventKind = "gcs_503"
	// FaultKindStreamDrop injects a Storage Write API stream drop / reconnect event.
	FaultKindStreamDrop FaultEventKind = "stream_drop"
	// FaultKindCredRefresh triggers a deterministic credential refresh / rotation cycle.
	FaultKindCredRefresh FaultEventKind = "cred_refresh"
	// FaultKindCollectorRestart triggers a Collector rolling restart preserving
	// the file_storage directory so sending_queue.storage replays queued batches.
	FaultKindCollectorRestart FaultEventKind = "collector_restart"
)

var validFaultEventKinds = map[FaultEventKind]struct{}{
	FaultKindWrite429:         {},
	FaultKindWrite503:         {},
	FaultKindGCS429:           {},
	FaultKindGCS503:           {},
	FaultKindStreamDrop:       {},
	FaultKindCredRefresh:      {},
	FaultKindCollectorRestart: {},
}

var faultSchedulePresets = map[string]string{
	"72h-ga":          "write_429@30m:2m,write_503@1h:1m,gcs_429@45m:1m,gcs_503@2h:1m,stream_drop@20m,cred_refresh@50m,collector_restart@6h",
	"72h-ga-live":     "cred_refresh@50m,collector_restart@6h",
	"smoke":           "write_429@80ms,write_503@110ms,gcs_429@90ms,gcs_503@130ms,stream_drop@100ms,cred_refresh@70ms",
	"collector-smoke": "write_429@120ms,write_503@180ms,stream_drop@160ms,cred_refresh@140ms,collector_restart@220ms",
}

// FaultSchedulePresets returns a copy of the built-in -fault-schedule preset
// name to rule-string mappings.
func FaultSchedulePresets() map[string]string {
	return maps.Clone(faultSchedulePresets)
}

// FaultScheduleRule describes one periodic fault-injection rule.
type FaultScheduleRule struct {
	Kind     FaultEventKind `json:"kind"`
	Interval time.Duration  `json:"interval"`
	Duration time.Duration  `json:"duration,omitempty"`
}

// FaultSchedule is the parsed representation of -fault-schedule.
type FaultSchedule struct {
	Raw   string              `json:"raw"`
	Rules []FaultScheduleRule `json:"rules"`
}

// HasKind reports whether s contains a rule of the given fault kind.
func (s *FaultSchedule) HasKind(kind FaultEventKind) bool {
	if s == nil {
		return false
	}
	for _, r := range s.Rules {
		if r.Kind == kind {
			return true
		}
	}
	return false
}

// HasWriteFaults reports whether s schedules any Storage Write API fault or
// stream drop that may induce retries or uncertain commits.
func (s *FaultSchedule) HasWriteFaults() bool {
	return s.HasKind(FaultKindWrite429) || s.HasKind(FaultKindWrite503) || s.HasKind(FaultKindStreamDrop)
}

// HasGCSFaults reports whether s schedules any GCS offload HTTP fault.
func (s *FaultSchedule) HasGCSFaults() bool {
	return s.HasKind(FaultKindGCS429) || s.HasKind(FaultKindGCS503)
}

// FaultScheduleSummary reports fault-injection counts captured during a signal run.
type FaultScheduleSummary struct {
	Schedule            string           `json:"schedule"`
	InjectedByKind      map[string]int64 `json:"injected_by_kind,omitempty"`
	ScheduledByKind     map[string]int64 `json:"scheduled_by_kind,omitempty"`
	TotalInjected       int64            `json:"total_injected"`
	RestartsCompleted   int64            `json:"restarts_completed,omitempty"`
	CredentialRefreshes int64            `json:"credential_refreshes,omitempty"`
	Notes               []string         `json:"notes,omitempty"`
}

// ParseFaultSchedule parses a preset name ("72h-ga", "72h-ga-live", "smoke",
// "collector-smoke") or comma-separated list of "kind@interval[:duration]"
// fault rules. An empty string returns (nil, nil).
func ParseFaultSchedule(spec string) (*FaultSchedule, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, nil
	}
	expanded := trimmed
	if preset, ok := faultSchedulePresets[trimmed]; ok {
		expanded = preset
	}

	parts := strings.Split(expanded, ",")
	rules := make([]FaultScheduleRule, 0, len(parts))
	seen := make(map[FaultEventKind]struct{}, len(parts))
	for _, rawPart := range parts {
		part := strings.TrimSpace(rawPart)
		if part == "" {
			return nil, fmt.Errorf("invalid fault_schedule %q: empty entry", spec)
		}
		atIdx := strings.IndexByte(part, '@')
		if atIdx <= 0 || atIdx == len(part)-1 {
			return nil, fmt.Errorf("invalid fault_schedule entry %q: expected kind@interval[:duration]", part)
		}
		kind := FaultEventKind(strings.TrimSpace(part[:atIdx]))
		if _, ok := validFaultEventKinds[kind]; !ok {
			return nil, fmt.Errorf("invalid fault_schedule kind %q: must be one of write_429, write_503, gcs_429, gcs_503, stream_drop, cred_refresh, collector_restart", kind)
		}
		if _, dup := seen[kind]; dup {
			return nil, fmt.Errorf("invalid fault_schedule %q: duplicate fault kind %q", spec, kind)
		}
		seen[kind] = struct{}{}

		timing := strings.TrimSpace(part[atIdx+1:])
		timingParts := strings.Split(timing, ":")
		if len(timingParts) > 2 {
			return nil, fmt.Errorf("invalid fault_schedule entry %q: expected kind@interval[:duration]", part)
		}
		interval, err := time.ParseDuration(strings.TrimSpace(timingParts[0]))
		if err != nil || interval <= 0 {
			return nil, fmt.Errorf("invalid fault_schedule interval in %q: must be a positive Go duration", part)
		}
		var dur time.Duration
		if len(timingParts) == 2 {
			dur, err = time.ParseDuration(strings.TrimSpace(timingParts[1]))
			if err != nil || dur < 0 {
				return nil, fmt.Errorf("invalid fault_schedule duration in %q: must be a non-negative Go duration", part)
			}
			if dur >= interval {
				return nil, fmt.Errorf("invalid fault_schedule entry %q: duration (%s) must be less than interval (%s)", part, dur, interval)
			}
		}
		rules = append(rules, FaultScheduleRule{
			Kind:     kind,
			Interval: interval,
			Duration: dur,
		})
	}
	return &FaultSchedule{
		Raw:   trimmed,
		Rules: rules,
	}, nil
}

// faultHandler returns (applied=true, nil) only when a fault was genuinely
// injected or delivered. Returning (false, nil) skips incrementing
// InjectedByKind so reported counts never fabricate unapplied ticks.
type faultHandler func(context.Context) (applied bool, err error)

type faultScheduleCallbacks struct {
	onWrite429         faultHandler
	onWrite503         faultHandler
	onGCS429           faultHandler
	onGCS503           faultHandler
	onStreamDrop       faultHandler
	onCredRefresh      faultHandler
	onCollectorRestart faultHandler
}

func (cb faultScheduleCallbacks) handlerFor(kind FaultEventKind) faultHandler {
	switch kind {
	case FaultKindWrite429:
		return cb.onWrite429
	case FaultKindWrite503:
		return cb.onWrite503
	case FaultKindGCS429:
		return cb.onGCS429
	case FaultKindGCS503:
		return cb.onGCS503
	case FaultKindStreamDrop:
		return cb.onStreamDrop
	case FaultKindCredRefresh:
		return cb.onCredRefresh
	case FaultKindCollectorRestart:
		return cb.onCollectorRestart
	default:
		return nil
	}
}

type faultScheduleRunner struct {
	sched     *FaultSchedule
	callbacks faultScheduleCallbacks

	mu                sync.Mutex
	initialized       bool
	nextFire          []time.Time
	activeUntil       []time.Time
	injected          map[FaultEventKind]int64
	scheduled         map[FaultEventKind]int64
	restartsCompleted int64
	credRefreshes     int64
	noteSet           map[string]struct{}
	notes             []string
	firstErr          error
}

func newFaultScheduleRunner(sched *FaultSchedule, callbacks faultScheduleCallbacks) *faultScheduleRunner {
	return &faultScheduleRunner{
		sched:     sched,
		callbacks: callbacks,
		injected:  make(map[FaultEventKind]int64),
		scheduled: make(map[FaultEventKind]int64),
		noteSet:   make(map[string]struct{}),
	}
}

func (r *faultScheduleRunner) ensureInitLocked(start time.Time) {
	if r.initialized || r.sched == nil {
		return
	}
	r.nextFire = make([]time.Time, len(r.sched.Rules))
	r.activeUntil = make([]time.Time, len(r.sched.Rules))
	for i, rule := range r.sched.Rules {
		r.nextFire[i] = start.Add(rule.Interval)
	}
	r.initialized = true
}

func (r *faultScheduleRunner) addNoteLocked(note string) {
	if note == "" {
		return
	}
	if _, exists := r.noteSet[note]; exists {
		return
	}
	r.noteSet[note] = struct{}{}
	r.notes = append(r.notes, note)
}

// IsActive reports whether kind currently has an open Duration fault window
// ([fireTime, fireTime + Duration)) at now.
func (r *faultScheduleRunner) IsActive(kind FaultEventKind, now time.Time) bool {
	if r == nil || r.sched == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, rule := range r.sched.Rules {
		if rule.Kind != kind {
			continue
		}
		if i < len(r.activeUntil) && !r.activeUntil[i].IsZero() && now.Before(r.activeUntil[i]) {
			return true
		}
	}
	return false
}

// ActiveKinds returns every fault kind whose Duration window is currently open at now.
func (r *faultScheduleRunner) ActiveKinds(now time.Time) []FaultEventKind {
	if r == nil || r.sched == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var active []FaultEventKind
	for i, rule := range r.sched.Rules {
		if i < len(r.activeUntil) && !r.activeUntil[i].IsZero() && now.Before(r.activeUntil[i]) {
			active = append(active, rule.Kind)
		}
	}
	return active
}

// AdvanceTo deterministically executes every scheduled fault due on or before
// now, in chronological order (breaking ties by rule order). Each rule fires at
// most once per AdvanceTo call and advances its nextFire strictly past now so
// slow callbacks or paused scheduling never produce catch-up burst storms.
// When a rule has Duration > 0, its active window [fireAt, fireAt + Duration)
// stays open across the interval and is re-checked on subsequent ticks.
func (r *faultScheduleRunner) AdvanceTo(ctx context.Context, start, now time.Time) {
	if r == nil || r.sched == nil || len(r.sched.Rules) == 0 {
		return
	}
	type dueEvent struct {
		ruleIdx int
		kind    FaultEventKind
		at      time.Time
	}

	r.mu.Lock()
	r.ensureInitLocked(start)
	var events []dueEvent
	for i, rule := range r.sched.Rules {
		if !r.nextFire[i].After(now) {
			due := r.nextFire[i]
			// Coalesce missed intervals: advance nextFire strictly past now
			// while anchoring any active Duration window to the most recent
			// scheduled tick <= now.
			steps := now.Sub(due)/rule.Interval + 1
			lastFire := due.Add((steps - 1) * rule.Interval)
			r.nextFire[i] = due.Add(steps * rule.Interval)
			if rule.Duration > 0 {
				r.activeUntil[i] = lastFire.Add(rule.Duration)
			} else {
				r.activeUntil[i] = time.Time{}
			}
			r.scheduled[rule.Kind]++
			events = append(events, dueEvent{
				ruleIdx: i,
				kind:    rule.Kind,
				at:      lastFire,
			})
		} else if rule.Duration > 0 && !r.activeUntil[i].IsZero() && now.Before(r.activeUntil[i]) {
			// Window is still active: emit a continuation tick so sustained
			// Duration faults keep re-arming until activeUntil elapses.
			r.scheduled[rule.Kind]++
			events = append(events, dueEvent{
				ruleIdx: i,
				kind:    rule.Kind,
				at:      now,
			})
		}
	}
	r.mu.Unlock()

	slices.SortStableFunc(events, func(a, b dueEvent) int {
		if a.at.Before(b.at) {
			return -1
		}
		if a.at.After(b.at) {
			return 1
		}
		return a.ruleIdx - b.ruleIdx
	})

	for _, ev := range events {
		if ctx.Err() != nil {
			return
		}
		r.fireEvent(ctx, ev.kind)
	}
}

func (r *faultScheduleRunner) fireEvent(ctx context.Context, kind FaultEventKind) {
	fn := r.callbacks.handlerFor(kind)
	if fn == nil {
		r.mu.Lock()
		r.addNoteLocked(fmt.Sprintf("%s scheduled without an in-process fault hook in this mode", kind))
		r.mu.Unlock()
		return
	}
	applied, err := fn(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		r.mu.Lock()
		if r.firstErr == nil {
			r.firstErr = fmt.Errorf("fault %s failed: %w", kind, err)
		}
		r.addNoteLocked(fmt.Sprintf("%s error: %v", kind, err))
		r.mu.Unlock()
		return
	}
	if !applied {
		return
	}
	r.mu.Lock()
	r.injected[kind]++
	if kind == FaultKindCollectorRestart {
		r.restartsCompleted++
	}
	if kind == FaultKindCredRefresh {
		r.credRefreshes++
	}
	r.mu.Unlock()
}

// Start launches a background goroutine that drives r against wall-clock time
// until ctx is cancelled or the returned stop function is called.
func (r *faultScheduleRunner) Start(ctx context.Context) func() {
	if r == nil || r.sched == nil || len(r.sched.Rules) == 0 {
		return func() {}
	}
	runCtx, cancel := context.WithCancel(ctx)
	start := time.Now()
	r.mu.Lock()
	r.ensureInitLocked(start)
	r.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			now := time.Now()
			r.mu.Lock()
			var nextAt time.Time
			hasNext := false
			for i, t := range r.nextFire {
				if !hasNext || t.Before(nextAt) {
					nextAt = t
					hasNext = true
				}
				if i < len(r.sched.Rules) && r.sched.Rules[i].Duration > 0 && !r.activeUntil[i].IsZero() && now.Before(r.activeUntil[i]) {
					// While a Duration window is open, wake periodically so
					// sustained faults remain active without tight-spinning.
					step := min(max(r.sched.Rules[i].Duration/4, 25*time.Millisecond), time.Second)
					wake := now.Add(step)
					if wake.After(r.activeUntil[i]) {
						wake = r.activeUntil[i]
					}
					if !hasNext || wake.Before(nextAt) {
						nextAt = wake
						hasNext = true
					}
				}
			}
			r.mu.Unlock()

			wait := time.Until(nextAt)
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-runCtx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			if runCtx.Err() != nil {
				return
			}
			r.AdvanceTo(runCtx, start, time.Now())
		}
	}()

	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() {
			cancel()
			<-done
		})
	}
}

func (r *faultScheduleRunner) FirstError() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.firstErr
}

// Summary returns a snapshot of scheduled and injected fault counts.
func (r *faultScheduleRunner) Summary() *FaultScheduleSummary {
	if r == nil || r.sched == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	summary := &FaultScheduleSummary{
		Schedule:            r.sched.Raw,
		RestartsCompleted:   r.restartsCompleted,
		CredentialRefreshes: r.credRefreshes,
		Notes:               slices.Clone(r.notes),
	}
	if len(r.injected) > 0 {
		summary.InjectedByKind = make(map[string]int64, len(r.injected))
		for k, v := range r.injected {
			summary.InjectedByKind[string(k)] = v
			summary.TotalInjected += v
		}
	}
	if len(r.scheduled) > 0 {
		summary.ScheduledByKind = make(map[string]int64, len(r.scheduled))
		for k, v := range r.scheduled {
			summary.ScheduledByKind[string(k)] = v
		}
	}
	return summary
}

type faultBlobHTTPError struct {
	statusCode int
}

func (e *faultBlobHTTPError) Error() string {
	return fmt.Sprintf("simulated GCS offload HTTP %d (%s)", e.statusCode, http.StatusText(e.statusCode))
}

type faultingBlobStore struct {
	base offload.BlobStore

	mu          sync.Mutex
	queuedCodes []int
	injected429 atomic.Int64
	injected503 atomic.Int64
}

func newFaultingBlobStore(base offload.BlobStore) *faultingBlobStore {
	return &faultingBlobStore{base: base}
}

// EnqueueHTTPFault queues one transient GCS HTTP fault (up to 2 pending) and
// returns true only if the fault was accepted into the queue.
func (s *faultingBlobStore) EnqueueHTTPFault(statusCode int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queuedCodes) >= 2 {
		return false
	}
	s.queuedCodes = append(s.queuedCodes, statusCode)
	return true
}

func (s *faultingBlobStore) ClearPending() {
	s.mu.Lock()
	s.queuedCodes = nil
	s.mu.Unlock()
}

func (s *faultingBlobStore) WriteObject(ctx context.Context, bucket, object, contentType string, data []byte) (string, error) {
	s.mu.Lock()
	var code int
	if len(s.queuedCodes) > 0 {
		code = s.queuedCodes[0]
		s.queuedCodes = s.queuedCodes[1:]
	}
	s.mu.Unlock()

	if code != 0 {
		switch code {
		case http.StatusTooManyRequests:
			s.injected429.Add(1)
		case http.StatusServiceUnavailable:
			s.injected503.Add(1)
		}
		return "", &faultBlobHTTPError{statusCode: code}
	}
	return s.base.WriteObject(ctx, bucket, object, contentType, data)
}

func offloadWithFaultRetry(ctx context.Context, fn func() error) error {
	const maxAttempts = 12
	backoff := time.Millisecond
	for attempt := range maxAttempts {
		err := fn()
		if err == nil {
			return nil
		}
		var httpFault *faultBlobHTTPError
		if !errors.As(err, &httpFault) || attempt == maxAttempts-1 {
			return err
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		backoff = min(backoff*2, 25*time.Millisecond)
	}
	return nil
}

// rotatingOAuthTokenSource implements oauth2.TokenSource and deterministically
// rotates bearer tokens whenever Rotate is invoked by cred_refresh ticks.
type rotatingOAuthTokenSource struct {
	mu         sync.Mutex
	generation int64
	current    *oauth2.Token
	onRotate   func(tok *oauth2.Token) error
}

func newRotatingOAuthTokenSource(onRotate func(tok *oauth2.Token) error) *rotatingOAuthTokenSource {
	ts := &rotatingOAuthTokenSource{
		generation: 1,
		onRotate:   onRotate,
	}
	ts.current = &oauth2.Token{
		AccessToken: "soak-token-gen-1",
		TokenType:   "Bearer",
		Expiry:      time.Now().UTC().Add(time.Hour),
	}
	return ts
}

// Token implements oauth2.TokenSource.
func (s *rotatingOAuthTokenSource) Token() (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil {
		s.generation = 1
		s.current = &oauth2.Token{
			AccessToken: "soak-token-gen-1",
			TokenType:   "Bearer",
			Expiry:      time.Now().UTC().Add(time.Hour),
		}
	}
	cp := *s.current
	return &cp, nil
}

// Rotate advances the credential generation, mints a fresh oauth2.Token, and
// notifies onRotate. Returns (true, nil) only when a new token was minted.
func (s *rotatingOAuthTokenSource) Rotate(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.Lock()
	s.generation++
	gen := s.generation
	tok := &oauth2.Token{
		AccessToken: fmt.Sprintf("soak-token-gen-%d", gen),
		TokenType:   "Bearer",
		Expiry:      time.Now().UTC().Add(time.Hour),
	}
	s.current = tok
	cb := s.onRotate
	s.mu.Unlock()

	issued, err := s.Token()
	if err != nil {
		return false, err
	}
	if cb != nil {
		if err := cb(issued); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (s *rotatingOAuthTokenSource) Generation() int64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generation
}

func newBQFakeRotatingTokenSource(fakeSrv *bqfake.Server) *rotatingOAuthTokenSource {
	var onRotate func(tok *oauth2.Token) error
	if fakeSrv != nil {
		onRotate = func(tok *oauth2.Token) error {
			if tok != nil && tok.AccessToken != "" {
				fakeSrv.RecordAuthToken("Bearer " + tok.AccessToken)
			}
			return nil
		}
	}
	ts := newRotatingOAuthTokenSource(onRotate)
	if fakeSrv != nil {
		if initTok, err := ts.Token(); err == nil && initTok != nil && initTok.AccessToken != "" {
			fakeSrv.RecordAuthToken("Bearer " + initTok.AccessToken)
		}
	}
	return ts
}

var _ oauth2.TokenSource = (*rotatingOAuthTokenSource)(nil)
