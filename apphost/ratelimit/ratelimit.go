// Package ratelimit is apphost's sliding-window limiter for the app
// listener (contract §3.5): per run, per thread, per tenant and per runtime
// deployment, each over a sliding 60 s window. The limits are in-memory and
// per process (lead's call): two replicas each run their own buckets, which
// doubles the effective limit, accepted for R1.
//
// Invariant: every bucket key includes the app and the scope. Two hosted
// apps never share a bucket however identical their deployment, tenant,
// thread or run ids are, no scope's budget is spent by another scope's
// requests, and a key with an empty or malformed field is refused rather
// than aggregated into another caller's bucket.
//
// The limiter's memory is bounded by the live window. A bucket with no
// in-window event is never written back to the map, so no path leaves an
// empty key behind; buckets the window has passed are forgotten by an
// amortised sweep — at most SweepBatch keys per call, one pass per Window,
// continuing across calls — because a finished run's mjti-keyed bucket is
// never looked up again. The sweep runs before the cap counts, so a map
// full of expired buckets frees its room instead of refusing every new
// caller forever. The number of live buckets is capped
// (DefaultMaxKeys, or the caller's NewBounded bound): a call whose new
// buckets would not all fit is refused whole, nothing is evicted or reset,
// and the refusal is counted in RefusedAtCap, which carries no labels and
// no caller identifiers.
//
// The bucket keys are built here, from validated fields only; nothing a
// caller sent is ever used as a key unvalidated.
package ratelimit

import (
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

// Scope is a call-token scope the app listener rate-limits (contract §3.5).
type Scope string

// The skills scopes of the SkillDelivery service and the bundle GET.
const (
	ScopeStatus Scope = "skills.status"
	ScopeSearch Scope = "skills.search"
	ScopeFetch  Scope = "skills.fetch"
)

// Window is the sliding window every bucket uses (contract §3.5: 60 s).
const Window = 60 * time.Second

// SweepBatch is the most map keys one Allow visits while sweeping expired
// buckets: a pass over a large map continues across calls instead of ever
// scanning the whole map in one.
const SweepBatch = 256

// DefaultMaxKeys caps the number of live buckets a limiter created with New
// holds; NewBounded chooses its own.
const DefaultMaxKeys = 100_000

// Limits are the four bucket sizes of one scope (contract §3.5).
type Limits struct {
	PerRun     int
	PerThread  int
	PerTenant  int
	PerRuntime int
}

// Defaults are the contract's initial values, per scope.
var Defaults = map[Scope]Limits{
	ScopeStatus: {PerRun: 30, PerThread: 60, PerTenant: 1500, PerRuntime: 6000},
	ScopeSearch: {PerRun: 15, PerThread: 30, PerTenant: 300, PerRuntime: 1200},
	ScopeFetch:  {PerRun: 60, PerThread: 120, PerTenant: 1500, PerRuntime: 6000},
}

// Key identifies the caller a request belongs to. App is the hosted app's
// name, Deployment the verified token iss (the runtime deployment), and
// Tenant, Thread and MJTI the call token's claims. Every field enters a
// bucket key, so every field is validated.
type Key struct {
	App, Deployment, Tenant, Thread, MJTI string
}

// keyFieldRE is the shape of every field of a Key: the contract's opaque-id
// rule, the same one the call token's claims are verified against.
var keyFieldRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// The four buckets, in the order Limits names them.
const (
	bucketRun = iota
	bucketThread
	bucketTenant
	bucketDeployment
	bucketCount
)

// Limiter admits or refuses requests over sliding-log buckets. It is safe
// for concurrent use: one Allow inspects and records all four buckets under
// a single lock, so a request is counted in all of them or in none.
type Limiter struct {
	mu     sync.Mutex
	limits map[Scope]Limits
	now    func() time.Time
	events map[string][]time.Time

	maxKeys      int
	refusedAtCap atomic.Uint64

	// The sweep walks a snapshot of the keys taken when the pass started,
	// because a Go map's iteration order is randomised and cannot be
	// resumed. sweep holds the snapshot, sweepAt the cursor into it and
	// lastSweep the time the last pass completed.
	sweep     []string
	sweepAt   int
	lastSweep time.Time
}

// New returns a limiter over a private copy of limits, with its live-key
// count capped at DefaultMaxKeys. A nil clock means time.Now. A scope
// absent from limits is refused by Allow: an unconfigured scope fails
// closed rather than running unlimited.
func New(limits map[Scope]Limits, now func() time.Time) *Limiter {
	return newLimiter(limits, now, DefaultMaxKeys)
}

// NewBounded returns a limiter whose live-key count is capped at maxKeys.
// The cap fails closed: a call whose admission would need new buckets
// beyond the cap is refused whole — no key is created, no event is
// recorded, no existing key is evicted or reset — and counted in
// RefusedAtCap. A non-positive cap is a programming error, and the
// constructor has no error return, so it panics, like the other constructor
// checks.
func NewBounded(limits map[Scope]Limits, now func() time.Time, maxKeys int) *Limiter {
	return newLimiter(limits, now, maxKeys)
}

func newLimiter(limits map[Scope]Limits, now func() time.Time, maxKeys int) *Limiter {
	if maxKeys < 1 {
		//nolint:forbidigo // a non-positive key cap is a caller programming error; this constructor has no error return
		panic("apphost/ratelimit: maxKeys must be positive")
	}
	copied := make(map[Scope]Limits, len(limits))
	for scope, limits := range limits {
		copied[scope] = limits
	}
	if now == nil {
		now = time.Now
	}
	return &Limiter{limits: copied, now: now, events: map[string][]time.Time{}, maxKeys: maxKeys}
}

// RefusedAtCap returns how many calls were refused by the live-key cap. The
// counter carries no labels and no caller identifiers: it is a number, and
// nothing else.
func (l *Limiter) RefusedAtCap() uint64 {
	return l.refusedAtCap.Load()
}

// Allow reports whether one request of scope s is admitted, and how long to
// wait before asking again when it is not: rounded up to whole seconds and
// never below one. The window is sliding: an event leaves its buckets
// exactly Window after it was recorded. Every bucket is per scope: each
// scope counts only its own requests, so spending one scope's budget leaves
// the others untouched (contract §3.5). A request is admitted only when
// all four buckets admit it, and only an admitted request is recorded — a
// refused request counts nowhere, so a flood of refusals cannot fill a
// shared bucket and block other callers. The sweep of expired buckets runs
// before the cap counts, so a cap refusal reflects the room the sweep just
// freed. A request that would need new buckets beyond the cap is refused
// whole before anything is created.
func (l *Limiter) Allow(s Scope, k Key) (bool, time.Duration) {
	limits, configured := l.limits[s]
	if !configured || !validKey(k) {
		return false, ceilSeconds(Window)
	}
	now := l.now()

	var names [bucketCount]string
	names[bucketRun] = string(s) + "\x00run\x00" + k.App + "\x00" + k.Deployment + "\x00" + k.MJTI
	names[bucketThread] = string(s) + "\x00thr\x00" + k.App + "\x00" + k.Deployment + "\x00" + k.Thread
	names[bucketTenant] = string(s) + "\x00ten\x00" + k.App + "\x00" + k.Tenant
	names[bucketDeployment] = string(s) + "\x00dep\x00" + k.App + "\x00" + k.Deployment
	sizes := [bucketCount]int{limits.PerRun, limits.PerThread, limits.PerTenant, limits.PerRuntime}

	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-Window)
	refused := false
	var retry time.Duration
	for i := 0; i < bucketCount; i++ {
		events := prune(l.events[names[i]], cutoff)
		if len(events) == 0 {
			// A bucket with no in-window event is absent from the
			// map: no path writes an empty slice back, so a refused
			// call leaves no empty key behind.
			delete(l.events, names[i])
		} else {
			l.events[names[i]] = events
		}
		if len(events) >= sizes[i] {
			refused = true
			if wait := oldest(events).Add(Window).Sub(now); wait > retry {
				retry = wait
			}
		}
	}
	// The sweep runs once per call, before the cap counts, on every path
	// that reaches it: a cap refusal must reflect the room the sweep just
	// freed. If the sweep ran only on the admitted and rate-refused
	// paths, a burst that filled the map, expired and stopped would
	// refuse every new caller forever — each new call needs at least one
	// new bucket, so each would be refused at the cap before the sweep
	// ever freed the expired keys.
	l.sweepExpired(now, cutoff)
	if refused {
		return false, ceilSeconds(retry)
	}

	// The cap fails closed and is all-or-nothing: a call may need up to
	// four new buckets, and if they do not all fit within maxKeys, the
	// whole call is refused — no key is created, no event is recorded,
	// and no existing key is evicted or reset to make room. The count
	// includes buckets the sweep has not yet forgotten, so the cap errs
	// on the refusing side.
	missing := 0
	for i := 0; i < bucketCount; i++ {
		if _, ok := l.events[names[i]]; !ok {
			missing++
		}
	}
	if len(l.events)+missing > l.maxKeys {
		l.refusedAtCap.Add(1)
		return false, ceilSeconds(Window)
	}

	for i := 0; i < bucketCount; i++ {
		l.events[names[i]] = append(l.events[names[i]], now)
	}
	return true, 0
}

// sweepExpired continues the amortised pass that removes buckets with no
// in-window event. A pass starts once at least Window has passed since the
// last pass completed; it walks a snapshot of the keys taken when it
// started, at most SweepBatch per call, and continues across calls until it
// is done — a Go map's iteration order is randomised, so the cursor lives
// on the stable snapshot. Buckets created during a pass are not in its
// snapshot and wait for the next pass. A bucket holding an in-window event
// is never deleted or reset here. Callers hold l.mu.
func (l *Limiter) sweepExpired(now, cutoff time.Time) {
	if l.sweepAt >= len(l.sweep) {
		if now.Sub(l.lastSweep) < Window {
			return
		}
		l.sweep = make([]string, 0, len(l.events))
		for name := range l.events {
			l.sweep = append(l.sweep, name)
		}
		l.sweepAt = 0
	}
	visited := 0
	for l.sweepAt < len(l.sweep) && visited < SweepBatch {
		name := l.sweep[l.sweepAt]
		l.sweepAt++
		visited++
		events, ok := l.events[name]
		if !ok {
			continue // a call's own upkeep already removed it
		}
		events = prune(events, cutoff)
		if len(events) == 0 {
			delete(l.events, name)
			continue
		}
		l.events[name] = events
	}
	if l.sweepAt >= len(l.sweep) {
		l.lastSweep = now
		l.sweep = nil
	}
}

// validKey reports whether every field of k is a well-formed opaque id.
func validKey(k Key) bool {
	for _, field := range []string{k.App, k.Deployment, k.Tenant, k.Thread, k.MJTI} {
		if !keyFieldRE.MatchString(field) {
			return false
		}
	}
	return true
}

// prune drops the events that have left the window: an event recorded at
// exactly now-Window is out, so the Window-ago call is admitted again.
func prune(events []time.Time, cutoff time.Time) []time.Time {
	kept := events[:0]
	for _, at := range events {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	return kept
}

// oldest returns the earliest event still in a bucket. Appends are normally
// in clock order, but nothing here trusts the clock to move forward.
func oldest(events []time.Time) time.Time {
	earliest := events[0]
	for _, at := range events[1:] {
		if at.Before(earliest) {
			earliest = at
		}
	}
	return earliest
}

// ceilSeconds rounds a wait up to whole seconds, never below one, for the
// Retry-After the contract's 429 answer carries.
func ceilSeconds(wait time.Duration) time.Duration {
	if wait <= 0 {
		return time.Second
	}
	seconds := (wait + time.Second - 1) / time.Second
	return seconds * time.Second
}
