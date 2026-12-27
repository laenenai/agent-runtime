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
// than aggregated into another caller's bucket. The bucket keys are built
// here, from validated fields only; nothing a caller sent is ever used as a
// key unvalidated.
package ratelimit

import (
	"regexp"
	"sync"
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
}

// New returns a limiter over a private copy of limits. A nil clock means
// time.Now. A scope absent from limits is refused by Allow: an unconfigured
// scope fails closed rather than running unlimited.
func New(limits map[Scope]Limits, now func() time.Time) *Limiter {
	copied := make(map[Scope]Limits, len(limits))
	for scope, limits := range limits {
		copied[scope] = limits
	}
	if now == nil {
		now = time.Now
	}
	return &Limiter{limits: copied, now: now, events: map[string][]time.Time{}}
}

// Allow reports whether one request of scope s is admitted, and how long to
// wait before asking again when it is not: rounded up to whole seconds and
// never below one. The window is sliding: an event leaves its buckets
// exactly Window after it was recorded. Every bucket is per scope: each
// scope counts only its own requests, so spending one scope's budget leaves
// the others untouched (contract §3.5). A request is admitted only when all
// four buckets admit it, and only an admitted request is recorded — a
// refused request counts nowhere, so a flood of refusals cannot fill a
// shared bucket and block other callers.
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
		l.events[names[i]] = events
		if len(events) >= sizes[i] {
			refused = true
			if wait := oldest(events).Add(Window).Sub(now); wait > retry {
				retry = wait
			}
		}
	}
	if refused {
		return false, ceilSeconds(retry)
	}
	for i := 0; i < bucketCount; i++ {
		l.events[names[i]] = append(l.events[names[i]], now)
	}
	return true, 0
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
