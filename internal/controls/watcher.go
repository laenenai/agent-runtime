package controls

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

const (
	// reconnectWait is how long the watcher waits before trying to rebuild its
	// KV watch after a disconnect.
	reconnectWait = 100 * time.Millisecond
	// apiTimeout bounds the bucket lookup on each rebuild attempt, so a dead
	// connection cannot wedge the watcher goroutine.
	apiTimeout = 5 * time.Second
	// subscribeBuffer is how many switches a Subscriber may lag before events
	// are dropped. A watcher must never block on a slow consumer.
	subscribeBuffer = 64
)

// Watcher holds a live snapshot of every switch in the controls bucket, and of
// the app-control records in controls (app.…) and app_cancels (appcancel.…).
//
// It watches the bucket for updates, survives NATS outages by keeping the last
// known snapshot, and rebuilds that snapshot from the current values as soon
// as the watch reconnects. Ready is closed after the first snapshot has
// loaded; a runtime must not start runs before then.
type Watcher struct {
	js jetstream.JetStream

	mu         sync.RWMutex
	switches   map[string]Switch
	failed     map[string]string  // undecodable app record key -> tenant key
	apps       map[string]appStop // valid app stop record key -> its kind and record
	staleSince time.Time          // zero while connected

	readyOnce sync.Once
	ready     chan struct{}

	subsMu sync.Mutex
	subs   map[chan Switch]struct{}
}

// NewWatcher starts a watcher over the controls bucket. The watcher runs until
// ctx is cancelled. It returns an error only when the bucket cannot be opened;
// the initial snapshot loads asynchronously and is announced by Ready.
func NewWatcher(ctx context.Context, js jetstream.JetStream) (*Watcher, error) {
	if js == nil {
		return nil, errors.New("controls: nil JetStream")
	}
	for _, bucket := range []string{natsx.KVControls, natsx.KVAppCancels} {
		if _, err := js.KeyValue(ctx, bucket); err != nil {
			return nil, fmt.Errorf("controls: open kv %s: %w", bucket, err)
		}
	}
	w := &Watcher{
		js:       js,
		switches: make(map[string]Switch),
		failed:   make(map[string]string),
		apps:     make(map[string]appStop),
		ready:    make(chan struct{}),
		subs:     make(map[chan Switch]struct{}),
	}
	go w.run(ctx)
	return w, nil
}

// Ready is closed once the initial snapshot has loaded.
func (w *Watcher) Ready() <-chan struct{} { return w.ready }

// Snapshot returns an immutable copy of the switches currently in force.
func (w *Watcher) Snapshot() Snapshot {
	w.mu.RLock()
	defer w.mu.RUnlock()
	m := make(map[string]Switch, len(w.switches))
	for key, sw := range w.switches {
		m[key] = sw
	}
	failed := make(map[string]bool, len(w.failed))
	for _, tenant := range w.failed {
		failed[tenant] = true
	}
	return Snapshot{switches: m, failedTenants: failed}
}

// appStop is one valid app stop record the watcher holds for the
// agentruntime.controls.active gauge: its §10 target kind and its record.
type appStop struct {
	kind telemetry.ControlKind
	rec  appcontrols.Record
}

// ControlsActive counts the app stops in force at now by target kind (§10):
// a resumed stop, or a timed stop past its end, is not in force. It reads the
// watcher's in-memory view only; the counts carry no tenant or target.
func (w *Watcher) ControlsActive(now time.Time) map[telemetry.ControlKind]int64 {
	w.mu.RLock()
	defer w.mu.RUnlock()
	out := make(map[telemetry.ControlKind]int64, len(telemetry.ControlKinds()))
	for _, k := range telemetry.ControlKinds() {
		out[k] = 0
	}
	for _, a := range w.apps {
		if a.rec.Active(now) {
			out[a.kind]++
		}
	}
	return out
}

// appStopOf returns the kind and record of a valid app stop record key.
func appStopOf(key string, raw []byte) (appStop, bool) {
	if !strings.HasPrefix(key, "app.") {
		return appStop{}, false
	}
	_, kind, _, _, _, ok := appcontrols.ParseStopKey(key)
	if !ok {
		return appStop{}, false
	}
	ck, ok := telemetry.ControlKindOf(kind)
	if !ok {
		return appStop{}, false
	}
	rec, err := appcontrols.DecodeRecord(raw)
	if err != nil {
		return appStop{}, false
	}
	return appStop{kind: ck, rec: rec}, true
}

// Subscribe returns a channel receiving every applied put, and a function that
// stops the subscription and closes the channel. Deletes are not fanned out.
// A subscriber that falls far behind drops events rather than delaying the
// watch.
func (w *Watcher) Subscribe() (<-chan Switch, func()) {
	ch := make(chan Switch, subscribeBuffer)
	w.subsMu.Lock()
	w.subs[ch] = struct{}{}
	w.subsMu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			w.subsMu.Lock()
			delete(w.subs, ch)
			close(ch)
			w.subsMu.Unlock()
		})
	}
	return ch, cancel
}

// StaleSeconds is zero once both buckets' current snapshot is installed, and
// the time since a disconnect or snapshot rebuild began otherwise. While stale,
// the snapshot keeps enforcing the last completely loaded state.
func (w *Watcher) StaleSeconds() float64 {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.staleSince.IsZero() {
		return 0
	}
	return time.Since(w.staleSince).Seconds()
}

func (w *Watcher) run(ctx context.Context) {
	nc := natsx.ConnForBucket(w.js, natsx.KVControls)
	var statusCh chan nats.Status
	if nc != nil {
		statusCh = nc.StatusChanged(nats.CONNECTED, nats.RECONNECTING, nats.DISCONNECTED, nats.CLOSED)
		defer nc.RemoveStatusListener(statusCh)
	}

	for {
		if ctx.Err() != nil {
			return
		}
		if nc != nil && !nc.IsConnected() {
			w.markStale()
			if !sleepContext(ctx, reconnectWait) {
				return
			}
			continue
		}

		watchCtx, stopWatch := context.WithCancel(ctx)
		// A rebuilt snapshot is not fresh until both buckets' initial values
		// have installed. Until then consumers keep enforcing the old maps and
		// readiness reports the staleness rather than exposing them as current.
		w.markStale()
		kwControls, errControls := w.watchBucket(watchCtx, natsx.KVControls)
		kwCancels, errCancels := w.watchBucket(watchCtx, natsx.KVAppCancels)
		if errControls != nil || errCancels != nil {
			if kwControls != nil {
				_ = kwControls.Stop()
			}
			if kwCancels != nil {
				_ = kwCancels.Stop()
			}
			stopWatch()
			w.markStale()
			if !sleepContext(ctx, reconnectWait) {
				return
			}
			continue
		}
		w.consume(watchCtx, kwControls, kwCancels, statusCh)
		_ = kwControls.Stop()
		_ = kwCancels.Stop()
		stopWatch()
	}
}

// watchBucket opens one bucket and watches all of its keys.
func (w *Watcher) watchBucket(ctx context.Context, bucket string) (jetstream.KeyWatcher, error) {
	reqCtx, cancel := context.WithTimeout(ctx, apiTimeout)
	kv, err := w.js.KeyValue(reqCtx, bucket)
	cancel()
	if err != nil {
		return nil, err
	}
	return kv.WatchAll(ctx)
}

// consume applies watch entries from controls and app_cancels until a channel
// closes, a reconnect asks for a rebuild, or ctx ends. While the first values
// load it builds a fresh snapshot and keeps the previous one available until
// both buckets' initial values are in: the Ready gate covers app cancel
// records as well as switches and app stops.
func (w *Watcher) consume(ctx context.Context, kwControls, kwCancels jetstream.KeyWatcher, statusCh <-chan nats.Status) {
	fresh := make(map[string]Switch)
	freshFailed := make(map[string]string)
	freshApps := make(map[string]appStop)
	pending := make([]Switch, 0)
	loading := true
	// initial counts the buckets whose initial values are still loading.
	initial := 2
	controlsUpdates, cancelsUpdates := kwControls.Updates(), kwCancels.Updates()

	for {
		select {
		case <-ctx.Done():
			return
		case status, ok := <-statusCh:
			if !ok {
				statusCh = nil
				continue
			}
			switch status {
			case nats.CONNECTED:
				// Back online: rebuild from the current values so a switch set
				// during the outage takes effect. Stay stale until both buckets'
				// initial values have installed the replacement snapshot.
				return
			default:
				w.markStale()
			}
		case entry, ok := <-controlsUpdates:
			if !ok {
				w.markStale()
				return
			}
			if entry == nil {
				initial--
			} else {
				pending = w.apply(ctx, entry, false, loading, fresh, freshFailed, freshApps, pending)
			}
		case entry, ok := <-cancelsUpdates:
			if !ok {
				w.markStale()
				return
			}
			if entry == nil {
				initial--
			} else {
				pending = w.apply(ctx, entry, true, loading, fresh, freshFailed, freshApps, pending)
			}
		}
		if loading && initial == 0 {
			w.mu.Lock()
			w.switches = fresh
			w.failed = freshFailed
			w.apps = freshApps
			w.mu.Unlock()
			loading = false
			w.markLive()
			w.readyOnce.Do(func() { close(w.ready) })
			for _, sw := range pending {
				w.publish(sw)
			}
			pending = nil
		}
	}
}

// apply applies one watch entry. fromCancels says the entry came from
// app_cancels, where only appcancel records count; in controls only switches
// and app stop records count, so an appcancel key left there by an older
// release is ignored. While loading it fills the fresh maps and queues events
// in pending, which it returns.
func (w *Watcher) apply(ctx context.Context, entry jetstream.KeyValueEntry, fromCancels, loading bool,
	fresh map[string]Switch, freshFailed map[string]string, freshApps map[string]appStop, pending []Switch,
) []Switch {
	key := entry.Key()
	appRecord := (fromCancels && strings.HasPrefix(key, "appcancel.")) ||
		(!fromCancels && strings.HasPrefix(key, "app."))
	if fromCancels && !appRecord {
		return pending
	}
	if !fromCancels && strings.HasPrefix(key, "appcancel.") {
		// An orphan from before app_cancels existed: it never applies.
		return pending
	}
	if entry.Operation() != jetstream.KeyValuePut {
		w.mu.Lock()
		if loading {
			delete(fresh, key)
			delete(freshFailed, key)
			delete(freshApps, key)
		} else {
			delete(w.switches, key)
			delete(w.failed, key)
			delete(w.apps, key)
		}
		w.mu.Unlock()
		return pending
	}
	if appRecord {
		// App-control records share the watcher's Ready gate: the first
		// snapshot is not complete until they have been read too. An
		// undecodable record fails closed for its whole tenant key and
		// is counted.
		valid := appcontrols.ValidStoredRecord(key, entry.Value())
		tenant, attributed := appcontrols.TenantKeyOfKey(key)
		if !valid {
			// The record key names a tenancy key and no app, so the
			// refusal is counted under the reserved label unknown,
			// never an empty app; a run's own check counts it under
			// the run's app (appcontrols.CheckRun).
			telemetry.Metrics().AppRefusals.Add(ctx, telemetry.UnknownAppName(), telemetry.AppTyp("control"), telemetry.RefusalRecordUndecodable)
		}
		stop, isStop := appStopOf(key, entry.Value())
		w.mu.Lock()
		apps := w.apps
		if loading {
			apps = freshApps
		}
		if valid && isStop {
			apps[key] = stop
		} else {
			delete(apps, key)
		}
		switch {
		case loading && valid:
			delete(freshFailed, key)
		case loading && attributed:
			freshFailed[key] = tenant.String()
		case valid:
			delete(w.failed, key)
		case attributed:
			w.failed[key] = tenant.String()
		}
		w.mu.Unlock()
		if valid {
			if sw, ok := appStopEvent(key, entry.Value()); ok {
				if loading {
					pending = append(pending, sw)
				} else {
					w.publish(sw)
				}
			}
		}
		return pending
	}
	sw, ok := decodeSwitch(key, entry.Value())
	if !ok {
		return pending
	}
	if loading {
		fresh[key] = sw
		return append(pending, sw)
	}
	w.mu.Lock()
	w.switches[key] = sw
	w.mu.Unlock()
	w.publish(sw)
	return pending
}

// appStopEvent turns a newly stored app stop record into the event delivered to
// subscribers. Resumed, expired and non-stop records publish nothing.
func appStopEvent(key string, raw []byte) (Switch, bool) {
	if !strings.HasPrefix(key, "app.") {
		return Switch{}, false
	}
	tk, kind, name, hash, space, ok := appcontrols.ParseStopKey(key)
	if !ok {
		return Switch{}, false
	}
	rec, err := appcontrols.DecodeRecord(raw)
	if err != nil || !rec.Active(time.Now().UTC()) {
		return Switch{}, false
	}
	return Switch{
		Tenant: tk.String(),
		State:  "stopped",
		Reason: rec.Reason,
		At:     time.Unix(rec.Decided, 0).UTC(),
		App: &AppStop{
			Tenant:          tk,
			Kind:            kind,
			Name:            name,
			Hash:            hash,
			Space:           space,
			Reason:          rec.Reason,
			Seq:             rec.Seq,
			Decided:         rec.Decided,
			DurationSeconds: rec.DurationSeconds,
		},
	}, true
}

func decodeSwitch(key string, value []byte) (Switch, bool) {
	kind, name, k, err := ParseKey(key)
	if err != nil {
		return Switch{}, false
	}
	var sw Switch
	if err := json.Unmarshal(value, &sw); err != nil {
		return Switch{}, false
	}
	sw.Kind, sw.Name, sw.Tenant = kind, name, k.String()
	return sw, true
}

func (w *Watcher) markStale() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.staleSince.IsZero() {
		w.staleSince = time.Now()
	}
}

func (w *Watcher) markLive() {
	w.mu.Lock()
	w.staleSince = time.Time{}
	w.mu.Unlock()
}

func (w *Watcher) publish(sw Switch) {
	w.subsMu.Lock()
	defer w.subsMu.Unlock()
	for ch := range w.subs {
		select {
		case ch <- sw:
		default:
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
