package appauth

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	// kvOpTimeout bounds one KV operation, so an unreachable server cannot hold
	// a verification or a run step open.
	kvOpTimeout = 2 * time.Second
	// registryReconnectWait is how long the watcher waits before rebuilding
	// after a disconnect.
	registryReconnectWait = 100 * time.Millisecond
	// registryWatchBuffer is how many issuer changes a subscriber may lag before
	// events are dropped. A watcher must never block on a slow consumer.
	registryWatchBuffer = 64
)

// CapabilityStatus names how a capability from a thread's snapshot stands under
// the current issuer entry (design §12.2). It distinguishes suspension from
// removal: a suspended capability makes no calls, but nothing stored is
// destroyed, so held runs keep waiting and stored credentials are kept.
type CapabilityStatus string

// The states of a snapshot capability under the current entry.
const (
	CapabilityOff       CapabilityStatus = "off"
	CapabilityActive    CapabilityStatus = "active"
	CapabilitySuspended CapabilityStatus = "suspended"
	CapabilityRemoved   CapabilityStatus = "removed"
)

// EffectiveCapability resolves one capability against a thread's snapshot and the
// current issuer entry. A capability absent from the snapshot is off. A current
// capability whose endpoint and audience equal the snapshot's is active. A
// current capability whose endpoint or audience changed is suspended; the caller
// makes no call with it. A capability absent from the current entry is removed.
func EffectiveCapability(snapshot map[Capability]Endpoint, current Issuer, c Capability) (Endpoint, CapabilityStatus) {
	was, ok := snapshot[c]
	if !ok || was.URL == "" || was.Audience == "" {
		return Endpoint{}, CapabilityOff
	}
	now, ok := current.Endpoint(c)
	if !ok {
		return Endpoint{}, CapabilityRemoved
	}
	if now != was {
		return Endpoint{}, CapabilitySuspended
	}
	return now, CapabilityActive
}

// IssuerChange is one change the watcher observed in the issuer bucket. Removed
// is true when the issuer's entry disappeared; Generation is the new entry's
// generation for a put.
type IssuerChange struct {
	Issuer     string
	Removed    bool
	Generation uint64
}

// issuerRecord is the JSON document stored under one issuer key in the issuers
// bucket. The deployment id travels with each entry so a node can verify aud
// without a second metadata key.
type issuerRecord struct {
	DeploymentID     string                  `json:"deployment_id"`
	Generation       uint64                  `json:"generation"`
	Iss              string                  `json:"iss"`
	Name             string                  `json:"name"`
	LiteLLMKeyRef    string                  `json:"litellm_key_ref,omitempty"`
	JWKSURL          string                  `json:"jwks_url"`
	ClientCertSHA256 string                  `json:"client_cert_sha256,omitempty"`
	Dev              bool                    `json:"dev,omitempty"`
	Quotas           Quotas                  `json:"quotas"`
	SkillsDir        string                  `json:"skills_dir,omitempty"`
	DefaultTools     []string                `json:"default_tools,omitempty"`
	Capabilities     map[Capability]Endpoint `json:"capabilities,omitempty"`
}

// kvBackend is the KV-backed half of a Registry: the JetStream handle, the
// watcher's staleness clock and the change subscribers.
type kvBackend struct {
	js         jetstream.JetStream
	production bool

	mu         sync.RWMutex
	staleSince time.Time

	subsMu sync.Mutex
	subs   map[chan IssuerChange]struct{}

	overflowMu sync.Mutex
	overflowed bool
	overflowCh chan struct{}
}

// registryReady is closed for every registry: LoadIssuersFromKV loads the
// initial snapshot synchronously and LoadIssuers is a file load.
var registryReady = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

// Ready is closed once the initial issuer snapshot has loaded.
func (r *Registry) Ready() <-chan struct{} { return registryReady }

// StaleSeconds is zero while the KV watch is connected, and the time since the
// disconnect otherwise. A stale view is never trusted for a verification: the
// entry's generation is read from the KV first.
func (r *Registry) StaleSeconds() float64 {
	if r == nil || r.kv == nil {
		return 0
	}
	r.kv.mu.RLock()
	defer r.kv.mu.RUnlock()
	if r.kv.staleSince.IsZero() {
		return 0
	}
	return time.Since(r.kv.staleSince).Seconds()
}

// LoadIssuersFromKV loads the issuer registry from the issuers bucket in NATS
// KV and starts a watcher that keeps it current. An empty bucket is a valid
// fail-closed registry with no issuers: every signed object is refused until
// artctl publishes entries.
func LoadIssuersFromKV(ctx context.Context, js jetstream.JetStream, production bool) (*Registry, error) {
	if js == nil {
		return nil, fmt.Errorf("appauth: nil JetStream: %w", ErrUnavailable)
	}
	opCtx, cancel := context.WithTimeout(ctx, kvOpTimeout)
	defer cancel()
	kv, err := js.KeyValue(opCtx, natsx.KVIssuers)
	if err != nil {
		return nil, fmt.Errorf("%w: open kv %s", ErrUnavailable, natsx.KVIssuers)
	}
	keys, err := kv.Keys(opCtx)
	if err != nil && !errors.Is(err, jetstream.ErrNoKeysFound) {
		return nil, fmt.Errorf("%w: list kv %s", ErrUnavailable, natsx.KVIssuers)
	}
	records := make([]issuerRecord, 0, len(keys))
	for _, key := range keys {
		entry, err := kv.Get(opCtx, key)
		if err != nil {
			if errors.Is(err, jetstream.ErrKeyNotFound) {
				continue
			}
			return nil, fmt.Errorf("%w: read kv %s", ErrUnavailable, natsx.KVIssuers)
		}
		rec, err := decodeIssuerRecord(entry.Value())
		if err != nil {
			return nil, fmt.Errorf("appauth: decode issuer entry %s: %w", key, ErrRefused)
		}
		records = append(records, rec)
	}

	r := &Registry{
		issuers:    make(map[string]*issuerEntry, len(records)),
		keyOwners:  make(map[string]string),
		production: production,
		kv: &kvBackend{
			js:         js,
			production: production,
			subs:       make(map[chan IssuerChange]struct{}),
			overflowCh: make(chan struct{}, 1),
		},
	}
	if len(records) > 0 {
		if err := validateRecords(records, production); err != nil {
			return nil, err
		}
		for _, rec := range records {
			r.issuers[rec.Iss] = newIssuerEntry(r, issuerFromRecord(rec))
		}
	}
	go r.watch(ctx)
	return r, nil
}

// decodeIssuerRecord strictly decodes one KV value.
func decodeIssuerRecord(data []byte) (issuerRecord, error) {
	var rec issuerRecord
	if !strictDecode(data, &rec) {
		return issuerRecord{}, errors.New("appauth: invalid issuer record")
	}
	return rec, nil
}

// issuerFromRecord converts a KV record to its configured Issuer.
func issuerFromRecord(rec issuerRecord) Issuer {
	return Issuer{
		Iss:              rec.Iss,
		Name:             rec.Name,
		LiteLLMKeyRef:    rec.LiteLLMKeyRef,
		JWKSURL:          rec.JWKSURL,
		DeploymentID:     rec.DeploymentID,
		ClientCertSHA256: rec.ClientCertSHA256,
		Dev:              rec.Dev,
		Quotas:           rec.Quotas,
		SkillsDir:        rec.SkillsDir,
		DefaultTools:     append([]string(nil), rec.DefaultTools...),
		Capabilities:     cloneCapabilities(rec.Capabilities),
		Generation:       rec.Generation,
	}
}

// issuerRecordFromIssuer converts an Issuer to its KV record.
func issuerRecordFromIssuer(iss Issuer, generation uint64) issuerRecord {
	return issuerRecord{
		DeploymentID:     iss.DeploymentID,
		Generation:       generation,
		Iss:              iss.Iss,
		Name:             iss.Name,
		LiteLLMKeyRef:    iss.LiteLLMKeyRef,
		JWKSURL:          iss.JWKSURL,
		ClientCertSHA256: iss.ClientCertSHA256,
		Dev:              iss.Dev,
		Quotas:           iss.Quotas,
		SkillsDir:        iss.SkillsDir,
		DefaultTools:     append([]string(nil), iss.DefaultTools...),
		Capabilities:     cloneCapabilities(iss.Capabilities),
	}
}

// validateRecords checks the records as the registry file's entries would be
// checked: one deployment id, no duplicate or conflicting entry, and every
// capability with an endpoint and audience.
func validateRecords(records []issuerRecord, production bool) error {
	if len(records) == 0 {
		return issuerRefusal(nil, "appauth: no issuers configured")
	}
	cfg := issuersConfig{DeploymentID: records[0].DeploymentID}
	for i, rec := range records {
		if rec.DeploymentID != cfg.DeploymentID {
			return issuerRefusal([]string{rec.Iss}, "appauth: issuers[%d]: deployment_id differs from the registry", i)
		}
		cfg.Issuers = append(cfg.Issuers, issuerConfig{
			Iss:              rec.Iss,
			Name:             rec.Name,
			LiteLLMKeyRef:    rec.LiteLLMKeyRef,
			JWKSURL:          rec.JWKSURL,
			ClientCertSHA256: rec.ClientCertSHA256,
			Dev:              rec.Dev,
			Quotas:           rec.Quotas,
			SkillsDir:        rec.SkillsDir,
			DefaultTools:     append([]string(nil), rec.DefaultTools...),
			Capabilities:     cloneCapabilities(rec.Capabilities),
		})
	}
	return cfg.validate(production)
}

// issuerKey is the KV key for an issuer. It uses the opaque issuer key derived
// from iss, so an issuer URL never becomes part of a NATS key.
func issuerKey(iss string) string {
	return tenancy.IssuerKeyFor(iss).String()
}

// currentEntry returns the issuer entry to use for a verification or capability
// call. For a KV-backed registry it reads the entry from the KV first: the
// authoritative generation on a stale node is never trusted as the only view.
func (r *Registry) currentEntry(ctx context.Context, iss string) (*issuerEntry, error) {
	if r == nil {
		return nil, ErrRemoved
	}
	if r.kv == nil {
		r.mu.RLock()
		entry, ok := r.issuers[iss]
		r.mu.RUnlock()
		if !ok {
			return nil, ErrRemoved
		}
		return entry, nil
	}

	opCtx, cancel := context.WithTimeout(ctx, kvOpTimeout)
	defer cancel()
	kv, err := r.kv.js.KeyValue(opCtx, natsx.KVIssuers)
	if err != nil {
		return nil, fmt.Errorf("%w", ErrUnavailable)
	}
	kve, err := kv.Get(opCtx, issuerKey(iss))
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return nil, ErrRemoved
		}
		return nil, fmt.Errorf("%w", ErrUnavailable)
	}
	rec, err := decodeIssuerRecord(kve.Value())
	if err != nil || rec.Iss != iss {
		return nil, fmt.Errorf("%w: invalid entry", ErrRefused)
	}
	if err := validateRecords([]issuerRecord{rec}, r.kv.production); err != nil {
		return nil, err
	}
	issuer := issuerFromRecord(rec)

	r.mu.RLock()
	existing := r.issuers[iss]
	r.mu.RUnlock()
	if existing != nil && existing.Generation == issuer.Generation && reflect.DeepEqual(existing.Issuer, issuer) {
		return existing, nil
	}
	entry := newIssuerEntry(r, issuer)
	r.mu.Lock()
	r.issuers[iss] = entry
	r.mu.Unlock()
	return entry, nil
}

// Current reads the issuer's entry authoritatively and returns it. A run step
// and an outbound capability call use this before acting on the issuer.
func (r *Registry) Current(ctx context.Context, iss string) (Issuer, error) {
	entry, err := r.currentEntry(ctx, iss)
	if err != nil {
		return Issuer{}, err
	}
	return entry.Issuer, nil
}

// Subscribe returns a channel receiving each issuer change the watcher applies,
// and a function that stops the subscription and closes the channel.
func (r *Registry) Subscribe() (<-chan IssuerChange, func()) {
	if r == nil || r.kv == nil {
		ch := make(chan IssuerChange)
		close(ch)
		return ch, func() {}
	}
	ch := make(chan IssuerChange, registryWatchBuffer)
	r.kv.subsMu.Lock()
	r.kv.subs[ch] = struct{}{}
	r.kv.subsMu.Unlock()
	var once sync.Once
	cancel := func() {
		once.Do(func() {
			r.kv.subsMu.Lock()
			delete(r.kv.subs, ch)
			close(ch)
			r.kv.subsMu.Unlock()
		})
	}
	return ch, cancel
}

// Overflow returns a signal channel that becomes readable after at least one
// issuer change was dropped because a subscriber's buffer was full. A consumer
// must treat it as "the change stream is incomplete" and rebuild its view (for
// the capability watcher: rerun the full lost-capability sweep).
func (r *Registry) Overflow() <-chan struct{} {
	if r == nil || r.kv == nil {
		return nil
	}
	return r.kv.overflowCh
}

// Overflowed reports whether any change has been dropped since the registry
// watcher started. The notification channel from Overflow is the edge trigger;
// this is the sticky flag a consumer can inspect.
func (r *Registry) Overflowed() bool {
	if r == nil || r.kv == nil {
		return false
	}
	r.kv.overflowMu.Lock()
	defer r.kv.overflowMu.Unlock()
	return r.kv.overflowed
}

// publish fans one issuer change out without blocking the watcher. A dropped
// change sets the backend overflow flag and wakes any overflow watcher.
func (b *kvBackend) publish(change IssuerChange) {
	b.subsMu.Lock()
	dropped := false
	for ch := range b.subs {
		select {
		case ch <- change:
		default:
			dropped = true
		}
	}
	b.subsMu.Unlock()
	if dropped {
		b.markOverflow()
	}
}

func (b *kvBackend) markOverflow() {
	b.overflowMu.Lock()
	b.overflowed = true
	b.overflowMu.Unlock()
	select {
	case b.overflowCh <- struct{}{}:
	default:
	}
}

func (b *kvBackend) markStale() {
	b.mu.Lock()
	if b.staleSince.IsZero() {
		b.staleSince = time.Now()
	}
	b.mu.Unlock()
}

func (b *kvBackend) markLive() {
	b.mu.Lock()
	b.staleSince = time.Time{}
	b.mu.Unlock()
}

// watch keeps the watched registry in step with the KV bucket and rebuilds it
// after a reconnect.
func (r *Registry) watch(ctx context.Context) {
	b := r.kv
	var statusCh chan nats.Status
	if nc := natsx.ConnForBucket(b.js, natsx.KVIssuers); nc != nil {
		statusCh = nc.StatusChanged(nats.CONNECTED, nats.RECONNECTING, nats.DISCONNECTED, nats.CLOSED)
		defer nc.RemoveStatusListener(statusCh)
	}
	for {
		if ctx.Err() != nil {
			return
		}
		if nc := natsx.ConnForBucket(b.js, natsx.KVIssuers); nc != nil && !nc.IsConnected() {
			b.markStale()
			if !registrySleep(ctx, registryReconnectWait) {
				return
			}
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, kvOpTimeout)
		kv, err := b.js.KeyValue(reqCtx, natsx.KVIssuers)
		cancel()
		if err != nil {
			b.markStale()
			if !registrySleep(ctx, registryReconnectWait) {
				return
			}
			continue
		}
		watchCtx, stopWatch := context.WithCancel(ctx)
		kw, err := kv.WatchAll(watchCtx)
		if err != nil {
			stopWatch()
			b.markStale()
			if !registrySleep(ctx, registryReconnectWait) {
				return
			}
			continue
		}
		b.markLive()
		r.consume(watchCtx, kw, statusCh)
		_ = kw.Stop()
		stopWatch()
	}
}

// consume applies watch entries until the channel closes, a reconnect asks for
// a rebuild, or ctx ends.
func (r *Registry) consume(ctx context.Context, kw jetstream.KeyWatcher, statusCh <-chan nats.Status) {
	b := r.kv
	fresh := make(map[string]Issuer)
	loading := true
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
				b.markLive()
				return
			default:
				b.markStale()
			}
		case entry, ok := <-kw.Updates():
			if !ok {
				b.markStale()
				return
			}
			if entry == nil {
				r.replaceEntries(fresh, loading)
				loading = false
				continue
			}
			key := entry.Key()
			if entry.Operation() != jetstream.KeyValuePut {
				removed, ok := removeEntryByKVKey(r, fresh, loading, key)
				if ok && !loading {
					b.publish(IssuerChange{Issuer: removed.Iss, Removed: true})
				}
				continue
			}
			rec, err := decodeIssuerRecord(entry.Value())
			if err != nil {
				continue
			}
			iss := issuerFromRecord(rec)
			if loading {
				fresh[iss.Iss] = iss
				continue
			}
			old, existed := r.lookupEntry(iss.Iss)
			r.setEntry(iss)
			if !existed || old.Generation != iss.Generation || !reflect.DeepEqual(old, iss) {
				b.publish(IssuerChange{Issuer: iss.Iss, Generation: iss.Generation})
			}
		}
	}
}

// replaceEntries atomically installs a rebuilt snapshot, keeping an entry's JWKS
// cache when its generation and configuration did not change.
func (r *Registry) replaceEntries(fresh map[string]Issuer, _ bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make(map[string]*issuerEntry, len(fresh))
	for iss, config := range fresh {
		if old, ok := r.issuers[iss]; ok && old.Generation == config.Generation && reflect.DeepEqual(old.Issuer, config) {
			next[iss] = old
			continue
		}
		next[iss] = newIssuerEntry(r, config)
	}
	r.issuers = next
}

// setEntry installs one issuer update, replacing the entry when its generation
// or configuration changed so a replaced JWKS is fetched again.
func (r *Registry) setEntry(iss Issuer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.issuers[iss.Iss]; ok && old.Generation == iss.Generation && reflect.DeepEqual(old.Issuer, iss) {
		return
	}
	r.issuers[iss.Iss] = newIssuerEntry(r, iss)
}

// lookupEntry returns the currently cached entry for iss.
func (r *Registry) lookupEntry(iss string) (*issuerEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.issuers[iss]
	return entry, ok
}

// removeEntryByKVKey deletes the entry whose KV key matches key.
func removeEntryByKVKey(r *Registry, fresh map[string]Issuer, loading bool, key string) (Issuer, bool) {
	for iss, config := range fresh {
		if issuerKey(iss) == key {
			if loading {
				delete(fresh, iss)
			} else {
				r.mu.Lock()
				delete(r.issuers, iss)
				r.mu.Unlock()
			}
			return config, true
		}
	}
	if loading {
		return Issuer{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for iss, entry := range r.issuers {
		if issuerKey(iss) == key {
			delete(r.issuers, iss)
			return entry.Issuer, true
		}
	}
	return Issuer{}, false
}

// registrySleep waits for d or until ctx ends.
func registrySleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
