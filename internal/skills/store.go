package skills

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sync/semaphore"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/seal"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

// ErrIntegrity reports a stored skill bundle, in the local cache or the shared
// store, whose bytes no longer match its hash or no longer decrypt, when no
// other layer then delivered a verified bundle. The bad copy is evicted,
// counted and logged, and the load goes on to the next layer in the same call;
// ErrIntegrity is returned only when the source failed too, wrapping the
// source's error. It never carries the bundle's content or URL.
var ErrIntegrity = errors.New("skills: stored skill bundle failed its integrity check")

// The fixed log lines. None names a skill, a hash, a tenant or a URL, and none
// carries a raw error: NATS and key-service errors can name buckets (the
// tenant key), subjects and KEK ids. A record's correlation id ties it to its
// run; layer and reason are bounded values.
const (
	integrityLog   = "skills: stored skill bundle failed its integrity check; evicted"
	writeFailedLog = "skills: shared skill store write failed"
	unavailableLog = "skills: shared skill store unavailable; using the source"
	evictFailedLog = "skills: shared skill store eviction failed"
	loadBusyLog    = "skills: skill load memory budget exhausted; load refused"
)

// The store's time bounds. A layer that does not answer within its deadline
// is unavailable for the load, which goes on to the source; a write-through is
// bounded more tightly because the load already has its bundle.
const (
	storeLayerTimeout = 10 * time.Second
	storeWriteTimeout = 5 * time.Second
	storeHandleTTL    = 10 * time.Minute
	maxStoreHandles   = 1024
)

// StoreConfig configures the shared skill store in front of a source.
type StoreConfig struct {
	// JS is the JetStream context holding the skills-<tenant key> buckets.
	JS jetstream.JetStream
	// Keys wraps each tenant's DEKs. Nil disables the store.
	Keys keyring.KeyManager
	// Cache is the node's local bundle cache: the first layer, and where a
	// bundle read from the store is extracted. Nil disables the store.
	Cache *Cache
	// Logger receives the integrity, write and store-unavailable lines. Nil
	// means slog.Default.
	Logger *slog.Logger
	// Now overrides the clock that decides when a stored bundle is old
	// enough to be written again. Nil means time.Now.
	Now func() time.Time
	// LoadMemoryBytes is the node-wide budget for the transient memory of
	// concurrent loads (SKILL_LOAD_MEMORY_BYTES). Zero or less means
	// DefaultLoadMemoryBytes.
	LoadMemoryBytes int64
	// LoadWait bounds how long a load waits for its reservation. Zero or
	// less means DefaultLoadWait.
	LoadWait time.Duration
}

// The node-wide load budget. Each load reserves loadFactor times the bundle's
// expected uncompressed size before it reads anything: the cache entry's size
// on a hit, the store object's recorded size on a store read, and otherwise
// the bundle cap (maxBundleBytes, 20 MiB, the extraction limit). The factor
// covers a load's transient copies: the downloaded or decrypted archive, the
// extracted files read for hashing, the verification re-hash, and the packed
// and sealed copies a write-through makes.
const (
	DefaultLoadMemoryBytes int64 = 256 << 20
	DefaultLoadWait              = 30 * time.Second
	loadFactor             int64 = 6
)

// ErrLoadBusy reports a load that could not reserve its memory within the
// wait bound: the node is at its skill-load memory budget. It is an
// unavailability, never an integrity failure, and a retry may succeed.
var ErrLoadBusy = errors.New("skills: skill loads are at the node's memory budget")

// WithSharedStore puts the tenant's shared skill store between src and the
// node's cache: local cache, then the store, then src. A bundle the tenant's
// own load verified is written through to its store, so a replay of the run on
// any node, or after this node evicted the bundle, finds it without the
// source.
//
// Without a key manager, a JetStream context or a cache it returns src
// unchanged: a store that cannot seal its objects is not offered, and the
// behaviour is exactly the source's.
func WithSharedStore(src Source, cfg StoreConfig) Source {
	if src == nil || cfg.Keys == nil || cfg.JS == nil || cfg.Cache == nil {
		return src
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &StoredSource{
		source: src,
		js:     cfg.JS,
		keys:   cfg.Keys,
		cache:  cfg.Cache,
		logger: logger,
		now:    now,
		stores: make(map[tenancy.Key]storeHandle),
		budget: newLoadBudget(cfg.LoadMemoryBytes, cfg.LoadWait),
	}
}

// loadWeight is the reservation for a bundle of n uncompressed bytes; an
// unknown or implausible size weighs the bundle cap.
func loadWeight(n int64) int64 {
	if n <= 0 || n > maxBundleBytes {
		n = maxBundleBytes
	}
	return loadFactor * n
}

// loadBudget is the node-wide byte semaphore for loads.
type loadBudget struct {
	sem   *semaphore.Weighted
	max   int64
	wait  time.Duration
	inUse atomic.Int64
	peak  atomic.Int64
}

func newLoadBudget(maxBytes int64, wait time.Duration) *loadBudget {
	if maxBytes <= 0 {
		maxBytes = DefaultLoadMemoryBytes
	}
	if wait <= 0 {
		wait = DefaultLoadWait
	}
	return &loadBudget{sem: semaphore.NewWeighted(maxBytes), max: maxBytes, wait: wait}
}

// reservation is one load's share of the budget. It only grows: a later layer
// that expects a larger bundle trades its reservation for a larger one.
type reservation struct {
	b    *loadBudget
	held int64
}

// reserveFor makes the reservation cover a bundle of n uncompressed bytes,
// waiting at most the budget's wait bound.
func (r *reservation) reserveFor(ctx context.Context, n int64) error {
	w := min(loadWeight(n), r.b.max)
	if w <= r.held {
		return nil
	}
	r.release()
	wctx, cancel := context.WithTimeout(ctx, r.b.wait)
	defer cancel()
	if err := r.b.sem.Acquire(wctx, w); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrLoadBusy
	}
	r.held = w
	used := r.b.inUse.Add(w)
	for {
		peak := r.b.peak.Load()
		if used <= peak || r.b.peak.CompareAndSwap(peak, used) {
			break
		}
	}
	return nil
}

func (r *reservation) release() {
	if r.held > 0 {
		r.b.inUse.Add(-r.held)
		r.b.sem.Release(r.held)
		r.held = 0
	}
}

// StoredSource is a Source layered over the node's cache and the tenant's
// shared store. Every bundle it returns has been re-hashed against the
// approved hash after it reached this node.
//
// It is safe for concurrent use.
type StoredSource struct {
	source Source
	js     jetstream.JetStream
	keys   keyring.KeyManager
	cache  *Cache
	logger *slog.Logger
	now    func() time.Time

	mu     sync.Mutex
	stores map[tenancy.Key]storeHandle

	budget *loadBudget

	// afterStoreRead, when set by a test, runs after a stored copy failed
	// its first read and before it is read again.
	afterStoreRead func()
}

type storeHandle struct {
	store  *natsx.SkillStore
	opened time.Time
}

// storeOutcome is what the store layer did for one load.
type storeOutcome int

const (
	storeHit storeOutcome = iota
	storeMiss
	storeCorrupt
	storeFallback
	storeUnavailable
)

// Fetch returns the approved bundle for ref. tk must be the verified run's
// tenant key: it is the only thing that selects the cache entries and the
// shared store.
func (s *StoredSource) Fetch(ctx context.Context, tk tenancy.Key, ref authn.SkillRef) (fs.FS, error) {
	if err := validateNameHash(ref); err != nil {
		return nil, err
	}
	if tk.IsZero() || !natsx.ValidID(tk.String()) {
		return nil, fmt.Errorf("skills: shared store tenant key: %w", natsx.ErrInvalidID)
	}

	// Every layer reserves its expected transient bytes from the node-wide
	// budget before it reads; the reservation is held until the load returns.
	res := &reservation{b: s.budget}
	defer res.release()

	// A bad copy in either layer is evicted, counted and logged, and the load
	// goes on: every layer's bytes are verified, so nothing unverified is
	// returned, and a run's first load does not fail on a corrupt copy.
	corrupt := false
	// forceWrite is set when the stored copy could not be used (corrupt, or
	// rewritten unreadably while it was read): the write-through then
	// replaces it whatever its freshness.
	forceWrite := false

	// Layer 1: the tenant's local cache entry, re-verified by Get.
	if n, cached := s.cache.EntryBytes(tk, ref.Hash); cached {
		if err := res.reserveFor(ctx, n); err != nil {
			return nil, s.busy(ctx, err)
		}
	}
	fsys, ok, err := s.cache.Get(tk, ref.Hash)
	switch {
	case errors.Is(err, ErrCacheCorrupt):
		reportIntegrity(ctx, s.logger, telemetry.SkillStoreLayerCache)
		corrupt = true
	case err != nil:
		return nil, err
	case ok:
		s.ensureStored(ctx, tk, ref, fsys)
		return fsys, nil
	}

	// Layer 2: the tenant's shared store.
	if !storeSkipped(ctx) {
		fsys, outcome, err := s.fromStore(ctx, tk, ref, res)
		if err != nil {
			return nil, err
		}
		switch outcome {
		case storeHit:
			if err := s.verifyServed(ctx, tk, ref, fsys); err != nil {
				corrupt = true
				if !errors.Is(err, ErrCacheCorrupt) {
					return nil, err
				}
				break
			}
			telemetry.RecordSkillStoreResult(ctx, telemetry.SkillStoreHit)
			return fsys, nil
		case storeMiss:
			telemetry.RecordSkillStoreResult(ctx, telemetry.SkillStoreMiss)
		case storeCorrupt:
			corrupt, forceWrite = true, true
			telemetry.RecordSkillStoreResult(ctx, telemetry.SkillStoreFallback)
		case storeFallback:
			forceWrite = true
			telemetry.RecordSkillStoreResult(ctx, telemetry.SkillStoreFallback)
		case storeUnavailable:
			telemetry.RecordSkillStoreResult(ctx, telemetry.SkillStoreUnavailable)
		}
	}

	// Layer 3: the source, which verifies the hash itself; its result is
	// verified again here before it is returned. Its size is unknown until it
	// arrives, so it weighs the bundle cap.
	if err := res.reserveFor(ctx, maxBundleBytes); err != nil {
		return nil, s.busy(ctx, err)
	}
	fsys, err = s.source.Fetch(ctx, tk, ref)
	if err != nil {
		if corrupt {
			return nil, fmt.Errorf("%w; source: %w", ErrIntegrity, err)
		}
		return nil, err
	}
	if !s.cache.Has(tk, ref.Hash) {
		// A source without the shared cache (DirSource) left it uncached;
		// installBundle verifies the hash before caching.
		data, err := packBundle(fsys)
		if err != nil {
			return nil, err
		}
		if fsys, err = installBundle(tk, ref, data, s.cache, s.logger); err != nil {
			return nil, err
		}
	}
	if err := s.verifyServed(ctx, tk, ref, fsys); err != nil {
		if errors.Is(err, ErrCacheCorrupt) {
			return nil, ErrIntegrity
		}
		return nil, err
	}
	// Only the verified bundle is written through.
	data, err := packBundle(fsys)
	if err != nil {
		return nil, err
	}
	s.write(ctx, tk, ref.Hash, data, bundleSize(fsys), forceWrite)
	return fsys, nil
}

// busy counts and logs a load that could not reserve its memory, and returns
// the error the load fails with.
func (s *StoredSource) busy(ctx context.Context, err error) error {
	if errors.Is(err, ErrLoadBusy) {
		telemetry.RecordSkillStoreResult(ctx, telemetry.SkillStoreUnavailable)
		s.logger.WarnContext(ctx, loadBusyLog, "reason", "memory")
	}
	return err
}

// verifyServed re-hashes the bundle a layer is about to return. A mismatch
// means the layer handed back bytes other than the approved version: the
// tenant's cache entry it came from is evicted and the result is
// ErrCacheCorrupt, or an ErrIntegrity error when the eviction failed.
func (s *StoredSource) verifyServed(ctx context.Context, tk tenancy.Key, ref authn.SkillRef, fsys fs.FS) error {
	if matches(fsys, ref.Hash) {
		return nil
	}
	if err := s.cache.Remove(tk, ref.Hash); err != nil {
		return fmt.Errorf("%w: evict cache entry: %w", ErrIntegrity, err)
	}
	reportIntegrity(ctx, s.logger, telemetry.SkillStoreLayerCache)
	return ErrCacheCorrupt
}

// fromStore reads the bundle from the tenant's store into the local cache.
//
// A stored copy that fails a content check (it does not decrypt, its digest or
// hash does not match, it is not a valid bundle) is read once more, and evicted
// only when the second read fails too and the object is still the version
// that was read: a read that overlapped a rewrite falls through without
// evicting. A key-service or NATS failure is never a content failure. The
// error result is only for a cache that cannot be repaired (fail closed).
func (s *StoredSource) fromStore(ctx context.Context, tk tenancy.Key, ref authn.SkillRef, res *reservation) (fs.FS, storeOutcome, error) {
	lctx, cancel := context.WithTimeout(ctx, storeLayerTimeout)
	defer cancel()
	store, err := s.store(lctx, tk)
	if err != nil {
		s.unavailable(ctx, tk, err)
		return nil, storeUnavailable, nil
	}
	info, err := store.Stat(lctx, tk, ref.Hash)
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return nil, storeMiss, nil
	}
	if err != nil {
		s.unavailable(ctx, tk, err)
		return nil, storeUnavailable, nil
	}
	// The recorded bundle size is metadata anyone with write access to the
	// bucket could understate; the ciphertext size is the store's own.
	if err := res.reserveFor(ctx, max(info.BundleBytes, info.CipherBytes)); err != nil {
		return nil, storeUnavailable, s.busy(ctx, err)
	}

	fsys, read, err := s.readStored(lctx, store, tk, ref)
	if err == nil {
		if natsx.SkillStoreStale(info.ModTime, s.now()) {
			s.writeVerified(ctx, tk, ref.Hash, fsys)
		}
		return fsys, storeHit, nil
	}
	if !contentFailure(err) {
		return s.notContent(ctx, tk, err)
	}

	// A content failure: confirm it before evicting a shared copy.
	if s.afterStoreRead != nil {
		s.afterStoreRead()
	}
	fsys, again, err := s.readStored(lctx, store, tk, ref)
	switch {
	case err == nil:
		return fsys, storeHit, nil
	case !contentFailure(err):
		return s.notContent(ctx, tk, err)
	case again.NUID == "" || again.NUID != read.NUID:
		return nil, storeFallback, nil
	}
	current, err := store.Stat(lctx, tk, ref.Hash)
	if err != nil || current.NUID != read.NUID {
		return nil, storeFallback, nil
	}
	// Purge only the chunks of the version that failed: a newer version
	// written meanwhile has another NUID and keeps its chunks. Then remove
	// the metadata if it still names that version, so later readers do not
	// wait on chunks that are gone (see docs/runbooks/skill-store.md for the
	// window that remains).
	if err := store.PurgeVersion(lctx, tk, ref.Hash, read.NUID); err != nil {
		s.logger.WarnContext(ctx, evictFailedLog, "reason", errorReason(err))
	} else if now, err := store.Stat(lctx, tk, ref.Hash); err == nil && now.NUID == read.NUID {
		if err := store.Delete(lctx, tk, ref.Hash); err != nil {
			s.logger.WarnContext(ctx, evictFailedLog, "reason", errorReason(err))
		}
	}
	reportIntegrity(ctx, s.logger, telemetry.SkillStoreLayerStore)
	return nil, storeCorrupt, nil
}

// installError marks a failure to install a bundle read from the store into
// the local cache, as opposed to a failure to read it.
type installError struct{ err error }

func (e installError) Error() string { return e.err.Error() }
func (e installError) Unwrap() error { return e.err }

// notContent handles a store-path error that is not a content failure. A cache
// that cannot be repaired fails the load closed; any other local install
// failure falls through to the source; a store or key-service failure makes
// the store unavailable for the rest of the Resolve.
func (s *StoredSource) notContent(ctx context.Context, tk tenancy.Key, err error) (fs.FS, storeOutcome, error) {
	var install installError
	switch {
	case errors.Is(err, ErrIntegrity) && !errors.Is(err, ErrCacheCorrupt):
		return nil, storeFallback, err
	case errors.As(err, &install):
		if errors.Is(err, ErrCacheCorrupt) {
			reportIntegrity(ctx, s.logger, telemetry.SkillStoreLayerCache)
		}
		s.logger.WarnContext(ctx, unavailableLog, "reason", "other")
		return nil, storeFallback, nil
	default:
		s.unavailable(ctx, tk, err)
		return nil, storeUnavailable, nil
	}
}

// readStored reads one stored copy and installs it in the tenant's cache. It
// returns the information of the version it read. A content failure of the
// bundle itself (hash, archive) is returned as is; any other install failure
// is an installError.
func (s *StoredSource) readStored(ctx context.Context, store *natsx.SkillStore, tk tenancy.Key, ref authn.SkillRef) (fs.FS, natsx.SkillObjectInfo, error) {
	data, read, err := store.Get(ctx, tk, ref.Hash, maxBundleBytes)
	if err != nil {
		return nil, read, err
	}
	fsys, err := installBundle(tk, ref, data, s.cache, slog.New(slog.DiscardHandler))
	if err != nil && !contentFailure(err) {
		return nil, read, installError{err: err}
	}
	return fsys, read, err
}

// ensureStored makes sure the tenant's store holds a fresh copy of a bundle
// this tenant's own load verified and cached: a replay elsewhere depends on
// it. It is best effort.
func (s *StoredSource) ensureStored(ctx context.Context, tk tenancy.Key, ref authn.SkillRef, fsys fs.FS) {
	if storeSkipped(ctx) {
		return
	}
	lctx, cancel := context.WithTimeout(ctx, storeLayerTimeout)
	defer cancel()
	store, err := s.store(lctx, tk)
	if err != nil {
		s.unavailable(ctx, tk, err)
		return
	}
	info, err := store.Stat(lctx, tk, ref.Hash)
	switch {
	case err == nil && !natsx.SkillStoreStale(info.ModTime, s.now()):
		return
	case err != nil && !errors.Is(err, jetstream.ErrObjectNotFound):
		s.unavailable(ctx, tk, err)
		return
	}
	s.writeVerified(ctx, tk, ref.Hash, fsys)
}

// writeVerified packs a verified bundle and writes it.
func (s *StoredSource) writeVerified(ctx context.Context, tk tenancy.Key, hash string, fsys fs.FS) {
	data, err := packBundle(fsys)
	if err != nil {
		telemetry.RecordSkillStoreResult(ctx, telemetry.SkillStoreWriteFailed)
		s.logger.WarnContext(ctx, writeFailedLog, "reason", "other")
		return
	}
	s.put(ctx, tk, hash, data, bundleSize(fsys))
}

// bundleSize is a bundle's uncompressed size: the sum of its files.
func bundleSize(fsys fs.FS) int64 {
	var total int64
	_ = fs.WalkDir(fsys, ".", func(_ string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return nil
		}
		if info, err := entry.Info(); err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}

// write writes a verified bundle through to the tenant's store unless the
// store already holds a fresh copy, or always when force is set.
func (s *StoredSource) write(ctx context.Context, tk tenancy.Key, hash string, data []byte, size int64, force bool) {
	if storeSkipped(ctx) {
		return
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeWriteTimeout)
	defer cancel()
	store, err := s.store(wctx, tk)
	if err != nil {
		s.writeFailed(ctx, tk, err)
		return
	}
	if !force {
		if info, err := store.Stat(wctx, tk, hash); err == nil && !natsx.SkillStoreStale(info.ModTime, s.now()) {
			return
		}
	}
	s.put(ctx, tk, hash, data, size)
}

// put writes a verified bundle, bounded by storeWriteTimeout. A failure is
// counted and logged, not returned: the load itself succeeded.
func (s *StoredSource) put(ctx context.Context, tk tenancy.Key, hash string, data []byte, size int64) {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeWriteTimeout)
	defer cancel()
	store, err := s.store(wctx, tk)
	if err == nil {
		err = store.Put(wctx, tk, hash, data, size)
	}
	if err != nil {
		s.writeFailed(ctx, tk, err)
	}
}

func (s *StoredSource) writeFailed(ctx context.Context, tk tenancy.Key, err error) {
	telemetry.RecordSkillStoreResult(ctx, telemetry.SkillStoreWriteFailed)
	s.logger.WarnContext(ctx, writeFailedLog, "reason", errorReason(err))
	s.forget(tk, err)
	skipStore(ctx)
}

// unavailable logs a store or key service that failed this load, drops a stale
// handle, and skips the store for the rest of the Resolve.
func (s *StoredSource) unavailable(ctx context.Context, tk tenancy.Key, err error) {
	s.logger.WarnContext(ctx, unavailableLog, "reason", errorReason(err))
	s.forget(tk, err)
	skipStore(ctx)
}

// store returns the tenant's skill store handle, opening it when there is
// none or it has expired. The bucket is opened outside the lock.
func (s *StoredSource) store(ctx context.Context, tk tenancy.Key) (*natsx.SkillStore, error) {
	s.mu.Lock()
	h, ok := s.stores[tk]
	s.mu.Unlock()
	if ok && time.Since(h.opened) < storeHandleTTL {
		return h.store, nil
	}
	store, err := natsx.SkillBucket(ctx, s.js, tk, s.keys)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.stores) >= maxStoreHandles {
		for key, handle := range s.stores {
			if time.Since(handle.opened) >= storeHandleTTL {
				delete(s.stores, key)
			}
		}
		if len(s.stores) >= maxStoreHandles {
			clear(s.stores)
		}
	}
	s.stores[tk] = storeHandle{store: store, opened: time.Now()}
	return store, nil
}

// forget drops the tenant's handle when its bucket or stream is gone, so the
// next load opens (and recreates) it. A request to a deleted object stream
// gets no responders; dropping the handle then costs one idempotent reopen.
func (s *StoredSource) forget(tk tenancy.Key, err error) {
	if errors.Is(err, jetstream.ErrBucketNotFound) || errors.Is(err, jetstream.ErrStreamNotFound) ||
		errors.Is(err, nats.ErrStreamNotFound) || errors.Is(err, nats.ErrNoResponders) ||
		errors.Is(err, jetstream.ErrNoStreamResponse) {
		s.mu.Lock()
		delete(s.stores, tk)
		s.mu.Unlock()
	}
}

// matches re-hashes a bundle.
func matches(fsys fs.FS, hash string) bool {
	hashed, err := skillhash.FromDir(fsys)
	return err == nil && hashed.Hash == hash
}

// reportIntegrity counts and logs one integrity failure.
func reportIntegrity(ctx context.Context, logger *slog.Logger, layer telemetry.SkillStoreLayer) {
	telemetry.RecordSkillStoreIntegrity(ctx, layer)
	if logger == nil {
		logger = slog.Default()
	}
	logger.ErrorContext(ctx, integrityLog, "layer", string(layer))
}

// contentFailure reports an error that means the stored bytes are bad, as
// opposed to a store or key service that could not be reached or refused.
// Every key-service error, an unwrap refusal included, is not a content
// failure: a policy refusal must never delete the tenant's shared copy.
func contentFailure(err error) bool {
	if isKeyServiceError(err) {
		return false
	}
	var refusal *skillhash.Refusal
	for _, target := range []error{
		seal.ErrCorrupt, seal.ErrLimitExceeded, seal.ErrRange, seal.ErrInvalidFrameSize, seal.ErrUnknownLength,
		natsx.ErrNoWorkspaceKey, natsx.ErrWorkspaceKeyMismatch, keyring.ErrInvalidWrappedDEK,
		natsx.ErrSkillChunksMissing,
		jetstream.ErrDigestMismatch,
		ErrHashMismatch, ErrNotGzip, ErrMalformedBundle, ErrUnsafeBundle, ErrBundleTooLarge,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return errors.As(err, &refusal)
}

func isKeyServiceError(err error) bool {
	for _, target := range []error{
		natsx.ErrKeyManagerRequired,
		keyring.ErrKEKNotFound, keyring.ErrKEKDestroyed, keyring.ErrUnwrapFailed,
		keyring.ErrPermissionDenied, keyring.ErrRateLimited, keyring.ErrTransient,
		keyring.ErrClosed, keyring.ErrInvalidConfig, keyring.ErrInvalidKeyMaterial,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// errorReason classifies a store or key-service error into a bounded value for
// a log field. The raw error is never logged.
func errorReason(err error) string {
	var jsErr jetstream.JetStreamError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, nats.ErrTimeout):
		return "timeout"
	case isKeyServiceError(err):
		return "keys"
	case errors.As(err, &jsErr), errors.Is(err, nats.ErrConnectionClosed),
		errors.Is(err, nats.ErrNoResponders), errors.Is(err, nats.ErrBadSubscription),
		errors.Is(err, nats.ErrDisconnected), errors.Is(err, nats.ErrStreamNotFound):
		return "nats"
	default:
		return "other"
	}
}

// packBundle renders a verified bundle in the form the store keeps.
func packBundle(fsys fs.FS) ([]byte, error) {
	var buf bytes.Buffer
	if err := WriteBundle(&buf, fsys); err != nil {
		return nil, fmt.Errorf("skills: pack bundle for the shared store: %w", err)
	}
	return buf.Bytes(), nil
}

// resolveScope is the per-Resolve state the shared store keeps in the
// context: once the store or its key service failed, the rest of the Resolve
// goes straight to the source instead of waiting on the store per skill.
type resolveScope struct{ storeDown atomic.Bool }

type resolveScopeKey struct{}

func withResolveScope(ctx context.Context) context.Context {
	return context.WithValue(ctx, resolveScopeKey{}, &resolveScope{})
}

func storeSkipped(ctx context.Context) bool {
	scope, ok := ctx.Value(resolveScopeKey{}).(*resolveScope)
	return ok && scope.storeDown.Load()
}

func skipStore(ctx context.Context) {
	if scope, ok := ctx.Value(resolveScopeKey{}).(*resolveScope); ok {
		scope.storeDown.Store(true)
	}
}
