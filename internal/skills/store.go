package skills

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/seal"
	"github.com/laenenai/agent-runtime/internal/skillhash"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// ErrIntegrity reports a stored skill bundle, in the local cache or the shared
// store, whose bytes no longer match its hash or no longer decrypt. It is a
// hard error: the bad copy is evicted and the load fails, and the next load
// fetches again. It never carries the bundle's content or URL.
var ErrIntegrity = errors.New("skills: stored skill bundle failed its integrity check")

// integrityLog is the one log line for an integrity failure. It is fixed so an
// alert can match it; its fields are the layer, the skill name and the hash.
const integrityLog = "skills: stored skill bundle failed its integrity check; evicted"

// StoreConfig configures the shared skill store in front of a source.
type StoreConfig struct {
	// JS is the JetStream context holding the skills-<tenant key> buckets.
	JS jetstream.JetStream
	// Keys wraps each tenant's DEKs. Nil disables the store.
	Keys keyring.KeyManager
	// Cache is the node's local bundle cache: the first layer, and where a
	// bundle read from the store is extracted. Nil disables the store.
	Cache *Cache
	// Logger receives the integrity and store-unavailable lines. Nil means
	// slog.Default.
	Logger *slog.Logger
	// Now overrides the clock that decides when a stored bundle is old
	// enough to be written again. Nil means time.Now.
	Now func() time.Time
}

// WithSharedStore puts the tenant's shared skill store between src and the
// node's cache: local cache, then the store, then src. A verified fetch from
// src is written through to the store and the cache, so a replay of the run on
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
		stores: make(map[tenancy.Key]*natsx.SealedStore),
	}
}

// StoredSource is a Source layered over the node's cache and the tenant's
// shared store. Every read, from either layer, re-verifies the bundle's hash.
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
	stores map[tenancy.Key]*natsx.SealedStore
}

// Fetch returns the approved bundle for ref. tk must be the verified run's
// tenant key: it is the only thing that selects the shared store.
func (s *StoredSource) Fetch(ctx context.Context, tk tenancy.Key, ref authn.SkillRef) (fs.FS, error) {
	if err := validateNameHash(ref); err != nil {
		return nil, err
	}
	if tk.IsZero() || !natsx.ValidID(tk.String()) {
		return nil, fmt.Errorf("skills: shared store tenant key: %w", natsx.ErrInvalidID)
	}

	// Layer 1: the local cache, re-verified.
	if fsys, ok := s.cache.Get(ref.Hash); ok {
		if !s.matches(fsys, ref.Hash) {
			s.cache.Remove(ref.Hash)
			s.integrityFailure(ctx, telemetry.SkillStoreLayerCache, ref)
			return nil, ErrIntegrity
		}
		s.ensureStored(ctx, tk, ref, fsys)
		return fsys, nil
	}

	// Layer 2: the tenant's shared store.
	fsys, err := s.fromStore(ctx, tk, ref)
	if err != nil || fsys != nil {
		return fsys, err
	}

	// Layer 3: the source, which verifies the hash itself.
	fsys, err = s.source.Fetch(ctx, tk, ref)
	if err != nil {
		return nil, err
	}
	data, err := packBundle(fsys)
	if err != nil {
		return nil, err
	}
	if _, ok := s.cache.Get(ref.Hash); !ok {
		// A source without the shared cache (DirSource) left it uncached.
		if fsys, err = installBundle(ref, data, s.cache, s.logger); err != nil {
			return nil, err
		}
	}
	s.put(ctx, tk, ref, data)
	return fsys, nil
}

// fromStore reads the bundle from the tenant's store into the local cache. It
// returns (nil, nil) on a miss and when the store is unavailable, so the load
// goes on to the source; ErrIntegrity when the stored copy is bad.
func (s *StoredSource) fromStore(ctx context.Context, tk tenancy.Key, ref authn.SkillRef) (fs.FS, error) {
	store, err := s.store(ctx, tk)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	name := objectName(ref.Hash)
	info, err := store.Stat(ctx, tk, natsx.SkillStoreScope, name)
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}

	data, err := readStored(ctx, store, tk, name)
	switch {
	case err == nil:
	case integrityError(err):
		s.evict(ctx, store, tk, name)
		s.integrityFailure(ctx, telemetry.SkillStoreLayerStore, ref)
		return nil, ErrIntegrity
	default:
		return nil, s.unavailable(ctx, err)
	}

	quiet := slog.New(slog.DiscardHandler)
	fsys, err := installBundle(ref, data, s.cache, quiet)
	if err != nil {
		if integrityError(err) {
			s.evict(ctx, store, tk, name)
			s.integrityFailure(ctx, telemetry.SkillStoreLayerStore, ref)
			return nil, ErrIntegrity
		}
		return nil, err
	}
	if s.stale(info.ModTime) {
		s.put(ctx, tk, ref, data)
	}
	return fsys, nil
}

// ensureStored makes sure the tenant's store holds a bundle this node served
// from its cache, which tenants share: a replay elsewhere depends on the run's
// own tenant store, and on its copy outliving the run. It is best effort.
func (s *StoredSource) ensureStored(ctx context.Context, tk tenancy.Key, ref authn.SkillRef, fsys fs.FS) {
	store, err := s.store(ctx, tk)
	if err != nil {
		_ = s.unavailable(ctx, err)
		return
	}
	info, err := store.Stat(ctx, tk, natsx.SkillStoreScope, objectName(ref.Hash))
	switch {
	case err == nil && !s.stale(info.ModTime):
		return
	case err != nil && !errors.Is(err, jetstream.ErrObjectNotFound):
		_ = s.unavailable(ctx, err)
		return
	}
	data, err := packBundle(fsys)
	if err != nil {
		s.logger.WarnContext(ctx, "skills: shared skill store write failed", "skill", ref.Name, "err", err)
		return
	}
	s.put(ctx, tk, ref, data)
}

// put writes a verified bundle to the tenant's store. A failure is logged, not
// returned: the load itself succeeded, and the next one tries again.
func (s *StoredSource) put(ctx context.Context, tk tenancy.Key, ref authn.SkillRef, data []byte) {
	store, err := s.store(ctx, tk)
	if err == nil {
		_, err = store.Put(ctx, tk, natsx.SkillStoreScope, objectName(ref.Hash), bytes.NewReader(data))
	}
	if err != nil {
		s.logger.WarnContext(ctx, "skills: shared skill store write failed", "skill", ref.Name, "err", err)
	}
}

// store opens (once per process) the tenant's skill bucket.
func (s *StoredSource) store(ctx context.Context, tk tenancy.Key) (*natsx.SealedStore, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if store, ok := s.stores[tk]; ok {
		return store, nil
	}
	store, err := natsx.SkillBucket(ctx, s.js, tk, s.keys)
	if err != nil {
		return nil, err
	}
	s.stores[tk] = store
	return store, nil
}

// matches re-hashes a cached bundle.
func (s *StoredSource) matches(fsys fs.FS, hash string) bool {
	hashed, err := skillhash.FromDir(fsys)
	return err == nil && hashed.Hash == hash
}

func (s *StoredSource) stale(modTime time.Time) bool {
	return s.now().Sub(modTime) > natsx.SkillStoreRefreshAge
}

func (s *StoredSource) evict(ctx context.Context, store *natsx.SealedStore, tk tenancy.Key, name string) {
	if err := store.Delete(context.WithoutCancel(ctx), tk, natsx.SkillStoreScope, name); err != nil {
		s.logger.WarnContext(ctx, "skills: shared skill store eviction failed", "err", err)
	}
}

func (s *StoredSource) integrityFailure(ctx context.Context, layer telemetry.SkillStoreLayer, ref authn.SkillRef) {
	telemetry.RecordSkillStoreIntegrity(ctx, layer)
	s.logger.ErrorContext(ctx, integrityLog, "layer", string(layer), "skill", ref.Name, "hash", ref.Hash)
}

// unavailable logs a store that could not be reached and lets the load fall
// through to the source. A cancelled load stops instead.
func (s *StoredSource) unavailable(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	s.logger.WarnContext(ctx, "skills: shared skill store unavailable; using the source", "err", err)
	return nil
}

// readStored reads and decrypts one stored bundle, bounded by maxBundleBytes.
// Close authenticates any unread frames, so its error counts too.
func readStored(ctx context.Context, store *natsx.SealedStore, tk tenancy.Key, name string) ([]byte, error) {
	rc, err := store.Get(ctx, tk, natsx.SkillStoreScope, name)
	if err != nil {
		return nil, err
	}
	data, rerr := io.ReadAll(io.LimitReader(rc, maxBundleBytes+1))
	cerr := rc.Close()
	if rerr != nil {
		return nil, rerr
	}
	if cerr != nil {
		return nil, cerr
	}
	if int64(len(data)) > maxBundleBytes {
		return nil, ErrBundleTooLarge
	}
	return data, nil
}

// integrityError reports an error that means the stored bytes are bad, as
// opposed to a store or key service that could not be reached.
func integrityError(err error) bool {
	var refusal *skillhash.Refusal
	for _, target := range []error{
		seal.ErrCorrupt, seal.ErrLimitExceeded, seal.ErrRange, seal.ErrInvalidFrameSize, seal.ErrUnknownLength,
		natsx.ErrNoWorkspaceKey, natsx.ErrWorkspaceKeyMismatch,
		keyring.ErrInvalidWrappedDEK, keyring.ErrUnwrapFailed,
		jetstream.ErrDigestMismatch,
		ErrHashMismatch, ErrNotGzip, ErrMalformedBundle, ErrUnsafeBundle, ErrBundleTooLarge,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return errors.As(err, &refusal)
}

// objectName is a bundle's key in the skill bucket: "sha256/<hex>". The hash
// is validated before any caller reaches here.
func objectName(hash string) string {
	return strings.Replace(hash, ":", "/", 1)
}

// packBundle renders a verified bundle in the form the store keeps.
func packBundle(fsys fs.FS) ([]byte, error) {
	var buf bytes.Buffer
	if err := WriteBundle(&buf, fsys); err != nil {
		return nil, fmt.Errorf("skills: pack bundle for the shared store: %w", err)
	}
	return buf.Bytes(), nil
}
