package skills_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// storeMarker is in every stored test bundle's SKILL.md, so a test can prove
// the raw stored bytes and the logs never carry the plaintext.
const storeMarker = "STORE-PLAINTEXT-MARKER-7f3a"

var otherTenant = tenancy.KeyFor("https://issuer.test", "t2")

// countingSource wraps a source, counts its fetches and can be made to fail,
// as a source does once its signed URL has expired or its host is down.
type countingSource struct {
	inner skills.Source
	fail  atomic.Bool
	calls atomic.Int32
}

func (s *countingSource) Fetch(ctx context.Context, tk tenancy.Key, ref authn.SkillRef) (fs.FS, error) {
	s.calls.Add(1)
	if s.fail.Load() {
		return nil, skills.ErrFetchFailed
	}
	return s.inner.Fetch(ctx, tk, ref)
}

// storeWorld is one JetStream and key manager shared by several "nodes", each
// with its own local cache.
type storeWorld struct {
	ctx    context.Context
	js     jetstream.JetStream
	km     keyring.KeyManager
	bundle []byte
	hash   string
	url    string
	host   string
	logs   *bytes.Buffer
}

func newStoreWorld(t *testing.T) *storeWorld {
	t.Helper()
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	files := skillFiles("demo")
	files["SKILL.md"] += storeMarker + "\n"
	bundle, hash := testBundle(t, files)
	srv, _ := bundleServer(t, bundle)
	return &storeWorld{
		ctx: ctx, js: js, km: testenv.Keys(t),
		bundle: bundle, hash: hash,
		url: srv.URL + "/demo.tar.gz", host: hostOf(t, srv.URL),
		logs: &bytes.Buffer{},
	}
}

func (w *storeWorld) ref() authn.SkillRef { return refFor("demo", w.hash, w.url) }

// node returns a fresh node: an empty local cache, the signed-URL source
// behind a countingSource, and the shared store in front of both.
func (w *storeWorld) node(t *testing.T, now func() time.Time) (skills.Source, *countingSource, *skills.Cache) {
	t.Helper()
	cache := mustCache(t)
	inner := &countingSource{inner: newSignedSource(t, []string{w.host}, cache, w.logs)}
	src := skills.WithSharedStore(inner, skills.StoreConfig{
		JS:     w.js,
		Keys:   w.km,
		Cache:  cache,
		Logger: newSignedSourceLogger(w.logs),
		Now:    now,
	})
	return src, inner, cache
}

func (w *storeWorld) objectName() string { return "sha256/" + strings.TrimPrefix(w.hash, "sha256:") }

func (w *storeWorld) rawStore(t *testing.T, tk tenancy.Key) jetstream.ObjectStore {
	t.Helper()
	raw, err := w.js.ObjectStore(w.ctx, natsx.SkillBucketName(tk))
	if err != nil {
		t.Fatalf("raw store for %s: %v", natsx.SkillBucketName(tk), err)
	}
	return raw
}

func integrityCount(collect func() []telemetry.TestMetricPoint, layer string) int64 {
	var n int64
	for _, p := range collect() {
		if p.Name == "agentruntime.skills.store.integrity" && p.Labels["layer"] == layer {
			n += p.Value
		}
	}
	return n
}

// TestSharedStoreReplayOnFreshNode (R3 Task 15): a replay on a node with an
// empty cache, whose source now fails, loads the skill from the tenant's
// shared store with the same hash and the same files.
func TestSharedStoreReplayOnFreshNode(t *testing.T) {
	w := newStoreWorld(t)
	first, firstInner, _ := w.node(t, nil)
	refs := []authn.SkillRef{w.ref()}
	original, err := skills.Resolve(w.ctx, first, testTenant, refs)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	if firstInner.calls.Load() != 1 {
		t.Fatalf("first load source fetches = %d, want 1", firstInner.calls.Load())
	}

	fresh, freshInner, freshCache := w.node(t, nil)
	freshInner.fail.Store(true)
	replayed, err := skills.Resolve(w.ctx, fresh, testTenant, refs)
	if err != nil {
		t.Fatalf("replay on a fresh node: %v", err)
	}
	if freshInner.calls.Load() != 0 {
		t.Errorf("replay source fetches = %d, want 0: the store has the bundle", freshInner.calls.Load())
	}
	want, err := original.Digest("demo")
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	got, err := replayed.Digest("demo")
	if err != nil {
		t.Fatalf("replayed digest: %v", err)
	}
	if got != want {
		t.Errorf("replayed digest = %s, want the journaled %s", got, want)
	}
	if _, ok := freshCache.Get(w.hash); !ok {
		t.Error("the bundle read from the store is not in the fresh node's cache")
	}
}

// TestSharedStoreWriteThrough (R3 Task 15): a verified fetch writes the bundle
// to skills-<tenant key> under its hash, sealed: the raw stored bytes are not
// the plaintext bundle and do not contain its files.
func TestSharedStoreWriteThrough(t *testing.T) {
	w := newStoreWorld(t)
	src, _, cache := w.node(t, nil)
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if _, ok := cache.Get(w.hash); !ok {
		t.Error("the verified bundle is not in the local cache")
	}
	raw := w.rawStore(t, testTenant)
	stored, err := raw.GetBytes(w.ctx, w.objectName())
	if err != nil {
		t.Fatalf("stored object %s: %v", w.objectName(), err)
	}
	if bytes.Equal(stored, w.bundle) {
		t.Fatal("the stored object is the plaintext bundle")
	}
	if bytes.Contains(stored, []byte(storeMarker)) {
		t.Fatal("the stored object contains the bundle's plaintext")
	}
	info, err := raw.GetInfo(w.ctx, w.objectName())
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	for key, value := range info.Metadata {
		if strings.Contains(key+value, storeMarker) {
			t.Errorf("metadata %q carries the plaintext", key)
		}
	}
}

// TestSharedStoreCacheHitWritesThrough: a node's cache is shared by tenants,
// so a load that hits the cache still makes sure the run's own tenant store
// holds the bundle; a replay of that run elsewhere depends on it.
func TestSharedStoreCacheHitWritesThrough(t *testing.T) {
	w := newStoreWorld(t)
	src, inner, _ := w.node(t, nil)
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("tenant A fetch: %v", err)
	}
	if _, err := src.Fetch(w.ctx, otherTenant, w.ref()); err != nil {
		t.Fatalf("tenant B fetch: %v", err)
	}
	if inner.calls.Load() != 1 {
		t.Errorf("source fetches = %d, want 1: tenant B hit the cache", inner.calls.Load())
	}
	if _, err := w.rawStore(t, otherTenant).GetInfo(w.ctx, w.objectName()); err != nil {
		t.Fatalf("tenant B's store lacks the bundle after a cache hit: %v", err)
	}
}

// TestSharedStoreRefreshesAgingObject: a load that finds its stored bundle
// older than the refresh age writes it again, so the retention is measured
// from the latest run's load.
func TestSharedStoreRefreshesAgingObject(t *testing.T) {
	w := newStoreWorld(t)
	src, _, _ := w.node(t, nil)
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	raw := w.rawStore(t, testTenant)
	before, err := raw.GetInfo(w.ctx, w.objectName())
	if err != nil {
		t.Fatalf("info: %v", err)
	}

	recent, _, _ := w.node(t, func() time.Time { return time.Now().Add(time.Hour) })
	if _, err := recent.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("recent fetch: %v", err)
	}
	if info, _ := raw.GetInfo(w.ctx, w.objectName()); info == nil || info.NUID != before.NUID {
		t.Error("a load within the refresh age rewrote the object")
	}

	later, _, _ := w.node(t, func() time.Time { return time.Now().Add(natsx.SkillStoreRefreshAge + time.Hour) })
	if _, err := later.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("later fetch: %v", err)
	}
	after, err := raw.GetInfo(w.ctx, w.objectName())
	if err != nil {
		t.Fatalf("info after refresh: %v", err)
	}
	if after.NUID == before.NUID {
		t.Error("a load past the refresh age did not rewrite the object")
	}
}

// corruptStored flips one byte in the middle of the tenant's stored object,
// keeping its metadata (and so its wrapped DEK).
func (w *storeWorld) corruptStored(t *testing.T, tk tenancy.Key) {
	t.Helper()
	raw := w.rawStore(t, tk)
	info, err := raw.GetInfo(w.ctx, w.objectName())
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	stored, err := raw.GetBytes(w.ctx, w.objectName())
	if err != nil {
		t.Fatalf("raw bytes: %v", err)
	}
	stored[len(stored)/2] ^= 0xff
	if _, err := raw.Put(w.ctx, jetstream.ObjectMeta{Name: w.objectName(), Metadata: info.Metadata}, bytes.NewReader(stored)); err != nil {
		t.Fatalf("corrupt: %v", err)
	}
}

// storedIsGood reads the tenant's stored object through a fresh node whose
// source is down: it loads only if the store holds a good copy.
func (w *storeWorld) storedIsGood(t *testing.T, tk tenancy.Key) bool {
	t.Helper()
	src, inner, _ := w.node(t, nil)
	inner.fail.Store(true)
	_, err := src.Fetch(w.ctx, tk, w.ref())
	return err == nil && inner.calls.Load() == 0
}

// TestSharedStoreIntegrity (R3 Task 15, lead review): corrupted stored bytes,
// and a corrupted local cache entry, never reach the caller. The bad copy is
// evicted, the integrity counter goes up for its layer and a fixed log line
// names neither the content nor the URL; the same call goes on to the next
// layer and returns verified bytes. Only when no layer delivers does the load
// fail, with ErrIntegrity wrapping the source's error.
func TestSharedStoreIntegrity(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	w := newStoreWorld(t)
	seed, _, _ := w.node(t, nil)
	if _, err := seed.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("seed fetch: %v", err)
	}

	t.Run("store", func(t *testing.T) {
		w.corruptStored(t, testTenant)
		before := integrityCount(collect, "store")

		src, inner, _ := w.node(t, nil)
		fsys, err := src.Fetch(w.ctx, testTenant, w.ref())
		if err != nil {
			t.Fatalf("fetch with a corrupted stored bundle = %v, want the source's verified bundle", err)
		}
		if body, err := fs.ReadFile(fsys, "SKILL.md"); err != nil || !strings.Contains(string(body), storeMarker) {
			t.Errorf("SKILL.md = %q, %v; want the approved file", body, err)
		}
		if inner.calls.Load() != 1 {
			t.Errorf("source fetches = %d, want 1 in the same call", inner.calls.Load())
		}
		if got := integrityCount(collect, "store"); got != before+1 {
			t.Errorf("integrity{layer=store} = %d, want %d", got, before+1)
		}
		if !w.storedIsGood(t, testTenant) {
			t.Error("the store does not hold the good copy again after the refetch")
		}
	})

	t.Run("cache", func(t *testing.T) {
		src, inner, cache := w.node(t, nil)
		if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
			t.Fatalf("warm the cache: %v", err)
		}
		entry := filepath.Join(cache.Dir(), strings.TrimPrefix(w.hash, "sha256:"))
		if err := os.WriteFile(filepath.Join(entry, "SKILL.md"), []byte("---\nname: demo\ndescription: Tampered.\n---\n"), 0o600); err != nil {
			t.Fatalf("corrupt cache: %v", err)
		}
		// The store is corrupt as well, so the same call reaches the source.
		w.corruptStored(t, testTenant)
		beforeCache, beforeStore := integrityCount(collect, "cache"), integrityCount(collect, "store")

		fsys, err := src.Fetch(w.ctx, testTenant, w.ref())
		if err != nil {
			t.Fatalf("fetch with a corrupted cache entry = %v, want the source's verified bundle", err)
		}
		if body, err := fs.ReadFile(fsys, "SKILL.md"); err != nil || !strings.Contains(string(body), storeMarker) {
			t.Errorf("SKILL.md = %q, %v; want the approved file", body, err)
		}
		if inner.calls.Load() != 1 {
			t.Errorf("source fetches = %d, want 1 in the same call", inner.calls.Load())
		}
		if got := integrityCount(collect, "cache"); got != beforeCache+1 {
			t.Errorf("integrity{layer=cache} = %d, want %d", got, beforeCache+1)
		}
		if got := integrityCount(collect, "store"); got != beforeStore+1 {
			t.Errorf("integrity{layer=store} = %d, want %d", got, beforeStore+1)
		}
		cached, ok := cache.Get(w.hash)
		if !ok {
			t.Fatal("no cache entry after the load")
		}
		if body, err := fs.ReadFile(cached, "SKILL.md"); err != nil || !strings.Contains(string(body), storeMarker) {
			t.Errorf("cache entry after the load = %q, %v; want the bad copy replaced", body, err)
		}
		if !w.storedIsGood(t, testTenant) {
			t.Error("the store does not hold the good copy again after the refetch")
		}
	})

	t.Run("source fails too", func(t *testing.T) {
		w.corruptStored(t, testTenant)
		before := integrityCount(collect, "store")
		src, inner, _ := w.node(t, nil)
		inner.fail.Store(true)
		_, err := src.Fetch(w.ctx, testTenant, w.ref())
		if !errors.Is(err, skills.ErrIntegrity) || !errors.Is(err, skills.ErrFetchFailed) {
			t.Fatalf("fetch = %v, want ErrIntegrity wrapping the source's ErrFetchFailed", err)
		}
		if inner.calls.Load() != 1 {
			t.Errorf("source fetches = %d, want 1", inner.calls.Load())
		}
		if got := integrityCount(collect, "store"); got != before+1 {
			t.Errorf("integrity{layer=store} = %d, want %d", got, before+1)
		}
		if _, err := w.rawStore(t, testTenant).GetInfo(w.ctx, w.objectName()); !errors.Is(err, jetstream.ErrObjectNotFound) {
			t.Errorf("corrupted object after the failure: %v, want it evicted", err)
		}
	})

	logs := w.logs.String()
	if !strings.Contains(logs, "skills: stored skill bundle failed its integrity check; evicted") {
		t.Errorf("no fixed integrity log line in %q", logs)
	}
	if strings.Contains(logs, storeMarker) || strings.Contains(logs, w.url) {
		t.Errorf("logs carry bundle content or the URL: %q", logs)
	}
}

// failingKeys is a key manager whose DEK minting fails with an error that
// names the tenant's KEK, as a key-service error can.
type failingKeys struct{ keyring.KeyManager }

func (f failingKeys) GenerateDEK(_ context.Context, kekID keyring.KEKID, _ keyring.KeyID) (keyring.DEK, keyring.WrappedDEK, error) {
	return keyring.DEK{}, keyring.WrappedDEK{}, fmt.Errorf("kek %s in bucket skills-%s: %w", kekID, testTenant, keyring.ErrKEKNotFound)
}

// TestSharedStoreLogsNoIdentifiers (lead review): a store or key-service
// failure is logged with a fixed message and a bounded reason, never the raw
// error, which can carry the tenant key in a bucket name, subject or KEK id.
func TestSharedStoreLogsNoIdentifiers(t *testing.T) {
	w := newStoreWorld(t)
	cache := mustCache(t)
	inner := newSignedSource(t, []string{w.host}, cache, nil)
	src := skills.WithSharedStore(inner, skills.StoreConfig{
		JS:     w.js,
		Keys:   failingKeys{w.km},
		Cache:  cache,
		Logger: newSignedSourceLogger(w.logs),
	})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v (a failed store write must not fail the load)", err)
	}
	logs := w.logs.String()
	if !strings.Contains(logs, "skills: shared skill store write failed") || !strings.Contains(logs, "reason=keys") {
		t.Fatalf("want the fixed write-failed line with reason=keys, got %q", logs)
	}
	if strings.Contains(logs, testTenant.String()) {
		t.Errorf("logs carry the tenant key: %q", logs)
	}
	if strings.Contains(logs, "err=") {
		t.Errorf("logs carry a raw error: %q", logs)
	}
}

// TestSharedStoreTenantIsolation (R3 Task 15): a bundle stored for tenant A is
// never read by tenant B. B's load goes to its own store (empty) and then the
// source; A's object copied into B's bucket does not open under B's KEK.
func TestSharedStoreTenantIsolation(t *testing.T) {
	w := newStoreWorld(t)
	seed, _, _ := w.node(t, nil)
	if _, err := seed.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("tenant A fetch: %v", err)
	}

	src, inner, _ := w.node(t, nil)
	inner.fail.Store(true)
	if _, err := src.Fetch(w.ctx, otherTenant, w.ref()); !errors.Is(err, skills.ErrFetchFailed) {
		t.Fatalf("tenant B fetch = %v, want the source's failure: A's store is not B's", err)
	}
	if inner.calls.Load() != 1 {
		t.Errorf("tenant B source fetches = %d, want 1", inner.calls.Load())
	}
	rawB := w.rawStore(t, otherTenant)
	if _, err := rawB.GetInfo(w.ctx, w.objectName()); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Errorf("tenant B's store holds the bundle: %v", err)
	}

	// Relocation: A's sealed object, with its metadata, copied into B's bucket.
	rawA := w.rawStore(t, testTenant)
	info, err := rawA.GetInfo(w.ctx, w.objectName())
	if err != nil {
		t.Fatalf("A info: %v", err)
	}
	stored, err := rawA.GetBytes(w.ctx, w.objectName())
	if err != nil {
		t.Fatalf("A bytes: %v", err)
	}
	if _, err := rawB.Put(w.ctx, jetstream.ObjectMeta{Name: w.objectName(), Metadata: info.Metadata}, bytes.NewReader(stored)); err != nil {
		t.Fatalf("copy into B: %v", err)
	}
	if _, err := src.Fetch(w.ctx, otherTenant, w.ref()); err == nil {
		t.Fatal("tenant B loaded tenant A's relocated object")
	}
}

// TestSharedStoreDisabled (R3 Task 15): without a key manager there is no
// store. The source is returned unchanged, loads behave as before, and no
// skill bucket is created.
func TestSharedStoreDisabled(t *testing.T) {
	w := newStoreWorld(t)
	cache := mustCache(t)
	inner := newSignedSource(t, []string{w.host}, cache, nil)
	src := skills.WithSharedStore(inner, skills.StoreConfig{JS: w.js, Cache: cache})
	if src != skills.Source(inner) {
		t.Fatalf("WithSharedStore without keys = %T, want the source unchanged", src)
	}
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	for name := range w.js.ObjectStoreNames(w.ctx).Name() {
		if strings.HasPrefix(name, "skills-") {
			t.Errorf("a disabled store created bucket %s", name)
		}
	}
}

// TestSharedStoreRefusesZeroTenant: the store is addressed only by a verified
// tenant key; a load without one is refused rather than sent to a shared
// bucket.
func TestSharedStoreRefusesZeroTenant(t *testing.T) {
	w := newStoreWorld(t)
	src, inner, _ := w.node(t, nil)
	if _, err := src.Fetch(w.ctx, tenancy.Key{}, w.ref()); !errors.Is(err, natsx.ErrInvalidID) {
		t.Fatalf("zero tenant fetch = %v, want ErrInvalidID", err)
	}
	if inner.calls.Load() != 0 {
		t.Errorf("source fetches = %d, want 0", inner.calls.Load())
	}
}

func newSignedSourceLogger(w *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}
