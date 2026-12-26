package skills_test

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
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
	// hold, when set, is waited on before each fetch, so a test can keep
	// a load in flight.
	hold chan struct{}
}

func (s *countingSource) Fetch(ctx context.Context, tk tenancy.Key, ref authn.SkillRef) (fs.FS, error) {
	s.calls.Add(1)
	if s.hold != nil {
		select {
		case <-s.hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if s.fail.Load() {
		return nil, skills.ErrFetchFailed
	}
	return s.inner.Fetch(ctx, tk, ref)
}

// productionLogger is the logger the runtime installs (telemetry's handler,
// with its attribute allow-list) writing JSON to w.
func productionLogger(w *bytes.Buffer) *slog.Logger {
	return slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug})))
}

// storeWorld is one JetStream and key manager shared by several "nodes", each
// with its own local cache.
type storeWorld struct {
	ctx     context.Context
	js      jetstream.JetStream
	adminJS jetstream.JetStream
	km      keyring.KeyManager
	bundle  []byte
	hash    string
	url     string
	host    string
	logs    *bytes.Buffer
}

func newStoreWorld(t *testing.T) *storeWorld {
	t.Helper()
	// The store runs in the SKILLS account of the real dev nats.conf, as the
	// runtime's skill-store connection does. The separate admin connection is
	// used only by tests that simulate outside administration.
	js, adminJS := testenv.SkillStoreNATSWithAdmin(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	files := skillFiles("demo")
	files["SKILL.md"] += storeMarker + "\n"
	bundle, hash := testBundle(t, files)
	srv, _ := bundleServer(t, bundle)
	return &storeWorld{
		ctx: ctx, js: js, adminJS: adminJS, km: testenv.Keys(t),
		bundle: bundle, hash: hash,
		url: srv.URL + "/demo.tar.gz", host: hostOf(t, srv.URL),
		logs: &bytes.Buffer{},
	}
}

func (w *storeWorld) ref() authn.SkillRef { return refFor("demo", w.hash, w.url) }

type nodeOpts struct {
	cache    *skills.Cache
	keys     keyring.KeyManager
	now      func() time.Time
	memory   int64
	loadWait time.Duration
	hold     chan struct{}
}

// node returns a node: a local cache (fresh unless given), the signed-URL
// source behind a countingSource, and the shared store in front of both.
func (w *storeWorld) node(t *testing.T, opts nodeOpts) (skills.Source, *countingSource, *skills.Cache) {
	t.Helper()
	cache := opts.cache
	if cache == nil {
		cache = mustCache(t)
	}
	keys := opts.keys
	if keys == nil {
		keys = w.km
	}
	inner := &countingSource{inner: newSignedSource(t, []string{w.host}, cache, w.logs), hold: opts.hold}
	src := skills.WithSharedStore(inner, skills.StoreConfig{
		JS:              w.js,
		Keys:            keys,
		Cache:           cache,
		Logger:          productionLogger(w.logs),
		Now:             opts.now,
		LoadMemoryBytes: opts.memory,
		LoadWait:        opts.loadWait,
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

// stored reports whether the tenant's bucket holds the bundle's object.
func (w *storeWorld) stored(t *testing.T, tk tenancy.Key) bool {
	t.Helper()
	raw, err := w.js.ObjectStore(w.ctx, natsx.SkillBucketName(tk))
	if errors.Is(err, jetstream.ErrBucketNotFound) {
		return false
	}
	if err != nil {
		t.Fatalf("raw store: %v", err)
	}
	_, err = raw.GetInfo(w.ctx, w.objectName())
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return false
	}
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	return true
}

func (w *storeWorld) nuid(t *testing.T, tk tenancy.Key) string {
	t.Helper()
	info, err := w.rawStore(t, tk).GetInfo(w.ctx, w.objectName())
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	return info.NUID
}

// corruptStored rewrites the tenant's stored object with one byte flipped,
// keeping its metadata (and so its wrapped DEK).
func (w *storeWorld) corruptStored(t *testing.T, tk tenancy.Key) { w.corruptStoredAt(t, tk, 2) }

// corruptStoredAt flips the byte at len/div of the stored object.
func (w *storeWorld) corruptStoredAt(t *testing.T, tk tenancy.Key, div int) {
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
	stored[len(stored)/div] ^= 0xff
	if _, err := raw.Put(w.ctx, jetstream.ObjectMeta{Name: w.objectName(), Metadata: info.Metadata}, bytes.NewReader(stored)); err != nil {
		t.Fatalf("corrupt: %v", err)
	}
}

// storedIsGood reads the tenant's stored object through a fresh node whose
// source is down: it loads only if the store holds a good copy.
func (w *storeWorld) storedIsGood(t *testing.T, tk tenancy.Key) bool {
	t.Helper()
	src, inner, _ := w.node(t, nodeOpts{})
	inner.fail.Store(true)
	_, err := src.Fetch(w.ctx, tk, w.ref())
	return err == nil && inner.calls.Load() == 0
}

func metricCount(collect func() []telemetry.TestMetricPoint, name, label, value string) int64 {
	var n int64
	for _, p := range collect() {
		if p.Name == name && p.Labels[label] == value {
			n += p.Value
		}
	}
	return n
}

func integrityCount(collect func() []telemetry.TestMetricPoint, layer string) int64 {
	return metricCount(collect, "agentruntime.skills.store.integrity", "layer", layer)
}

func resultCount(collect func() []telemetry.TestMetricPoint, result string) int64 {
	return metricCount(collect, "agentruntime.skills.store.result", "result", result)
}

// TestSharedStoreReplayOnFreshNode (R3 Task 15): a replay on a node with an
// empty cache, whose source now fails, loads the skill from the tenant's
// shared store with the same hash and the same files.
func TestSharedStoreReplayOnFreshNode(t *testing.T) {
	w := newStoreWorld(t)
	first, firstInner, _ := w.node(t, nodeOpts{})
	refs := []authn.SkillRef{w.ref()}
	original, err := skills.Resolve(w.ctx, first, testTenant, refs)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	if firstInner.calls.Load() != 1 {
		t.Fatalf("first load source fetches = %d, want 1", firstInner.calls.Load())
	}

	fresh, freshInner, freshCache := w.node(t, nodeOpts{})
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
	if _, ok, err := freshCache.Get(testTenant, w.hash); !ok || err != nil {
		t.Errorf("the bundle read from the store is not in the fresh node's cache: %v", err)
	}
}

// TestSharedStoreWriteThrough (R3 Task 15, Kin review M6): a verified fetch
// writes the bundle to skills-<tenant key> under its hash, sealed. No raw
// object in the bucket contains the plaintext, and the metadata carries only
// the wrapped DEK and the size: no skill name and no hash.
func TestSharedStoreWriteThrough(t *testing.T) {
	w := newStoreWorld(t)
	src, _, cache := w.node(t, nodeOpts{})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if _, ok, _ := cache.Get(testTenant, w.hash); !ok {
		t.Error("the verified bundle is not in the local cache")
	}
	raw := w.rawStore(t, testTenant)
	infos, err := raw.List(w.ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(infos) != 1 || infos[0].Name != w.objectName() {
		t.Fatalf("bucket objects = %d, want exactly %s", len(infos), w.objectName())
	}
	hexHash := strings.TrimPrefix(w.hash, "sha256:")
	for _, info := range infos {
		stored, err := raw.GetBytes(w.ctx, info.Name)
		if err != nil {
			t.Fatalf("raw bytes %s: %v", info.Name, err)
		}
		if bytes.Equal(stored, w.bundle) || bytes.Contains(stored, []byte(storeMarker)) {
			t.Fatalf("object %s holds the plaintext", info.Name)
		}
		for key, value := range info.Metadata {
			if key != "ar-wrapped-dek" && key != "ar-plaintext-bytes" && key != "ar-bundle-bytes" {
				t.Errorf("unexpected metadata key %q", key)
			}
			if strings.Contains(value, storeMarker) || strings.Contains(value, hexHash) || strings.Contains(value, "demo") {
				t.Errorf("metadata %q carries content, the hash or the skill name", key)
			}
		}
		if info.Description != "" || len(info.Headers) != 0 {
			t.Errorf("object %s carries a description or headers", info.Name)
		}
	}
}

// TestSharedStoreWritesOnlyOwnFetch (Kin review I5): the cache is per tenant,
// so tenant B on the same node does not hit tenant A's entry; B's store gets
// the bundle only from B's own verified fetch.
func TestSharedStoreWritesOnlyOwnFetch(t *testing.T) {
	w := newStoreWorld(t)
	src, inner, _ := w.node(t, nodeOpts{})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("tenant A fetch: %v", err)
	}
	if w.stored(t, otherTenant) {
		t.Fatal("tenant A's fetch wrote to tenant B's store")
	}
	if _, err := src.Fetch(w.ctx, otherTenant, w.ref()); err != nil {
		t.Fatalf("tenant B fetch: %v", err)
	}
	if inner.calls.Load() != 2 {
		t.Errorf("source fetches = %d, want 2: tenant B fetched for itself", inner.calls.Load())
	}
	if !w.stored(t, otherTenant) {
		t.Fatal("tenant B's own verified fetch was not written to its store")
	}
}

// TestSharedStoreHashIsNoCapability (Kin review I5): tenant B naming tenant
// A's hash gets A's bundle from neither the node's cache nor A's store, and
// nothing of A's lands in B's store.
func TestSharedStoreHashIsNoCapability(t *testing.T) {
	w := newStoreWorld(t)
	src, inner, cache := w.node(t, nodeOpts{})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("tenant A fetch: %v", err)
	}

	inner.fail.Store(true)
	if _, err := src.Fetch(w.ctx, otherTenant, w.ref()); !errors.Is(err, skills.ErrFetchFailed) {
		t.Fatalf("tenant B on A's node = %v, want the source's failure", err)
	}
	fresh, freshInner, _ := w.node(t, nodeOpts{})
	freshInner.fail.Store(true)
	if _, err := fresh.Fetch(w.ctx, otherTenant, w.ref()); !errors.Is(err, skills.ErrFetchFailed) {
		t.Fatalf("tenant B on a fresh node = %v, want the source's failure", err)
	}
	if w.stored(t, otherTenant) {
		t.Fatal("tenant B's store holds tenant A's bundle")
	}

	// The signed-URL source's own cache shortcut is per tenant too: B with a
	// URL the source refuses does not get A's cached bundle.
	direct := newSignedSource(t, []string{w.host}, cache, nil)
	if _, err := direct.Fetch(w.ctx, otherTenant, refFor("demo", w.hash, "https://not-allowed.example/x")); !errors.Is(err, skills.ErrHostNotAllowed) {
		t.Fatalf("signed-URL source for tenant B = %v, want ErrHostNotAllowed (no cache hit)", err)
	}
	if _, err := direct.Fetch(w.ctx, testTenant, refFor("demo", w.hash, "https://not-allowed.example/x")); err != nil {
		t.Fatalf("signed-URL source for tenant A = %v, want its cache hit", err)
	}
}

// TestSharedStoreRefreshesAgingObject (Kin review I4): a load that finds its
// stored copy older than the refresh age (with the skew allowance) writes it
// again; a younger copy is left alone.
func TestSharedStoreRefreshesAgingObject(t *testing.T) {
	w := newStoreWorld(t)
	src, _, _ := w.node(t, nodeOpts{})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	before := w.nuid(t, testTenant)

	recent, _, _ := w.node(t, nodeOpts{now: func() time.Time { return time.Now().Add(time.Hour) }})
	if _, err := recent.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("recent fetch: %v", err)
	}
	if w.nuid(t, testTenant) != before {
		t.Error("a load within the refresh age rewrote the object")
	}

	later, _, _ := w.node(t, nodeOpts{now: func() time.Time { return time.Now().Add(12 * time.Hour) }})
	if _, err := later.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("later fetch: %v", err)
	}
	if w.nuid(t, testTenant) == before {
		t.Error("a load at the refresh age did not rewrite the object")
	}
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
	seed, _, _ := w.node(t, nodeOpts{})
	if _, err := seed.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("seed fetch: %v", err)
	}

	t.Run("store", func(t *testing.T) {
		w.corruptStored(t, testTenant)
		before := integrityCount(collect, "store")

		src, inner, _ := w.node(t, nodeOpts{})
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
		src, inner, cache := w.node(t, nodeOpts{})
		if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
			t.Fatalf("warm the cache: %v", err)
		}
		entry := filepath.Join(cache.Dir(), testTenant.String(), strings.TrimPrefix(w.hash, "sha256:"))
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
		cached, ok, err := cache.Get(testTenant, w.hash)
		if !ok || err != nil {
			t.Fatalf("no good cache entry after the load: %v", err)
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
		src, inner, _ := w.node(t, nodeOpts{})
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
		if w.stored(t, testTenant) {
			t.Error("the corrupted object was not evicted")
		}
	})

	logs := w.logs.String()
	if !strings.Contains(logs, "skills: stored skill bundle failed its integrity check; evicted") {
		t.Errorf("no fixed integrity log line in %q", logs)
	}
	if !strings.Contains(logs, `"layer":"store"`) || !strings.Contains(logs, `"layer":"cache"`) {
		t.Errorf("the production handler dropped the layer field: %q", logs)
	}
	for _, leak := range []string{storeMarker, w.url, strings.TrimPrefix(w.hash, "sha256:"), `"demo"`, testTenant.String()} {
		if strings.Contains(logs, leak) {
			t.Errorf("logs carry %q: %q", leak, logs)
		}
	}
}

// refusingKeys is a key manager whose unwrap is refused by policy, as OpenBao
// reports a "disallowed by policy" decrypt: keyring.ErrUnwrapFailed.
type refusingKeys struct{ keyring.KeyManager }

func (refusingKeys) UnwrapDEK(context.Context, keyring.WrappedDEK) (keyring.DEK, error) {
	return keyring.DEK{}, fmt.Errorf("%w: refused", keyring.ErrUnwrapFailed)
}

// TestSharedStoreKeyRefusalDoesNotEvict (Kin review I2): a key-service
// refusal is the store being unavailable, never a content failure. The shared
// copy stays, nothing is counted as corrupt, and the load uses the source.
func TestSharedStoreKeyRefusalDoesNotEvict(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	w := newStoreWorld(t)
	seed, _, _ := w.node(t, nodeOpts{})
	if _, err := seed.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("seed fetch: %v", err)
	}
	before := w.nuid(t, testTenant)
	beforeStore := integrityCount(collect, "store")

	src, inner, _ := w.node(t, nodeOpts{keys: refusingKeys{w.km}})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if inner.calls.Load() != 1 {
		t.Errorf("source fetches = %d, want 1", inner.calls.Load())
	}
	if !w.stored(t, testTenant) || w.nuid(t, testTenant) != before {
		t.Error("a refused unwrap removed or replaced the shared copy")
	}
	if got := integrityCount(collect, "store"); got != beforeStore {
		t.Errorf("integrity{layer=store} = %d, want %d: a refusal is not corruption", got, beforeStore)
	}
	if got := resultCount(collect, "unavailable"); got < 1 {
		t.Errorf("result{unavailable} = %d, want the refusal counted", got)
	}
}

// TestSharedStoreRewriteDuringReadDoesNotEvict (Kin review I2): a content
// failure on a read that overlapped a rewrite is not confirmed, because the
// object is no longer the version that was read. The load falls through to
// the source without evicting the newer object.
func TestSharedStoreRewriteDuringReadDoesNotEvict(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	w := newStoreWorld(t)
	seed, _, _ := w.node(t, nodeOpts{})
	if _, err := seed.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("seed fetch: %v", err)
	}
	w.corruptStored(t, testTenant)
	beforeStore := integrityCount(collect, "store")

	src, inner, _ := w.node(t, nodeOpts{})
	var rewritten string
	skills.SetAfterStoreReadForTest(src, func() {
		// Another writer lands a new version (here also unreadable, so the
		// second read fails too) between the two reads.
		w.corruptStoredAt(t, testTenant, 3)
		rewritten = w.nuid(t, testTenant)
	})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if inner.calls.Load() != 1 {
		t.Errorf("source fetches = %d, want 1", inner.calls.Load())
	}
	if got := integrityCount(collect, "store"); got != beforeStore {
		t.Errorf("integrity{layer=store} = %d, want %d: an unconfirmed failure is not evicted", got, beforeStore)
	}
	if !w.stored(t, testTenant) {
		t.Fatal("the rewritten object was evicted")
	}
	// Kin review minor (1): a load that fell back to the source writes its
	// verified copy through whatever the stored copy's freshness, so the
	// newer but unreadable version is replaced.
	if w.nuid(t, testTenant) == rewritten {
		t.Error("the fallback load did not write its verified copy over the unreadable newer version")
	}
	if !w.storedIsGood(t, testTenant) {
		t.Error("the store does not hold a good copy after the fallback load")
	}
}

// failingWrites is a key manager whose DEK minting fails with an error that
// names the tenant's KEK and bucket, as a key-service error can.
type failingWrites struct{ keyring.KeyManager }

func (failingWrites) GenerateDEK(_ context.Context, kekID keyring.KEKID, _ keyring.KeyID) (keyring.DEK, keyring.WrappedDEK, error) {
	return keyring.DEK{}, keyring.WrappedDEK{}, fmt.Errorf("kek %s in bucket skills-%s: %w", kekID, testTenant, keyring.ErrKEKNotFound)
}

// TestSharedStoreLogsNoIdentifiers (lead and Kin review I7): through the
// production log handler, a store or key-service failure is a fixed message
// with a bounded reason. No raw error, tenant key, skill name or hash.
func TestSharedStoreLogsNoIdentifiers(t *testing.T) {
	w := newStoreWorld(t)
	src, _, _ := w.node(t, nodeOpts{keys: failingWrites{w.km}})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v (a failed store write must not fail the load)", err)
	}
	var found bool
	for _, line := range strings.Split(strings.TrimSpace(w.logs.String()), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if rec["msg"] == "skills: shared skill store write failed" {
			found = true
			if rec["reason"] != "keys" {
				t.Errorf("write-failed reason = %v, want keys", rec["reason"])
			}
		}
		for key, value := range rec {
			text := fmt.Sprint(value)
			for _, leak := range []string{testTenant.String(), strings.TrimPrefix(w.hash, "sha256:"), "demo"} {
				if strings.Contains(text, leak) {
					t.Errorf("log attr %s carries %q: %q", key, leak, line)
				}
			}
			if key == "err" || key == "skill" || key == "hash" {
				t.Errorf("log line carries %s: %q", key, line)
			}
		}
	}
	if !found {
		t.Fatalf("no write-failed line in %q", w.logs.String())
	}
}

// TestSharedStoreResultCounter (Kin review M5): store lookups and writes are
// counted by bounded result.
func TestSharedStoreResultCounter(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	w := newStoreWorld(t)
	src, _, _ := w.node(t, nodeOpts{})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	fresh, _, _ := w.node(t, nodeOpts{})
	if _, err := fresh.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fresh fetch: %v", err)
	}
	broken, _, _ := w.node(t, nodeOpts{keys: failingWrites{w.km}})
	if _, err := broken.Fetch(w.ctx, otherTenant, w.ref()); err != nil {
		t.Fatalf("broken fetch: %v", err)
	}
	for result, want := range map[string]int64{"miss": 2, "hit": 1, "write_failed": 1} {
		if got := resultCount(collect, result); got != want {
			t.Errorf("result{%s} = %d, want %d", result, got, want)
		}
	}
}

// TestSharedStoreSkippedAfterFailure (Kin review M1): once the store or its
// key service failed in a Resolve, the rest of that Resolve does not wait on
// the store again.
func TestSharedStoreSkippedAfterFailure(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	w := newStoreWorld(t)
	root := t.TempDir()
	var refs []authn.SkillRef
	for _, name := range []string{"alpha", "beta"} {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		doc := "---\nname: " + name + "\ndescription: Demonstrate.\n---\n"
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		hashed, err := skillhash.FromDir(os.DirFS(dir))
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, authn.SkillRef{Name: name, Hash: hashed.Hash})
	}
	src := skills.WithSharedStore(skills.NewDirSource(root), skills.StoreConfig{
		JS: w.js, Keys: failingWrites{w.km}, Cache: mustCache(t), Logger: productionLogger(w.logs),
	})
	if _, err := skills.Resolve(w.ctx, src, testTenant, refs); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got := resultCount(collect, "miss") + resultCount(collect, "hit"); got != 1 {
		t.Errorf("store lookups = %d, want 1: the second skill skips a failed store", got)
	}
	if got := resultCount(collect, "write_failed"); got != 1 {
		t.Errorf("result{write_failed} = %d, want 1", got)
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

// TestSharedStoreRefusesZeroTenant: the store and cache are addressed only by
// a verified tenant key; a load without one is refused.
func TestSharedStoreRefusesZeroTenant(t *testing.T) {
	w := newStoreWorld(t)
	src, inner, _ := w.node(t, nodeOpts{})
	if _, err := src.Fetch(w.ctx, tenancy.Key{}, w.ref()); !errors.Is(err, natsx.ErrInvalidID) {
		t.Fatalf("zero tenant fetch = %v, want ErrInvalidID", err)
	}
	if inner.calls.Load() != 0 {
		t.Errorf("source fetches = %d, want 0", inner.calls.Load())
	}
}

// TestSharedStoreHandleReopensAfterBucketDeleted (Kin review M2): a cached
// bucket handle whose bucket is gone is dropped, and a later load reopens
// (and so recreates) the bucket and writes the tenant's copy back.
func TestSharedStoreHandleReopensAfterBucketDeleted(t *testing.T) {
	w := newStoreWorld(t)
	src, _, _ := w.node(t, nodeOpts{})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if err := w.adminJS.DeleteObjectStore(w.ctx, natsx.SkillBucketName(testTenant)); err != nil {
		t.Fatalf("delete bucket: %v", err)
	}
	// The next loads hit the local cache; the first finds the handle dead.
	for i := range 2 {
		if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
			t.Fatalf("fetch %d after the delete: %v", i, err)
		}
	}
	if !w.stored(t, testTenant) {
		t.Fatal("the store was not reopened and refilled after its bucket was deleted")
	}
}

// TestSharedStoreFailsClosedWhenEvictionFails (Kin review I1): a corrupt cache
// entry that cannot be evicted fails the load instead of being served or
// left in place behind a fallback.
func TestSharedStoreFailsClosedWhenEvictionFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	w := newStoreWorld(t)
	src, inner, cache := w.node(t, nodeOpts{})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	tenantDir := filepath.Join(cache.Dir(), testTenant.String())
	entry := filepath.Join(tenantDir, strings.TrimPrefix(w.hash, "sha256:"))
	if err := os.WriteFile(filepath.Join(entry, "SKILL.md"), []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	// Fault: the tenant directory refuses the rename that evicts the entry.
	if err := os.Chmod(tenantDir, 0o500); err != nil { //nolint:gosec // a directory: the fault removes its write permission.
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(tenantDir, 0o700) }) //nolint:gosec // a directory: restore owner access.

	_, err := src.Fetch(w.ctx, testTenant, w.ref())
	if !errors.Is(err, skills.ErrIntegrity) || errors.Is(err, skills.ErrCacheCorrupt) {
		t.Fatalf("fetch = %v, want a fail-closed ErrIntegrity (not an evicted ErrCacheCorrupt)", err)
	}
	if inner.calls.Load() != 1 {
		t.Errorf("source fetches = %d, want only the first: a failed eviction stops the load", inner.calls.Load())
	}
}

// TestSharedStoreLoadMemoryCap (Kin review A): concurrent loads on one node
// reserve their expected transient bytes from one node-wide budget, and the
// reservations in use never exceed it.
func TestSharedStoreLoadMemoryCap(t *testing.T) {
	w := newStoreWorld(t)
	const budget = 300 << 20
	hold := make(chan struct{})
	src, inner, _ := w.node(t, nodeOpts{memory: budget, loadWait: time.Minute, hold: hold})
	const loads = 8
	errs := make(chan error, loads)
	for i := range loads {
		tk := tenancy.KeyFor("https://issuer.test", fmt.Sprintf("cap-%d", i))
		go func() {
			_, err := src.Fetch(w.ctx, tk, w.ref())
			errs <- err
		}()
	}
	// Every load is a miss that reaches the source and weighs the bundle
	// cap times the load factor; let them through one at a time.
	go func() {
		for range loads {
			select {
			case hold <- struct{}{}:
			case <-w.ctx.Done():
				return
			}
		}
	}()
	for range loads {
		if err := <-errs; err != nil {
			t.Fatalf("load: %v", err)
		}
	}
	if inner.calls.Load() != loads {
		t.Errorf("source fetches = %d, want %d", inner.calls.Load(), loads)
	}
	peak := skills.LoadPeakForTest(src)
	if peak <= 0 || peak > budget {
		t.Fatalf("peak reserved = %d bytes, want within (0, %d]", peak, budget)
	}
	if peak < skills.LoadWeightForTest(skills.MaxBundleBytesForTest) {
		t.Errorf("peak reserved = %d, want at least one miss's reservation", peak)
	}
	if inUse := skills.LoadInUseForTest(src); inUse != 0 {
		t.Errorf("reservations still held after every load returned: %d bytes", inUse)
	}
}

// TestSharedStoreLoadWaitBounded (Kin review A): a load that cannot reserve
// its memory within the wait bound fails as unavailable (counted with
// result=unavailable), never as an integrity failure.
func TestSharedStoreLoadWaitBounded(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	w := newStoreWorld(t)
	hold := make(chan struct{})
	src, _, _ := w.node(t, nodeOpts{memory: 1 << 20, loadWait: 100 * time.Millisecond, hold: hold})

	first := make(chan error, 1)
	go func() {
		_, err := src.Fetch(w.ctx, testTenant, w.ref())
		first <- err
	}()
	deadline := time.Now().Add(10 * time.Second)
	for skills.LoadInUseForTest(src) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the first load never reserved its memory")
		}
		time.Sleep(5 * time.Millisecond)
	}
	beforeUnavailable := resultCount(collect, "unavailable")
	_, err := src.Fetch(w.ctx, otherTenant, w.ref())
	if !errors.Is(err, skills.ErrLoadBusy) || errors.Is(err, skills.ErrIntegrity) {
		t.Fatalf("second load = %v, want ErrLoadBusy and not ErrIntegrity", err)
	}
	if got := resultCount(collect, "unavailable"); got != beforeUnavailable+1 {
		t.Errorf("result{unavailable} = %d, want %d", got, beforeUnavailable+1)
	}
	if got := integrityCount(collect, "cache") + integrityCount(collect, "store"); got != 0 {
		t.Errorf("integrity count = %d, want 0", got)
	}
	close(hold)
	if err := <-first; err != nil {
		t.Fatalf("first load: %v", err)
	}
}

// TestSharedStoreSharesVerifiedCopy (Kin review A): concurrent runs of one
// tenant share one immutable verified copy of a bundle; another tenant never
// gets it.
func TestSharedStoreSharesVerifiedCopy(t *testing.T) {
	w := newStoreWorld(t)
	src, _, _ := w.node(t, nodeOpts{})
	first, err := src.Fetch(w.ctx, testTenant, w.ref())
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	second, err := src.Fetch(w.ctx, testTenant, w.ref())
	if err != nil {
		t.Fatalf("second fetch: %v", err)
	}
	if !skills.SameBundleForTest(first, second) {
		t.Error("two loads of one bundle for one tenant hold separate copies")
	}
	other, err := src.Fetch(w.ctx, otherTenant, w.ref())
	if err != nil {
		t.Fatalf("other tenant fetch: %v", err)
	}
	if skills.SameBundleForTest(first, other) {
		t.Error("another tenant shares the tenant's in-memory copy")
	}
}

// TestSharedStoreHealsPurgedChunks (Kin review minor 1): an object whose
// chunks were purged while its metadata survived is a content failure found
// at once (not a read that waits out its deadline), and the next load
// rewrites it from the source.
func TestSharedStoreHealsPurgedChunks(t *testing.T) {
	w := newStoreWorld(t)
	seed, _, _ := w.node(t, nodeOpts{})
	if _, err := seed.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("seed fetch: %v", err)
	}
	store, err := natsx.SkillBucket(w.ctx, w.js, testTenant, w.km)
	if err != nil {
		t.Fatalf("bucket: %v", err)
	}
	before := w.nuid(t, testTenant)
	if err := store.PurgeVersion(w.ctx, testTenant, w.hash, before); err != nil {
		t.Fatalf("purge chunks: %v", err)
	}
	if !w.stored(t, testTenant) {
		t.Fatal("the metadata did not survive the chunk purge; the test needs it")
	}

	src, inner, _ := w.node(t, nodeOpts{})
	start := time.Now()
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("load took %s: missing chunks must not wait out the store deadline", took)
	}
	if inner.calls.Load() != 1 {
		t.Errorf("source fetches = %d, want 1", inner.calls.Load())
	}
	if w.nuid(t, testTenant) == before {
		t.Error("the object with purged chunks was not rewritten")
	}
	if !w.storedIsGood(t, testTenant) {
		t.Error("the store does not hold a good copy after the load")
	}
}

// TestSharedStoreReservesCiphertextSize (Kin review minor 2): the store
// layer's reservation is at least the stored object's ciphertext size, even
// when its recorded bundle size says less.
func TestSharedStoreReservesCiphertextSize(t *testing.T) {
	w := newStoreWorld(t)
	seed, _, _ := w.node(t, nodeOpts{})
	if _, err := seed.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("seed fetch: %v", err)
	}
	raw := w.rawStore(t, testTenant)
	info, err := raw.GetInfo(w.ctx, w.objectName())
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	meta := info.ObjectMeta
	meta.Metadata = map[string]string{}
	for k, v := range info.Metadata {
		meta.Metadata[k] = v
	}
	meta.Metadata["ar-bundle-bytes"] = "1"
	if err := raw.UpdateMeta(w.ctx, w.objectName(), meta); err != nil {
		t.Fatalf("understate the bundle size: %v", err)
	}

	src, inner, _ := w.node(t, nodeOpts{})
	if _, err := src.Fetch(w.ctx, testTenant, w.ref()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if inner.calls.Load() != 0 {
		t.Fatalf("source fetches = %d, want a store hit", inner.calls.Load())
	}
	if info.Size > 1<<30 {
		t.Fatalf("test object is %d bytes", info.Size)
	}
	want := skills.LoadWeightForTest(int64(info.Size)) //nolint:gosec // bounded just above.
	if peak := skills.LoadPeakForTest(src); peak < want {
		t.Errorf("reserved %d bytes, want at least %d for the %d-byte ciphertext", peak, want, info.Size)
	}
}
