package skills_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

// stageBundle writes a one-file skill bundle into a cache temporary directory
// and returns the directory and its canonical hash.
func stageBundle(t *testing.T, cache *skills.Cache, body string) (string, string) {
	t.Helper()
	dir, err := cache.TempDir()
	if err != nil {
		t.Fatalf("TempDir: %v", err)
	}
	doc := "---\nname: demo\ndescription: " + body + "\n---\n"
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(doc), 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	hashed, err := skillhash.FromDir(os.DirFS(dir))
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	return dir, hashed.Hash
}

// TestCacheBoundedBySize proves the cache evicts old bundles to stay within
// its bound while keeping the bundle just written, which its caller is about
// to read.
func TestCacheBoundedBySize(t *testing.T) {
	t.Parallel()

	cache, err := skills.NewCache(t.TempDir(), 15)
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	put := func(body string) string {
		t.Helper()
		dir, hash := stageBundle(t, cache, body)
		if err := cache.Put(testTenant, hash, dir); err != nil {
			t.Fatalf("Put: %v", err)
		}
		return hash
	}

	first := put("first")
	second := put("second")

	if _, ok, _ := cache.Get(testTenant, first); ok {
		t.Error("the older bundle survived eviction")
	}
	if _, ok, err := cache.Get(testTenant, second); !ok || err != nil {
		t.Errorf("the bundle just written: ok=%v err=%v, want it kept", ok, err)
	}
}

// TestCachePerTenant (Kin review I5): a hash is not a capability. A bundle
// cached for one tenant is not served to another tenant naming its hash, and
// the on-disk layout has a tenant dimension with owner-only permissions.
func TestCachePerTenant(t *testing.T) {
	t.Parallel()
	cache := mustCache(t)
	dir, hash := stageBundle(t, cache, "confidential")
	if err := cache.Put(testTenant, hash, dir); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, ok, err := cache.Get(testTenant, hash); !ok || err != nil {
		t.Fatalf("owner Get: ok=%v err=%v", ok, err)
	}
	if fsys, ok, err := cache.Get(otherTenant, hash); ok || err != nil || fsys != nil {
		t.Fatalf("other tenant Get: ok=%v err=%v, want a miss", ok, err)
	}
	info, err := os.Stat(filepath.Join(cache.Dir(), testTenant.String()))
	if err != nil {
		t.Fatalf("tenant directory: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("tenant directory mode = %o, want 700", perm)
	}
}

// TestCacheVerifiesOnGet (Kin review I1): a cache entry whose files changed is
// never served. Get evicts it and reports ErrCacheCorrupt, and a Put over a
// corrupt entry replaces it rather than keeping it.
func TestCacheVerifiesOnGet(t *testing.T) {
	t.Parallel()
	cache := mustCache(t)
	dir, hash := stageBundle(t, cache, "approved")
	if err := cache.Put(testTenant, hash, dir); err != nil {
		t.Fatalf("Put: %v", err)
	}
	entry := filepath.Join(cache.Dir(), testTenant.String(), strings.TrimPrefix(hash, "sha256:"))
	tamper := func() {
		t.Helper()
		if err := os.WriteFile(filepath.Join(entry, "SKILL.md"), []byte("tampered"), 0o600); err != nil {
			t.Fatalf("tamper: %v", err)
		}
	}

	tamper()
	if _, ok, err := cache.Get(testTenant, hash); ok || !errors.Is(err, skills.ErrCacheCorrupt) {
		t.Fatalf("Get of a tampered entry: ok=%v err=%v, want ErrCacheCorrupt", ok, err)
	}
	if _, err := os.Stat(entry); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("tampered entry after Get: %v, want it evicted", err)
	}

	// "Existing wins" only for an entry that still verifies.
	dir, _ = stageBundle(t, cache, "approved")
	if err := cache.Put(testTenant, hash, dir); err != nil {
		t.Fatalf("Put: %v", err)
	}
	tamper()
	dir, _ = stageBundle(t, cache, "approved")
	if err := cache.Put(testTenant, hash, dir); err != nil {
		t.Fatalf("Put over a corrupt entry: %v", err)
	}
	if _, ok, err := cache.Get(testTenant, hash); !ok || err != nil {
		t.Fatalf("Get after Put over a corrupt entry: ok=%v err=%v, want the good copy", ok, err)
	}
}

// TestCacheRemoveUnderConcurrentReaders (Kin review M7): removing and
// re-adding an entry never breaks a reader. A reader holding a Get result
// keeps reading it after the entry is gone, and a concurrent Get sees the
// whole verified entry or a miss, never corruption.
func TestCacheRemoveUnderConcurrentReaders(t *testing.T) {
	t.Parallel()
	cache := mustCache(t)
	dir, hash := stageBundle(t, cache, "steady")
	if err := cache.Put(testTenant, hash, dir); err != nil {
		t.Fatalf("Put: %v", err)
	}
	held, ok, err := cache.Get(testTenant, hash)
	if !ok || err != nil {
		t.Fatalf("Get: ok=%v err=%v", ok, err)
	}

	var corrupt, bad atomic.Int32
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				fsys, ok, err := cache.Get(testTenant, hash)
				if err != nil {
					corrupt.Add(1)
					continue
				}
				if ok {
					if body, err := fs.ReadFile(fsys, "SKILL.md"); err != nil || !strings.Contains(string(body), "steady") {
						bad.Add(1)
					}
				}
			}
		}()
	}
	for range 50 {
		if err := cache.Remove(testTenant, hash); err != nil {
			t.Errorf("Remove: %v", err)
		}
		dir, _ := stageBundle(t, cache, "steady")
		if err := cache.Put(testTenant, hash, dir); err != nil {
			t.Errorf("Put: %v", err)
		}
	}
	close(stop)
	wg.Wait()
	if n := corrupt.Load(); n != 0 {
		t.Errorf("concurrent Gets reported corruption %d times", n)
	}
	if n := bad.Load(); n != 0 {
		t.Errorf("concurrent Gets read a partial entry %d times", n)
	}
	if err := cache.Remove(testTenant, hash); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if body, err := fs.ReadFile(held, "SKILL.md"); err != nil || !strings.Contains(string(body), "steady") {
		t.Errorf("held reader after Remove: %q, %v", body, err)
	}
}

// TestNewCacheRemovesLeftovers (Kin review): temporary extraction and removal
// directories can hold plaintext bundle files; a new cache removes any that a
// crashed process left behind.
func TestNewCacheRemovesLeftovers(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, leftover := range []string{".tmp-123", ".del-456/entry"} {
		path := filepath.Join(dir, filepath.FromSlash(leftover))
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "SKILL.md"), []byte("plaintext"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := skills.NewCache(dir, 0); err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	for _, leftover := range []string{".tmp-123", ".del-456"} {
		if _, err := os.Stat(filepath.Join(dir, leftover)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("leftover %s after NewCache: %v", leftover, err)
		}
	}
}
