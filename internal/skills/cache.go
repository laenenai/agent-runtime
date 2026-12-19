package skills

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing/fstest"
	"time"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/skillhash"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// DefaultCacheBytes is the cache bound when none is configured: 512 MiB, as
// SKILL_CACHE_MB's default says. A skill bundle may be at most 20 MiB, so the
// default holds a working set of several versions.
const DefaultCacheBytes int64 = 512 << 20

// ErrCacheCorrupt reports a cache entry that failed its hash check and was
// evicted. It wraps ErrIntegrity; a caller counts it and goes on to the next
// layer. An entry that failed its check and could not be evicted is reported
// with ErrIntegrity alone, and the caller must fail closed.
var ErrCacheCorrupt = fmt.Errorf("%w: cache entry evicted", ErrIntegrity)

// Cache is an on-disk store of verified skill bundles, addressed by the run's
// tenant key and the bundle's canonical hash: <dir>/<tenant key>/<hex>. It is
// a disposable cache, not state: deleting it costs a download and loses
// nothing.
//
// The tenant dimension is a confidentiality boundary. A hash is not a
// capability: tenant B naming tenant A's hash must not get A's bundle, so a
// bundle is served only to the tenant whose own load fetched and verified it.
//
// Every Get re-hashes the entry and returns an in-memory copy of exactly the
// verified files, so what a caller reads is what was verified, and removing or
// replacing the entry never pulls files from under a reader.
//
// It is safe for concurrent use. An access updates the entry's mtime, and an
// insert evicts the least recently used entries, across tenants, until the
// cache is back under its byte bound (never the entry just written).
type Cache struct {
	dir string
	max int64
	mu  sync.Mutex
}

// DefaultCacheDir returns the cache directory used when SKILL_CACHE_DIR is
// unset: a per-user cache directory, falling back to the system temporary
// directory on a host with no home directory.
func DefaultCacheDir() string {
	if dir, err := os.UserCacheDir(); err == nil {
		return filepath.Join(dir, "agent-runtime", "skills")
	}
	return filepath.Join(os.TempDir(), "agent-runtime-skills")
}

// NewCache opens or creates dir. maxBytes bounds the cache; a value of zero or
// less selects DefaultCacheBytes. Entries of the earlier layout, which had no
// tenant dimension, are removed.
func NewCache(dir string, maxBytes int64) (*Cache, error) {
	if dir == "" {
		return nil, errors.New("skills: cache directory is empty")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultCacheBytes
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("skills: create cache directory: %w", err)
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, entry := range entries {
			if _, legacy := cacheEntry("sha256:" + entry.Name()); legacy && entry.IsDir() {
				_ = os.RemoveAll(filepath.Join(dir, entry.Name()))
			}
		}
	}
	return &Cache{dir: dir, max: maxBytes}, nil
}

// Dir is the cache's root. It is a directory the process owns.
func (c *Cache) Dir() string { return c.dir }

// TempDir creates a directory beside the cache entries, so a verified bundle
// can be moved into place with one rename rather than copied across devices.
func (c *Cache) TempDir() (string, error) {
	dir, err := os.MkdirTemp(c.dir, ".tmp-")
	if err != nil {
		return "", fmt.Errorf("skills: create cache temporary directory: %w", err)
	}
	return dir, nil
}

// Get returns the tenant's verified bundle cached under hash, as an in-memory
// copy of the files it verified, and marks it recently used.
//
// A miss returns (nil, false, nil). An entry whose files no longer hash to
// hash is evicted and reported as ErrCacheCorrupt; if it cannot be evicted the
// error wraps ErrIntegrity without ErrCacheCorrupt, and the caller fails
// closed.
func (c *Cache) Get(tk tenancy.Key, hash string) (fs.FS, bool, error) {
	dir, ok := c.entryDir(tk, hash)
	if !ok {
		return nil, false, nil
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return nil, false, nil
	}
	hashed, err := skillhash.FromDir(os.DirFS(dir))
	if err == nil && hashed.Hash == hash {
		now := time.Now()
		_ = os.Chtimes(dir, now, now)
		return memoryFS(hashed), true, nil
	}
	// Confirm under the lock, which Put and Remove hold: the first read may
	// have overlapped a removal or a replacement.
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, statErr := os.Stat(dir); errors.Is(statErr, fs.ErrNotExist) {
		return nil, false, nil
	}
	hashed, err = skillhash.FromDir(os.DirFS(dir))
	if err == nil && hashed.Hash == hash {
		return memoryFS(hashed), true, nil
	}
	if err := c.discardLocked(dir); err != nil {
		return nil, false, fmt.Errorf("%w: evict corrupt cache entry: %w", ErrIntegrity, err)
	}
	return nil, false, ErrCacheCorrupt
}

// Put moves a verified bundle directory into the tenant's part of the cache.
// The caller must not use dir afterwards. An existing entry for the same tenant
// and hash is kept only if it still verifies; otherwise the new one replaces
// it.
func (c *Cache) Put(tk tenancy.Key, hash, dir string) error {
	dest, ok := c.entryDir(tk, hash)
	if !ok {
		return fmt.Errorf("skills: %w: cache key", ErrInvalidHash)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return fmt.Errorf("skills: create tenant cache directory: %w", err)
	}

	if info, err := os.Stat(dest); err == nil && info.IsDir() {
		if hashed, herr := skillhash.FromDir(os.DirFS(dest)); herr == nil && hashed.Hash == hash {
			_ = os.RemoveAll(dir)
			now := time.Now()
			_ = os.Chtimes(dest, now, now)
			c.evictLocked(dest)
			return nil
		}
		if err := c.discardLocked(dest); err != nil {
			return fmt.Errorf("skills: replace corrupt cache entry: %w", err)
		}
	}
	if err := os.Rename(dir, dest); err != nil {
		return fmt.Errorf("skills: move bundle into cache: %w", err)
	}
	c.evictLocked(dest)
	return nil
}

// Remove deletes the tenant's entry for hash, if any. The entry is renamed out
// of place first and then deleted, so a concurrent Get sees either the whole
// entry or none. A missing entry is not an error.
func (c *Cache) Remove(tk tenancy.Key, hash string) error {
	dest, ok := c.entryDir(tk, hash)
	if !ok {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.discardLocked(dest)
}

// discardLocked renames dest aside and deletes it.
func (c *Cache) discardLocked(dest string) error {
	aside, err := os.MkdirTemp(c.dir, ".del-")
	if err != nil {
		return fmt.Errorf("skills: cache removal directory: %w", err)
	}
	target := filepath.Join(aside, "entry")
	if err := os.Rename(dest, target); err != nil {
		_ = os.Remove(aside)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("skills: remove cache entry: %w", err)
	}
	if err := os.RemoveAll(aside); err != nil {
		return fmt.Errorf("skills: delete cache entry: %w", err)
	}
	return nil
}

// entryDir maps a tenant key and hash to the entry's directory. Both come from
// the verified run, and both are validated before they reach a path.
func (c *Cache) entryDir(tk tenancy.Key, hash string) (string, bool) {
	if tk.IsZero() || !natsx.ValidID(tk.String()) {
		return "", false
	}
	entry, ok := cacheEntry(hash)
	if !ok {
		return "", false
	}
	return filepath.Join(c.dir, tk.String(), entry), true
}

// evictLocked removes least-recently-used entries, across tenants, until the
// cache is within its bound. keep is the entry the caller just wrote and is
// about to read, so it is never removed in this pass.
func (c *Cache) evictLocked(keep string) {
	tenants, err := os.ReadDir(c.dir)
	if err != nil {
		return
	}
	type item struct {
		path  string
		size  int64
		mtime time.Time
	}
	var items []item
	total := treeSize(keep)
	for _, tenant := range tenants {
		if !tenant.IsDir() || !natsx.ValidID(tenant.Name()) {
			// Temporary and removal directories start with '.'.
			continue
		}
		entries, err := os.ReadDir(filepath.Join(c.dir, tenant.Name()))
		if err != nil {
			continue
		}
		for _, entry := range entries {
			path := filepath.Join(c.dir, tenant.Name(), entry.Name())
			if !entry.IsDir() || path == keep {
				continue
			}
			if _, ok := cacheEntry("sha256:" + entry.Name()); !ok {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				continue
			}
			size := treeSize(path)
			total += size
			items = append(items, item{path: path, size: size, mtime: info.ModTime()})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].mtime.Before(items[j].mtime) })
	for _, item := range items {
		if total <= c.max {
			return
		}
		if err := c.discardLocked(item.path); err == nil {
			total -= item.size
		}
	}
}

// memoryFS serves exactly the files a hash check read. Directories are
// implied by the file paths; the hash covers files only.
func memoryFS(hashed skillhash.Result) fs.FS {
	out := make(fstest.MapFS, len(hashed.Files))
	for _, f := range hashed.Files {
		out[f.Path] = &fstest.MapFile{Data: f.Data, Mode: f.Mode}
	}
	return out
}

// treeSize sums the regular files below dir. Cache entries contain only
// regular files and directories; an unexpected type is counted as zero.
func treeSize(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, entry fs.DirEntry, err error) error {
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

// cacheEntry validates a canonical hash and returns the directory name it
// maps to. The hash comes from a run token, so it may not be a path.
func cacheEntry(hash string) (string, bool) {
	const prefix = "sha256:"
	if !strings.HasPrefix(hash, prefix) {
		return "", false
	}
	hexPart := strings.TrimPrefix(hash, prefix)
	if len(hexPart) != 64 {
		return "", false
	}
	for _, r := range hexPart {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", false
		}
	}
	return hexPart, true
}
