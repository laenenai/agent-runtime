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
	"time"
)

// DefaultCacheBytes is the cache bound when none is configured: 512 MiB, as
// SKILL_CACHE_MB's default says. A skill bundle may be at most 20 MiB, so the
// default holds a working set of several versions.
const DefaultCacheBytes int64 = 512 << 20

// Cache is an on-disk, content-addressed store of verified skill bundles. It
// is a disposable cache, not state: deleting it costs a download and loses
// nothing. Entries are named by the bundle's canonical hash, so a hit is by
// definition the approved version.
//
// It is safe for concurrent use. An access updates the entry's mtime, and an
// insert evicts the least recently used entries until the cache is back under
// its byte bound (never the entry just written, which a caller is about to
// read).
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
// less selects DefaultCacheBytes.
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

// Get returns the bundle cached under hash and marks it recently used. The
// second result is false on a miss, which is not an error.
func (c *Cache) Get(hash string) (fs.FS, bool) {
	entry, ok := cacheEntry(hash)
	if !ok {
		return nil, false
	}
	dir := filepath.Join(c.dir, entry)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return nil, false
	}
	now := time.Now()
	_ = os.Chtimes(dir, now, now)
	return os.DirFS(dir), true
}

// Put moves a verified bundle directory into the cache. The caller must not
// use dir afterwards. An entry with the same hash that already exists wins:
// the hash is the identity, so the bytes are equivalent.
func (c *Cache) Put(hash, dir string) error {
	entry, ok := cacheEntry(hash)
	if !ok {
		return fmt.Errorf("skills: %w: %s", ErrInvalidHash, hash)
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	dest := filepath.Join(c.dir, entry)
	if info, err := os.Stat(dest); err == nil && info.IsDir() {
		_ = os.RemoveAll(dir)
		now := time.Now()
		_ = os.Chtimes(dest, now, now)
		c.evictLocked(entry)
		return nil
	}
	if err := os.Rename(dir, dest); err != nil {
		// Another writer may have won the race after the Stat above.
		if info, statErr := os.Stat(dest); statErr == nil && info.IsDir() {
			_ = os.RemoveAll(dir)
			return nil
		}
		return fmt.Errorf("skills: move bundle into cache: %w", err)
	}
	c.evictLocked(entry)
	return nil
}

// Remove deletes the entry cached under hash, if any. It is how a bundle that
// failed its hash check leaves the cache, so the next load fetches it again.
func (c *Cache) Remove(hash string) {
	entry, ok := cacheEntry(hash)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = os.RemoveAll(filepath.Join(c.dir, entry))
}

// evictLocked removes least-recently-used entries until the cache is within
// its bound. keep is the entry the caller just wrote and is about to read, so
// it is never removed in this pass.
func (c *Cache) evictLocked(keep string) {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return
	}
	type item struct {
		name  string
		size  int64
		mtime time.Time
	}
	var items []item
	var total int64
	if keep != "" {
		total = treeSize(filepath.Join(c.dir, keep))
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == keep {
			continue
		}
		if _, ok := cacheEntry("sha256:" + entry.Name()); !ok {
			// A temporary extraction directory is not a cache entry.
			continue
		}
		dir := filepath.Join(c.dir, entry.Name())
		info, err := entry.Info()
		if err != nil {
			continue
		}
		size := treeSize(dir)
		total += size
		items = append(items, item{name: entry.Name(), size: size, mtime: info.ModTime()})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].mtime.Before(items[j].mtime) })
	for _, item := range items {
		if total <= c.max {
			return
		}
		if err := os.RemoveAll(filepath.Join(c.dir, item.name)); err == nil {
			total -= item.size
		}
	}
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
