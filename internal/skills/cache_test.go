package skills_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/skills"
)

// TestCacheBoundedBySize proves the cache evicts old bundles to stay within
// its bound while keeping the bundle just written, which its caller is about
// to read.
func TestCacheBoundedBySize(t *testing.T) {
	t.Parallel()

	cache, err := skills.NewCache(t.TempDir(), 15)
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	put := func(hash string) {
		t.Helper()
		dir, err := cache.TempDir()
		if err != nil {
			t.Fatalf("TempDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), make([]byte, 10), 0o600); err != nil {
			t.Fatalf("write bundle: %v", err)
		}
		if err := cache.Put(hash, dir); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}

	first := "sha256:" + strings.Repeat("1", 64)
	second := "sha256:" + strings.Repeat("2", 64)
	put(first)
	put(second)

	if _, ok := cache.Get(first); ok {
		t.Error("the older bundle survived eviction")
	}
	if _, ok := cache.Get(second); !ok {
		t.Error("the bundle just written was evicted")
	}
}
