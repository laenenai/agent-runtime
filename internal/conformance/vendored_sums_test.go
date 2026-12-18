package conformance_test

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// vendoredRow matches one row of VENDORED.md's table: the file path in the
// first column and its SHA-256 in the last.
var vendoredRow = regexp.MustCompile("^\\| `([^`]+)` \\|.*\\| `([0-9a-f]{64})` \\|$")

// TestVendoredChecksums proves every SHA-256 VENDORED.md records is the hash
// of the contract file it names, so a copied or edited file cannot leave a
// stale checksum behind.
func TestVendoredChecksums(t *testing.T) {
	t.Parallel()

	dir := filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1")
	f, err := os.Open(filepath.Join(dir, "VENDORED.md")) // #nosec G304 -- a fixed contract path, not request input.
	if err != nil {
		t.Fatalf("open VENDORED.md: %v", err)
	}
	defer func() { _ = f.Close() }()

	rows := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		m := vendoredRow.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		rows++
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(m[1]))) // #nosec G304 -- a path from the repository's own VENDORED.md.
		if err != nil {
			t.Errorf("%s: %v", m[1], err)
			continue
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != m[2] {
			t.Errorf("%s hashes to %s, VENDORED.md records %s", m[1], got, m[2])
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read VENDORED.md: %v", err)
	}
	if rows == 0 {
		t.Fatal("VENDORED.md has no checksum rows")
	}
}
