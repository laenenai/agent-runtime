package skills_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/skills"
)

// writeTree writes files under dir in the given order with the given mode and
// mtime. File order and mtime are exactly what a canonical hash must ignore.
func writeTree(t *testing.T, dir string, order []string, contents map[string]string, mode os.FileMode, mtime time.Time) {
	t.Helper()
	for _, name := range order {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
		}
		fileMode := mode
		if strings.HasSuffix(name, ".sh") {
			fileMode = 0o700
		}
		if err := os.WriteFile(path, []byte(contents[name]), fileMode); err != nil { // #nosec G306 -- the mode is the test input.
			t.Fatalf("write %s: %v", name, err)
		}
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatalf("chtimes %s: %v", name, err)
		}
	}
}

// TestCanonicalHashStable proves two trees with the same content hash the same
// even when their files were written in a different order, with different
// timestamps and with different unnormalised modes.
func TestCanonicalHashStable(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"SKILL.md":             "---\nname: demo\ndescription: Demonstrate.\n---\nrun it\n",
		"scripts/run.sh":       "#!/bin/sh\necho hi\n",
		"references/notes.txt": "notes\n",
	}
	first := t.TempDir()
	writeTree(t, first, []string{"references/notes.txt", "SKILL.md", "scripts/run.sh"}, files, 0o600, time.Unix(1_000_000, 0))

	second := t.TempDir()
	writeTree(t, second, []string{"scripts/run.sh", "SKILL.md", "references/notes.txt"}, files, 0o644, time.Unix(2_000_000_000, 0))
	// The executable bit normalises to 0755 even when the source mode is 0700.
	if err := os.Chmod(filepath.Join(second, "scripts", "run.sh"), 0o750); err != nil { //nolint:gosec // the mode is a test input; both are executable.
		t.Fatal(err)
	}

	firstHash, err := skills.CanonicalHash(os.DirFS(first))
	if err != nil {
		t.Fatalf("CanonicalHash(first): %v", err)
	}
	secondHash, err := skills.CanonicalHash(os.DirFS(second))
	if err != nil {
		t.Fatalf("CanonicalHash(second): %v", err)
	}
	if firstHash != secondHash {
		t.Fatalf("hashes differ for identical content:\n first  %s\n second %s", firstHash, secondHash)
	}
	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(firstHash) {
		t.Errorf("hash = %q, want sha256:<64 lowercase hex>", firstHash)
	}

	files["references/notes.txt"] = "different\n"
	third := t.TempDir()
	writeTree(t, third, []string{"SKILL.md", "scripts/run.sh", "references/notes.txt"}, files, 0o644, time.Unix(1_000_000, 0))
	thirdHash, err := skills.CanonicalHash(os.DirFS(third))
	if err != nil {
		t.Fatalf("CanonicalHash(third): %v", err)
	}
	if thirdHash == firstHash {
		t.Fatal("a different file content produced the same hash")
	}
}

// TestCanonicalHashRejectsLinks proves a bundle tree containing a symlink is
// refused rather than hashed: resolving it could hash a file outside the
// bundle, and an executable link is an escape vector.
func TestCanonicalHashRejectsLinks(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: demo\ndescription: d\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := skills.CanonicalHash(os.DirFS(dir)); err == nil {
		t.Fatal("CanonicalHash accepted a symlink")
	}
}
