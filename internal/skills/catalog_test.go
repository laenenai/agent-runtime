package skills_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/laenenai/agent-runtime/internal/skills"
)

func TestCatalogReadFileEscape(t *testing.T) {
	t.Parallel()

	c := mustCatalog(t, fstest.MapFS{
		"data-analyst/SKILL.md":     {Data: validMD("data-analyst")},
		"data-analyst/scripts/p.py": {Data: []byte("print(1)")},
		"secret.txt":                {Data: []byte("x")},
	})

	got, err := c.ReadFile("data-analyst", "scripts/p.py")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if want := "print(1)"; string(got) != want {
		t.Errorf("ReadFile = %q, want %q", got, want)
	}

	for _, rel := range []string{"../secret.txt", "/etc/passwd"} {
		if _, err := c.ReadFile("data-analyst", rel); !errors.Is(err, skills.ErrPathEscape) {
			t.Errorf("ReadFile(%q) error = %v, want ErrPathEscape", rel, err)
		}
	}

	files, err := c.Files("data-analyst")
	if err != nil {
		t.Fatalf("Files: %v", err)
	}
	if want := []string{"scripts/p.py"}; !slices.Equal(files, want) {
		t.Errorf("Files = %v, want %v", files, want)
	}

	list := c.List()
	if want := []skills.Summary{{Name: "data-analyst", Description: "Analyse tabular files."}}; !slices.Equal(list, want) {
		t.Errorf("List = %v, want %v", list, want)
	}

	if _, ok := c.Get("data-analyst"); !ok {
		t.Error("Get(data-analyst) not found")
	}
	if _, ok := c.Get("missing"); ok {
		t.Error("Get(missing) found")
	}

	if _, err := c.ReadFile("data-analyst", "missing.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadFile(missing.txt) error = %v, want fs.ErrNotExist", err)
	}
}

func TestCatalogReadFileRejectsSymlink(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	skillDir := filepath.Join(root, "data-analyst")
	if err := os.MkdirAll(filepath.Join(skillDir, "scripts"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), validMD("data-analyst"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "scripts", "p.py"), []byte("print(1)"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", filepath.Join(skillDir, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	c := mustCatalog(t, os.DirFS(root))
	if _, err := c.ReadFile("data-analyst", "link/passwd"); !errors.Is(err, skills.ErrPathEscape) {
		t.Errorf("ReadFile(link/passwd) error = %v, want ErrPathEscape", err)
	}

	files, err := c.Files("data-analyst")
	if err != nil {
		t.Fatalf("Files: %v", err)
	}
	if want := []string{"scripts/p.py"}; !slices.Equal(files, want) {
		t.Errorf("Files = %v, want %v", files, want)
	}
}

func validMD(name string) []byte {
	return []byte("---\nname: " + name + "\ndescription: Analyse tabular files.\n---\n# Steps\nUse duckdb.\n")
}

func mustCatalog(t *testing.T, fsys fs.FS) *skills.Catalog {
	t.Helper()
	c, err := skills.LoadCatalog(fsys)
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return c
}
