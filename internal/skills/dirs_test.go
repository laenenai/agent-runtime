package skills_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

// writeSkill creates dir/name/SKILL.md (and one resource) and returns the
// skill's directory.
func writeSkill(t *testing.T, dir, name, description string) string {
	t.Helper()
	skillDir := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Join(skillDir, "scripts"), 0o750); err != nil {
		t.Fatal(err)
	}
	document := "---\nname: " + name + "\ndescription: " + description + "\n---\nDo it.\n"
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "scripts", "run.py"), []byte("print('"+name+"')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return skillDir
}

// TestSkillsDirList proves SKILLS_DIR and --skills-from take a comma-separated
// list: skills from every directory are merged, a name found in two
// directories is refused with both paths, and a single directory loads as it
// always has.
func TestSkillsDirList(t *testing.T) {
	t.Parallel()

	t.Run("parse", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			raw  string
			want []string
		}{
			{"", nil},
			{"skills/examples", []string{"skills/examples"}},
			{"a,b", []string{"a", "b"}},
			{" a , b ,", []string{"a", "b"}},
			{"skills/examples,,vendor/x", []string{"skills/examples", "vendor/x"}},
		}
		for _, tc := range cases {
			if got := skills.ParseDirList(tc.raw); !slices.Equal(got, tc.want) {
				t.Errorf("ParseDirList(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		}
	})

	t.Run("merge", func(t *testing.T) {
		t.Parallel()
		first, second := t.TempDir(), t.TempDir()
		writeSkill(t, first, "alpha", "First.")
		writeSkill(t, second, "beta", "Second.")
		// A directory without SKILL.md is not a skill, in any of the dirs.
		if err := os.MkdirAll(filepath.Join(second, "notes"), 0o750); err != nil {
			t.Fatal(err)
		}

		located, err := skills.FindSkillDirs([]string{first, second})
		if err != nil {
			t.Fatalf("FindSkillDirs: %v", err)
		}
		want := []skills.SkillDir{
			{Name: "alpha", Path: filepath.Join(first, "alpha")},
			{Name: "beta", Path: filepath.Join(second, "beta")},
		}
		if !slices.Equal(located, want) {
			t.Fatalf("FindSkillDirs = %v, want %v", located, want)
		}

		c, err := skills.LoadCatalogDirs([]string{first, second})
		if err != nil {
			t.Fatalf("LoadCatalogDirs: %v", err)
		}
		names := make([]string, 0, 2)
		for _, s := range c.List() {
			names = append(names, s.Name)
		}
		if !slices.Equal(names, []string{"alpha", "beta"}) {
			t.Fatalf("List = %v, want [alpha beta]", names)
		}
		data, err := c.ReadFile("beta", "scripts/run.py")
		if err != nil || string(data) != "print('beta')\n" {
			t.Fatalf("ReadFile(beta) = %q, %v; want the second directory's file", data, err)
		}
		files, err := c.Files("alpha")
		if err != nil || !slices.Equal(files, []string{"scripts/run.py"}) {
			t.Fatalf("Files(alpha) = %v, %v", files, err)
		}
		// A resource still cannot reach the sibling skill across directories.
		if _, err := c.ReadFile("alpha", "../beta/SKILL.md"); !errors.Is(err, skills.ErrPathEscape) {
			t.Fatalf("ReadFile(alpha, ../beta) error = %v, want ErrPathEscape", err)
		}

		// The dir source fetches each skill from the directory that holds it.
		source := skills.NewDirSource(first, second)
		for _, dir := range want {
			hashed, err := skillhash.FromDir(os.DirFS(dir.Path))
			if err != nil {
				t.Fatal(err)
			}
			fsys, err := source.Fetch(context.Background(), testTenant, authn.SkillRef{Name: dir.Name, Hash: hashed.Hash})
			if err != nil {
				t.Fatalf("DirSource.Fetch(%s): %v", dir.Name, err)
			}
			if _, err := fs.Stat(fsys, "SKILL.md"); err != nil {
				t.Fatalf("fetched %s has no SKILL.md: %v", dir.Name, err)
			}
		}
	})

	t.Run("duplicate", func(t *testing.T) {
		t.Parallel()
		first, second := t.TempDir(), t.TempDir()
		writeSkill(t, first, "alpha", "First.")
		writeSkill(t, second, "alpha", "Second copy.")

		for name, load := range map[string]func([]string) error{
			"FindSkillDirs": func(dirs []string) error {
				_, err := skills.FindSkillDirs(dirs)
				return err
			},
			"LoadCatalogDirs": func(dirs []string) error {
				_, err := skills.LoadCatalogDirs(dirs)
				return err
			},
		} {
			err := load([]string{first, second})
			if err == nil {
				t.Fatalf("%s accepted a skill name in two directories", name)
			}
			for _, path := range []string{filepath.Join(first, "alpha"), filepath.Join(second, "alpha")} {
				if !strings.Contains(err.Error(), path) {
					t.Errorf("%s error %q does not name %s", name, err, path)
				}
			}
		}

		hashed, err := skillhash.FromDir(os.DirFS(filepath.Join(first, "alpha")))
		if err != nil {
			t.Fatal(err)
		}
		_, err = skills.NewDirSource(first, second).Fetch(context.Background(), testTenant, authn.SkillRef{Name: "alpha", Hash: hashed.Hash})
		if err == nil {
			t.Fatal("DirSource fetched a skill name present in two directories")
		}
	})

	t.Run("single dir unchanged", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeSkill(t, root, "alpha", "First.")
		writeSkill(t, root, "beta", "Second.")

		viaList, err := skills.LoadCatalogDirs(skills.ParseDirList(root))
		if err != nil {
			t.Fatalf("LoadCatalogDirs: %v", err)
		}
		direct, err := skills.LoadCatalog(os.DirFS(root))
		if err != nil {
			t.Fatalf("LoadCatalog: %v", err)
		}
		if !slices.Equal(viaList.List(), direct.List()) {
			t.Fatalf("one-dir list = %v, LoadCatalog = %v", viaList.List(), direct.List())
		}

		hashed, err := skillhash.FromDir(os.DirFS(filepath.Join(root, "beta")))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := skills.NewDirSource(root).Fetch(context.Background(), testTenant, authn.SkillRef{Name: "beta", Hash: hashed.Hash}); err != nil {
			t.Fatalf("single-root DirSource.Fetch: %v", err)
		}
	})

	t.Run("missing dir", func(t *testing.T) {
		t.Parallel()
		if _, err := skills.LoadCatalogDirs([]string{filepath.Join(t.TempDir(), "absent")}); err == nil {
			t.Fatal("LoadCatalogDirs accepted a directory that does not exist")
		}
	})
}
