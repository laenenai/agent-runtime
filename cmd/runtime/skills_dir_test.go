package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

func writeRuntimeSkill(t *testing.T, dir, name string) string {
	t.Helper()
	skillDir := filepath.Join(dir, name)
	if err := os.MkdirAll(skillDir, 0o750); err != nil {
		t.Fatal(err)
	}
	document := "---\nname: " + name + "\ndescription: Demonstrate.\n---\nDo it.\n"
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	return skillDir
}

// TestRuntimeSkillsDirList proves SKILLS_DIR takes a comma-separated list for
// both the catalog and SKILL_SOURCE=dir, and that a skill name in two of the
// directories stops the start.
func TestRuntimeSkillsDirList(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	writeRuntimeSkill(t, first, "alpha")
	betaDir := writeRuntimeSkill(t, second, "beta")
	list := first + "," + second

	catalog, err := loadSkillCatalog(list)
	if err != nil {
		t.Fatalf("loadSkillCatalog: %v", err)
	}
	for _, name := range []string{"alpha", "beta"} {
		if _, ok := catalog.Get(name); !ok {
			t.Errorf("catalog from %q lacks %s", list, name)
		}
	}

	t.Setenv("SKILL_SOURCE", "dir")
	t.Setenv("SKILLS_DIR", list)
	source, err := newSkillSource(func(b []byte) ([]byte, error) { return b, nil }, nil, nil)
	if err != nil {
		t.Fatalf("newSkillSource: %v", err)
	}
	hashed, err := skillhash.FromDir(os.DirFS(betaDir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Fetch(context.Background(), tenancy.KeyFor("https://issuer.test", "t1"), authn.SkillRef{Name: "beta", Hash: hashed.Hash}); err != nil {
		t.Fatalf("dir source did not fetch beta from the second directory: %v", err)
	}

	duplicateDir := writeRuntimeSkill(t, t.TempDir(), "alpha")
	_, err = loadSkillCatalog(list + "," + filepath.Dir(duplicateDir))
	if err == nil || !strings.Contains(err.Error(), duplicateDir) || !strings.Contains(err.Error(), filepath.Join(first, "alpha")) {
		t.Fatalf("duplicate skill error = %v, want both paths", err)
	}

	if catalog, err := loadSkillCatalog(""); err != nil || catalog != nil {
		t.Fatalf("loadSkillCatalog(\"\") = %v, %v; want no catalog", catalog, err)
	}
}
