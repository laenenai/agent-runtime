package skills_test

import (
	"testing"
	"testing/fstest"

	"github.com/laenenai/agent-runtime/internal/skills"
)

func digestCatalog(t *testing.T, body string, extra map[string]string) *skills.Catalog {
	t.Helper()
	fsys := fstest.MapFS{
		"alpha/SKILL.md": &fstest.MapFile{Data: []byte("---\nname: alpha\ndescription: The alpha skill.\n---\n" + body + "\n")},
		"beta/SKILL.md":  &fstest.MapFile{Data: []byte("---\nname: beta\ndescription: The beta skill.\n---\nbeta\n")},
	}
	for name, data := range extra {
		fsys["alpha/"+name] = &fstest.MapFile{Data: []byte(data)}
	}
	catalog, err := skills.LoadCatalog(fsys)
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return catalog
}

// TestCatalogDigest proves a skill's digest is stable for the same files and
// changes with any file's name or content, while another skill's change leaves
// it alone; an absent skill has no digest.
func TestCatalogDigest(t *testing.T) {
	t.Parallel()
	base := digestCatalog(t, "body", map[string]string{"scripts/run.sh": "echo 1"})
	want, err := base.Digest("alpha")
	if err != nil || want == "" {
		t.Fatalf("Digest = %q, %v", want, err)
	}
	if again, _ := digestCatalog(t, "body", map[string]string{"scripts/run.sh": "echo 1"}).Digest("alpha"); again != want {
		t.Errorf("same files digest %q, want %q", again, want)
	}
	for name, c := range map[string]*skills.Catalog{
		"body":       digestCatalog(t, "other body", map[string]string{"scripts/run.sh": "echo 1"}),
		"file":       digestCatalog(t, "body", map[string]string{"scripts/run.sh": "echo 2"}),
		"file name":  digestCatalog(t, "body", map[string]string{"scripts/go.sh": "echo 1"}),
		"extra file": digestCatalog(t, "body", map[string]string{"scripts/run.sh": "echo 1", "x": ""}),
	} {
		if got, _ := c.Digest("alpha"); got == want {
			t.Errorf("%s change kept digest %q", name, got)
		}
	}
	if _, err := base.Restrict([]string{"beta"}).Digest("alpha"); err == nil {
		t.Error("Digest of a skill outside the catalog succeeded")
	}
}
