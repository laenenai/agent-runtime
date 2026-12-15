package skills_test

import (
	"os"
	"slices"
	"testing"

	"github.com/laenenai/agent-runtime/internal/skills"
)

// The example skills ship with the repo; they must stay valid agentskills.io
// skills that the runtime loads.
func TestExampleSkillsLoad(t *testing.T) {
	t.Parallel()
	c, err := skills.LoadCatalog(os.DirFS("../../skills/examples"))
	if err != nil {
		t.Fatal(err)
	}
	s, ok := c.Get("data-analyst")
	if !ok {
		t.Fatal("data-analyst not loaded")
	}
	if !slices.Contains(s.AllowedTools, "python") {
		t.Errorf("AllowedTools = %v, want python", s.AllowedTools)
	}
	files, err := c.Files("data-analyst")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(files, "scripts/profile.py") {
		t.Errorf("Files = %v, want scripts/profile.py", files)
	}
}
