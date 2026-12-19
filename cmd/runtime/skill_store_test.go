package main

import (
	"testing"

	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestWithSkillStore (R3 Task 15): the shared skill store wraps the source
// only when a key manager is configured; without one the source is used
// alone, exactly as before.
func TestWithSkillStore(t *testing.T) {
	cache, err := skills.NewCache(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	src := skills.NewSignedURLSource(skills.SourceConfig{Cache: cache})
	_, js := testenv.NATS(t)

	if got := withSkillStore(src, cache, js, nil); got != skills.Source(src) {
		t.Errorf("without keys = %T, want the source unchanged", got)
	}
	if _, ok := withSkillStore(src, cache, js, testenv.Keys(t)).(*skills.StoredSource); !ok {
		t.Error("with keys: the source is not behind the shared store")
	}
}
