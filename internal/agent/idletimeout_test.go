package agent

import (
	"testing"
	"testing/fstest"
	"time"

	"github.com/laenenai/agent-runtime/internal/skills"
)

// TestIdleTimeoutClamped pins the timeout precedence and the platform clamp:
// the request wins over a skill, a skill wins over the default, and nothing
// may go below a minute or above the configured maximum.
func TestIdleTimeoutClamped(t *testing.T) {
	t.Parallel()
	w := &RunWorkflow{IdleTimeoutMax: 2 * time.Hour}
	cases := []struct {
		name      string
		requested time.Duration
		skill     time.Duration
		want      time.Duration
	}{
		{name: "request above the maximum", requested: 10 * time.Hour, want: 2 * time.Hour},
		{name: "request below the minimum", requested: 5 * time.Second, want: time.Minute},
		{name: "skill used when the request is empty", skill: 45 * time.Minute, want: 45 * time.Minute},
		{name: "request wins over skill", requested: 10 * time.Minute, skill: 45 * time.Minute, want: 10 * time.Minute},
		{name: "platform default", want: 15 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := w.effectiveIdleTimeout(tc.requested, tc.skill); got != tc.want {
				t.Fatalf("effectiveIdleTimeout(%s, %s) = %s, want %s", tc.requested, tc.skill, got, tc.want)
			}
		})
	}
}

// TestSkillIdleTimeout reads the metadata key a skill may use to suggest a
// sandbox idle timeout.
func TestSkillIdleTimeout(t *testing.T) {
	t.Parallel()
	catalog, err := skills.LoadCatalog(fstest.MapFS{
		"slow-skill/SKILL.md": &fstest.MapFile{Data: []byte(`---
name: slow-skill
description: A skill that needs a long sandbox.
metadata:
  x-runtime.sandbox.idle-timeout: 45m
---
body
`)},
	})
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	d := &durableRun{w: &RunWorkflow{Skills: catalog, IdleTimeoutMax: 2 * time.Hour}, skills: catalog}
	got, ok := d.skillIdleTimeout("slow-skill")
	if !ok {
		t.Fatal("skillIdleTimeout did not find the metadata")
	}
	if got != 45*time.Minute {
		t.Fatalf("skillIdleTimeout = %s, want 45m", got)
	}
	if _, ok := d.skillIdleTimeout("missing"); ok {
		t.Error("skillIdleTimeout accepted a missing skill")
	}
}
