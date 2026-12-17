package tools_test

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

func TestActivateSkill(t *testing.T) {
	t.Parallel()

	catalog := testCatalog(t)
	res := invoke(t, "activate_skill", `{"name":"data-analyst"}`, withSkills(catalog))
	if res.IsError {
		t.Fatalf("activate_skill: %s", res.Content)
	}
	for _, want := range []string{`<skill name="data-analyst">`, "Use duckdb.", "- scripts/p.py"} {
		if !strings.Contains(res.Content, want) {
			t.Errorf("Content does not contain %q:\n%s", want, res.Content)
		}
	}
	if !strings.HasSuffix(res.Content, "</skill>") {
		t.Errorf("Content does not end with </skill>:\n%s", res.Content)
	}

	unknown := invoke(t, "activate_skill", `{"name":"missing"}`, withSkills(catalog))
	if !unknown.IsError {
		t.Errorf("unknown skill result is not an error: %q", unknown.Content)
	}
}

func TestActivateSkillStagesFilesInSandbox(t *testing.T) {
	t.Parallel()

	sb := &fakeSandbox{}
	res := invoke(t, "activate_skill", `{"name":"data-analyst"}`, withSkills(testCatalog(t)), withSandbox(sb))
	if res.IsError {
		t.Fatalf("activate_skill: %s", res.Content)
	}
	if got := string(sb.writes[".skills/data-analyst/scripts/p.py"]); got == "" {
		t.Fatalf("skill file not staged; writes = %v", keys(sb.writes))
	}
	if !strings.Contains(res.Content, "/workspace/.skills/data-analyst/") {
		t.Errorf("result does not tell the model where the files are:\n%s", res.Content)
	}
}

func keys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestReadSkillFileEscape(t *testing.T) {
	t.Parallel()

	catalog := testCatalog(t)

	res := invoke(t, "read_skill_file", `{"name":"data-analyst","path":"../x"}`, withSkills(catalog))
	if !res.IsError {
		t.Fatal("escaping path result is not an error")
	}
	if want := "path not allowed"; res.Content != want {
		t.Errorf("Content = %q, want %q", res.Content, want)
	}

	ok := invoke(t, "read_skill_file", `{"name":"data-analyst","path":"scripts/p.py"}`, withSkills(catalog))
	if ok.IsError {
		t.Fatalf("reading a skill file: %s", ok.Content)
	}
	if want := "print(1)\n"; ok.Content != want {
		t.Errorf("Content = %q, want %q", ok.Content, want)
	}
}

func TestUpdatePlanPublishes(t *testing.T) {
	t.Parallel()

	pub := &fakePub{}
	res := invoke(t, "update_plan", `{"items":[{"title":"load","status":"done"},{"title":"chart","status":"in_progress"}]}`, withPub(pub))
	if res.IsError {
		t.Fatalf("update_plan: %s", res.Content)
	}
	if want := "plan updated"; res.Content != want {
		t.Errorf("Content = %q, want %q", res.Content, want)
	}
	if len(pub.events) != 1 {
		t.Fatalf("published %d events, want 1", len(pub.events))
	}
	e := pub.events[0]
	if e.Type != events.StateSnapshot {
		t.Errorf("event type = %q, want %q", e.Type, events.StateSnapshot)
	}
	if want := `{"plan":[{"title":"load","status":"done"},{"title":"chart","status":"in_progress"}]}`; string(e.Payload) != want {
		t.Errorf("payload = %s, want %s", e.Payload, want)
	}
	if e.TenantKey != tenancy.KeyFor("https://tests.example", "t1") || e.RunID != "r1" || e.StepID != "s1" {
		t.Errorf("event envelope = %+v, want tenant key %s, run r1, step s1", e, tenancy.KeyFor("https://tests.example", "t1"))
	}

	bad := invoke(t, "update_plan", `{"items":[{"title":"x","status":"later"}]}`, withPub(pub))
	if !bad.IsError {
		t.Errorf("invalid status result is not an error: %q", bad.Content)
	}
	if len(pub.events) != 1 {
		t.Errorf("invalid plan published an event; got %d events", len(pub.events))
	}
}

func TestUpdatePlanEmpty(t *testing.T) {
	t.Parallel()

	pub := &fakePub{}
	res := invoke(t, "update_plan", `{"items":[]}`, withPub(pub))
	if res.IsError {
		t.Fatalf("update_plan: %s", res.Content)
	}
	if len(pub.events) != 1 {
		t.Fatalf("published %d events, want 1", len(pub.events))
	}
	if want := `{"plan":[]}`; string(pub.events[0].Payload) != want {
		t.Errorf("payload = %s, want %s", pub.events[0].Payload, want)
	}
}

// fakePub records the events a tool publishes.
type fakePub struct{ events []events.Event }

func (p *fakePub) Publish(_ context.Context, e events.Event) error {
	p.events = append(p.events, e)
	return nil
}

func testCatalog(t *testing.T) *skills.Catalog {
	t.Helper()

	catalog, err := skills.LoadCatalog(fstest.MapFS{
		"data-analyst/SKILL.md": {
			Data: []byte("---\nname: data-analyst\ndescription: Analyse tabular files.\n---\nUse duckdb.\n"),
		},
		"data-analyst/scripts/p.py": {Data: []byte("print(1)\n")},
	})
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return catalog
}
