package agent

import (
	"encoding/json"
	"fmt"
	"testing"
	"testing/fstest"

	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// budgetRun drives the loop with a model that activates one skill and then
// never stops. Tool results go through the run's own recordTool, the path a
// journaled activate_skill result takes, so the step budget is raised exactly
// as in a run.
type budgetRun struct {
	*durableRun
	skill string
	steps int
}

func (b *budgetRun) Model(stepID string, _ llm.CompletionRequest) (llm.Completion, error) {
	b.steps++
	call := llm.ToolCall{ID: "c-" + stepID, Name: "update_plan", Arguments: json.RawMessage(`{}`)}
	if b.steps == 1 {
		call = llm.ToolCall{ID: "c-" + stepID, Name: "activate_skill", Arguments: json.RawMessage(fmt.Sprintf(`{"name":%q}`, b.skill))}
	}
	return llm.Completion{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{call}}}, nil
}

func (b *budgetRun) Tool(_ string, call llm.ToolCall) (tools.Result, error) {
	return b.recordTool(call, tools.Result{Content: "ok"})
}

func (b *budgetRun) Compact(string, ContextCompacted) error { return nil }

// TestSkillRaisesStepBudget proves a skill's x-runtime.max-steps raises the
// run's step limit from the step after its activation, never above the
// deployment's ceiling, and that an invalid value keeps the default.
func TestSkillRaisesStepBudget(t *testing.T) {
	t.Parallel()
	catalog, err := skills.LoadCatalog(fstest.MapFS{
		"long/SKILL.md":  &fstest.MapFile{Data: []byte("---\nname: long\ndescription: A long skill.\nmetadata:\n  x-runtime.max-steps: \"40\"\n---\nbody\n")},
		"plain/SKILL.md": &fstest.MapFile{Data: []byte("---\nname: plain\ndescription: No budget.\n---\nbody\n")},
		"words/SKILL.md": &fstest.MapFile{Data: []byte("---\nname: words\ndescription: Bad budget.\nmetadata:\n  x-runtime.max-steps: lots\n---\nbody\n")},
		"zero/SKILL.md":  &fstest.MapFile{Data: []byte("---\nname: zero\ndescription: Bad budget.\nmetadata:\n  x-runtime.max-steps: \"0\"\n---\nbody\n")},
		"less/SKILL.md":  &fstest.MapFile{Data: []byte("---\nname: less\ndescription: Smaller budget.\nmetadata:\n  x-runtime.max-steps: \"10\"\n---\nbody\n")},
	})
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	cases := []struct {
		name    string
		skill   string
		ceiling int
		want    int
	}{
		{name: "skill raises the budget", skill: "long", want: 40},
		{name: "ceiling caps the raise", skill: "long", ceiling: 30, want: 30},
		{name: "no declaration keeps the default", skill: "plain", want: DefaultMaxSteps},
		{name: "non-integer is ignored", skill: "words", want: DefaultMaxSteps},
		{name: "zero is ignored", skill: "zero", want: DefaultMaxSteps},
		{name: "a smaller value never lowers it", skill: "less", want: DefaultMaxSteps},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := &RunWorkflow{Skills: catalog, MaxStepsCeiling: tc.ceiling}
			d := &durableRun{w: w, skills: catalog, requested: true, maxSteps: DefaultMaxSteps}
			b := &budgetRun{durableRun: d, skill: tc.skill}
			out, err := Loop(b, LoopInput{MaxSteps: DefaultMaxSteps})
			if err != nil {
				t.Fatalf("Loop: %v", err)
			}
			if out.StopReason != "max_steps" || out.Steps != tc.want || b.steps != tc.want {
				t.Fatalf("stopped (%q) after %d steps (%d model calls), want max_steps after %d", out.StopReason, out.Steps, b.steps, tc.want)
			}
			if got := d.auditRecord("finished", d.startedAt).MaxSteps; got != tc.want {
				t.Errorf("audit max_steps = %d, want %d", got, tc.want)
			}
		})
	}
}
