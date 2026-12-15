package agent

import (
	"testing"

	"github.com/laenenai/agent-runtime/internal/toolctx"
)

func TestDurableRunContext(t *testing.T) {
	w := &RunWorkflow{ModelWindows: map[string]int{"glm-4.6": 1000}}
	d := &durableRun{
		w:          w,
		tenant:     "t1",
		user:       "u1",
		threadID:   "th1",
		runID:      "r1",
		model:      "glm-4.6",
		label:      "confidential",
		tokensUsed: 42,
	}

	want := toolctx.Context{
		Tenant:        "t1",
		User:          "u1",
		Thread:        "th1",
		Run:           "r1",
		Model:         "glm-4.6",
		Label:         "confidential",
		ContextWindow: 1000,
		TokensUsed:    42,
	}
	if got := d.context(); got != want {
		t.Errorf("context = %+v, want %+v", got, want)
	}
}

func TestDurableRunContextDefaultsUnknownWindow(t *testing.T) {
	d := &durableRun{
		w:     &RunWorkflow{},
		model: "unknown-model",
	}
	if got, want := d.context().ContextWindow, DefaultContextWindow; got != want {
		t.Errorf("ContextWindow = %d, want %d", got, want)
	}
}

func TestDefaultLabel(t *testing.T) {
	if got, want := (&RunWorkflow{}).defaultLabel(), "internal"; got != want {
		t.Errorf("defaultLabel() = %q, want %q", got, want)
	}
	if got, want := (&RunWorkflow{DefaultLabel: "public"}).defaultLabel(), "public"; got != want {
		t.Errorf("defaultLabel() = %q, want %q", got, want)
	}
}
