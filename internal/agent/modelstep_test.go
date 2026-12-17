package agent_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// fakePub records published events.
type fakePub struct {
	mu     sync.Mutex
	events []events.Event
}

func (p *fakePub) Publish(_ context.Context, e events.Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, e)
	return nil
}

func (p *fakePub) recorded() []events.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]events.Event, len(p.events))
	copy(out, p.events)
	return out
}

// fakeLLM streams the given text deltas.
type fakeLLM []string

func (f fakeLLM) Stream(_ context.Context, _ llm.CompletionRequest, onDelta func(llm.Delta)) (llm.Completion, error) {
	var text strings.Builder
	for _, delta := range f {
		onDelta(llm.Delta{Text: delta})
		text.WriteString(delta)
	}
	return llm.Completion{
		Message:      llm.Message{Role: "assistant", Content: text.String()},
		FinishReason: "stop",
	}, nil
}

func TestStreamModelStepAttempts(t *testing.T) {
	t.Parallel()
	pub := &fakePub{}
	c := fakeLLM{"a", "b"}
	m := agent.StepMeta{TenantKey: tenancy.KeyFor("https://tests.example", "t1"), RunID: "r1", StepID: "m1"}
	req := llm.CompletionRequest{Model: "m", Messages: []llm.Message{{Role: "user", Content: "hi"}}}

	if _, err := agent.StreamModelStep(context.Background(), c, pub, m, req); err != nil {
		t.Fatalf("first StreamModelStep: %v", err)
	}
	if _, err := agent.StreamModelStep(context.Background(), c, pub, m, req); err != nil {
		t.Fatalf("second StreamModelStep: %v", err)
	}

	got := pub.recorded()
	if len(got) != 12 {
		t.Fatalf("events = %d, want 12: %+v", len(got), got)
	}
	wantTypes := []events.Type{
		events.StepStarted,
		events.TextMessageStart,
		events.TextMessageContent,
		events.TextMessageContent,
		events.TextMessageEnd,
		events.StepFinished,
	}
	for i, want := range wantTypes {
		if got[i].Type != want {
			t.Errorf("event %d type = %q, want %q", i, got[i].Type, want)
		}
		if got[i+6].Type != want {
			t.Errorf("event %d type = %q, want %q", i+6, got[i+6].Type, want)
		}
	}
	if got[0].Attempt == "" {
		t.Error("first attempt ID is empty")
	}
	if got[6].Attempt == "" {
		t.Error("second attempt ID is empty")
	}
	if got[0].Attempt == got[6].Attempt {
		t.Errorf("retry reused attempt ID %q; a retried step must be distinguishable", got[0].Attempt)
	}
	for i, e := range got {
		if e.StepID != "m1" {
			t.Errorf("event %d StepID = %q, want m1", i, e.StepID)
		}
		if e.RunID != "r1" || e.TenantKey != tenancy.KeyFor("https://tests.example", "t1") {
			t.Errorf("event %d envelope = tenant key %q run %q, want %s/r1", i, e.TenantKey, e.RunID, tenancy.KeyFor("https://tests.example", "t1"))
		}
		if want := got[0].Attempt; i < 6 && e.Attempt != want {
			t.Errorf("event %d Attempt = %q, want %q", i, e.Attempt, want)
		}
		if want := got[6].Attempt; i >= 6 && e.Attempt != want {
			t.Errorf("event %d Attempt = %q, want %q", i, e.Attempt, want)
		}
	}

	var payload struct {
		Delta string `json:"delta"`
	}
	if err := json.Unmarshal(got[2].Payload, &payload); err != nil {
		t.Fatalf("TEXT_MESSAGE_CONTENT payload: %v", err)
	}
	if payload.Delta != "a" {
		t.Errorf("TEXT_MESSAGE_CONTENT delta = %q, want a", payload.Delta)
	}
}
