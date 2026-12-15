package agent

import (
	"context"
	"testing"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tools"
)

type stubClient struct{}

func (stubClient) Stream(context.Context, llm.CompletionRequest, func(llm.Delta)) (llm.Completion, error) {
	return llm.Completion{}, nil
}

type stubPub struct{}

func (stubPub) Publish(context.Context, events.Event) error { return nil }

// validWorkflow is the minimum configuration validate accepts.
func validWorkflow() *RunWorkflow {
	return &RunWorkflow{
		LLM:      stubClient{},
		Model:    "m",
		Registry: tools.NewRegistry(),
		Pub:      stubPub{},
	}
}

func validInput(runID string) RunInput {
	return RunInput{Tenant: "t1", SessionID: "s1", RunID: runID}
}

// TestRunWorkflowValidate checks every value from outside the process that
// becomes a Restate key or a sandbox session ID.
func TestRunWorkflowValidate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		runID string
		in    RunInput
		want  bool
	}{
		{name: "valid", runID: "r1", in: validInput("r1"), want: true},
		{name: "empty run id", runID: "", in: validInput(""), want: false},
		{name: "run id with a dot", runID: "r.1", in: validInput("r.1"), want: false},
		{name: "mismatched run id", runID: "r1", in: validInput("r2"), want: false},
		{name: "tenant path", runID: "r1", in: RunInput{Tenant: "../x", SessionID: "s1"}, want: false},
		{name: "tenant with a slash", runID: "r1", in: RunInput{Tenant: "a/b", SessionID: "s1"}, want: false},
		{name: "empty session", runID: "r1", in: RunInput{Tenant: "t1"}, want: false},
		{name: "session with a wildcard", runID: "r1", in: RunInput{Tenant: "t1", SessionID: "*"}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validWorkflow().validate(tt.runID, tt.in)
			if got := err == nil; got != tt.want {
				t.Fatalf("validate error = %v, want valid=%v", err, tt.want)
			}
		})
	}
}

func TestRunWorkflowValidateConfig(t *testing.T) {
	t.Parallel()
	if err := (&RunWorkflow{}).validate("r1", validInput("r1")); err == nil {
		t.Fatal("validate accepted a workflow with no client, registry or publisher")
	}
	w := validWorkflow()
	w.Model = ""
	if err := w.validate("r1", validInput("r1")); err == nil {
		t.Fatal("validate accepted an empty model")
	}
}

// TestParseSessionKey checks the "<tenant>/<session>" key that becomes a
// workspace bucket and a sandbox session ID.
func TestParseSessionKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		key   string
		ok    bool
		parts [2]string
	}{
		{key: "t1/s1", ok: true, parts: [2]string{"t1", "s1"}},
		{key: "t1", ok: false},
		{key: "t1/", ok: false},
		{key: "/s1", ok: false},
		{key: "t1/s1/extra", ok: false},
		{key: "../s1", ok: false},
		{key: "t1/../s1", ok: false},
		{key: "t1/s.1", ok: false},
	}
	for _, tt := range tests {
		tenant, sessionID, err := parseSessionKey(tt.key)
		if got := err == nil; got != tt.ok {
			t.Errorf("parseSessionKey(%q) error = %v, want ok=%v", tt.key, err, tt.ok)
			continue
		}
		if tt.ok && (tenant != tt.parts[0] || sessionID != tt.parts[1]) {
			t.Errorf("parseSessionKey(%q) = %q, %q, want %q, %q", tt.key, tenant, sessionID, tt.parts[0], tt.parts[1])
		}
	}
}
