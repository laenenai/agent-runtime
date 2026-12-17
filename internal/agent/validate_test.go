package agent

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tenancy"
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
	return RunInput{
		Tenant:    "t1",
		TenantKey: tenancy.KeyFor("https://tests.example", "t1"),
		ThreadID:  "s1",
		RunID:     runID,
	}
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
		{name: "tenant path", runID: "r1", in: RunInput{Tenant: "../x", ThreadID: "s1"}, want: false},
		{name: "tenant with a slash", runID: "r1", in: RunInput{Tenant: "a/b", ThreadID: "s1"}, want: false},
		{name: "empty thread", runID: "r1", in: RunInput{Tenant: "t1"}, want: false},
		{name: "thread with a wildcard", runID: "r1", in: RunInput{Tenant: "t1", ThreadID: "*"}, want: false},
		{name: "valid user", runID: "r1", in: RunInput{Tenant: "t1", TenantKey: tenancy.KeyFor("https://tests.example", "t1"), User: "u1", ThreadID: "s1"}, want: true},
		{name: "user with a slash", runID: "r1", in: RunInput{Tenant: "t1", User: "a/b", ThreadID: "s1"}, want: false},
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

// TestRunWorkflowValidateModel proves a run may only use a model on the
// workflow's allowlist, and that an empty choice means the default.
func TestRunWorkflowValidateModel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		models []string
		in     string
		want   string
	}{
		{name: "default", models: []string{"m", "glm"}, want: ""},
		{name: "allowlisted", models: []string{"m", "glm"}, in: "glm", want: ""},
		{name: "unknown", models: []string{"m", "glm"}, in: "gpt-9", want: "model not allowed: gpt-9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := validWorkflow()
			w.Models = tt.models
			in := validInput("r1")
			in.Model = tt.in
			err := w.validate("r1", in)
			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("validate error = %v, want nil", err)
			case tt.want != "" && err == nil:
				t.Fatalf("validate accepted model %q, want %q", tt.in, tt.want)
			case tt.want != "" && !strings.Contains(err.Error(), tt.want):
				t.Fatalf("validate error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

// TestParseModels checks the environment allowlist: MODELS in order, MODEL as
// the single-entry fallback, blanks and repeats dropped.
func TestParseModels(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		models, mod string
		want        []string
	}{
		{name: "models list", models: "test-model, glm", want: []string{"test-model", "glm"}},
		{name: "model only", mod: "glm", want: []string{"glm"}},
		{name: "models wins", models: "test-model,glm", mod: "other", want: []string{"test-model", "glm"}},
		{name: "blanks and repeats", models: "a, ,a,b,", want: []string{"a", "b"}},
		{name: "empty", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := ParseModels(tt.models, tt.mod)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("ParseModels(%q, %q) = %v, want %v", tt.models, tt.mod, got, tt.want)
			}
		})
	}
}

// TestParseThreadKey checks the "<tenant key>/<thread>" key that is read back
// from Restate and becomes a sandbox ID.
func TestParseThreadKey(t *testing.T) {
	t.Parallel()
	validKey := tenancy.KeyFor("https://tests.example", "t1")
	tests := []struct {
		key      string
		ok       bool
		tenant   tenancy.Key
		threadID string
	}{
		{key: ThreadKey(validKey, "s1"), ok: true, tenant: validKey, threadID: "s1"},
		{key: "t1/s1", ok: false},
		{key: "t1", ok: false},
		{key: validKey.String() + "/", ok: false},
		{key: "/s1", ok: false},
		{key: ThreadKey(validKey, "s1") + "/extra", ok: false},
		{key: "../s1", ok: false},
		{key: "t1/../s1", ok: false},
		{key: validKey.String() + "/s.1", ok: false},
	}
	for _, tt := range tests {
		tenant, threadID, err := parseThreadKey(tt.key)
		if got := err == nil; got != tt.ok {
			t.Errorf("parseThreadKey(%q) error = %v, want ok=%v", tt.key, err, tt.ok)
			continue
		}
		if tt.ok && (tenant != tt.tenant || threadID != tt.threadID) {
			t.Errorf("parseThreadKey(%q) = %q, %q, want %q, %q", tt.key, tenant, threadID, tt.tenant, tt.threadID)
		}
	}
}
