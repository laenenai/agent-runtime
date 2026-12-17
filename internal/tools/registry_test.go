package tools_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/tools"
)

func TestRegistryUnknownAndBadArgs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	env := testEnv()
	r := tools.NewRegistry(tools.Builtins()...)

	res, err := r.Invoke(ctx, env, llm.ToolCall{ID: "c1", Name: "nope", Arguments: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatalf("Invoke(unknown): %v", err)
	}
	if !res.IsError {
		t.Error("unknown tool result is not an error")
	}
	if want := "unknown tool: nope"; res.Content != want {
		t.Errorf("Content = %q, want %q", res.Content, want)
	}

	res, err = r.Invoke(ctx, env, llm.ToolCall{ID: "c2", Name: "activate_skill", Arguments: json.RawMessage(`{"name":`)})
	if err != nil {
		t.Fatalf("Invoke(malformed arguments): %v", err)
	}
	if !res.IsError {
		t.Error("malformed arguments result is not an error")
	}
	if !strings.HasPrefix(res.Content, "invalid arguments") {
		t.Errorf("Content = %q, want prefix %q", res.Content, "invalid arguments")
	}

	// A structurally valid object of the wrong shape is also the model's
	// mistake, not an infrastructure failure.
	res, err = r.Invoke(ctx, env, llm.ToolCall{ID: "c3", Name: "activate_skill", Arguments: json.RawMessage(`{"name":5}`)})
	if err != nil {
		t.Fatalf("Invoke(wrong argument type): %v", err)
	}
	if !res.IsError {
		t.Error("wrong argument type result is not an error")
	}
	if !strings.HasPrefix(res.Content, "invalid arguments") {
		t.Errorf("Content = %q, want prefix %q", res.Content, "invalid arguments")
	}
}

func TestRegistryLookup(t *testing.T) {
	t.Parallel()

	r := tools.NewRegistry(tools.Builtins()...)
	if _, ok := r.Lookup("update_plan"); !ok {
		t.Error("Lookup(update_plan) not found")
	}
	if _, ok := r.Lookup("missing"); ok {
		t.Error("Lookup(missing) found")
	}
}

// TestRegistryReplace covers the runtime's MCP path: the registry is built
// before the agent can run, then replaced once discovery finishes, and the
// handlers read it throughout.
func TestRegistryReplace(t *testing.T) {
	t.Parallel()

	r := tools.NewRegistry(tools.Builtins()...)
	r.Replace(tools.SandboxTools()...)

	if _, ok := r.Lookup("bash"); !ok {
		t.Error("Lookup(bash) not found after Replace")
	}
	if _, ok := r.Lookup("update_plan"); ok {
		t.Error("Lookup(update_plan) survived a Replace that did not include it")
	}
	if got, want := len(r.Specs()), len(tools.SandboxTools()); got != want {
		t.Errorf("Specs() returned %d tools after Replace, want %d", got, want)
	}

	// Readers must not race a replacement; run under -race.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = r.Specs()
				_, _ = r.Lookup("bash")
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 50; j++ {
			r.Replace(tools.Builtins()...)
			r.Replace(tools.SandboxTools()...)
		}
	}()
	wg.Wait()

	if _, ok := r.Lookup("bash"); !ok {
		t.Error("Lookup(bash) not found after concurrent replacements")
	}
}

func TestKinds(t *testing.T) {
	t.Parallel()

	for _, tool := range tools.Builtins() {
		// activate_skill copies the skill's files into the sandbox, so it
		// makes durable sandbox calls and must not run inside restate.Run.
		want := tools.KindLocal
		if tool.Spec().Name == "activate_skill" {
			want = tools.KindSandbox
		}
		if got := tool.Kind(); got != want {
			t.Errorf("Builtins(): %s kind = %q, want %q", tool.Spec().Name, got, want)
		}
	}
	for _, tool := range tools.SandboxTools() {
		if got := tool.Kind(); got != tools.KindSandbox {
			t.Errorf("SandboxTools(): %s kind = %q, want %q", tool.Spec().Name, got, tools.KindSandbox)
		}
	}

	all := append(tools.Builtins(), tools.SandboxTools()...)
	r := tools.NewRegistry(all...)
	specs := r.Specs()
	if len(specs) != len(all) {
		t.Fatalf("Specs() returned %d specs, want %d", len(specs), len(all))
	}
	names := make([]string, len(specs))
	for i, spec := range specs {
		names[i] = spec.Name
		if spec.Description == "" {
			t.Errorf("%s: empty description", spec.Name)
		}
		if !json.Valid(spec.Parameters) {
			t.Errorf("%s: Parameters is not valid JSON: %s", spec.Name, spec.Parameters)
			continue
		}
		var schema struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(spec.Parameters, &schema); err != nil {
			t.Errorf("%s: unmarshal Parameters: %v", spec.Name, err)
			continue
		}
		if schema.Type != "object" {
			t.Errorf("%s: Parameters type = %q, want object", spec.Name, schema.Type)
		}
	}
	if !slices.IsSorted(names) {
		t.Errorf("Specs() not sorted by name: %v", names)
	}

	want := []string{
		"activate_skill", "bash", "export_artifact", "list_files", "python",
		"read_file", "read_skill_file", "update_plan", "write_file",
	}
	if !slices.Equal(names, want) {
		t.Errorf("Specs() names = %v, want %v", names, want)
	}
}

// envOption customises the Env a test invokes a tool with.
type envOption func(*tools.Env)

func withPub(p events.Publisher) envOption {
	return func(env *tools.Env) { env.Events = p }
}

func withSandbox(s tools.Sandbox) envOption {
	return func(env *tools.Env) { env.Sandbox = s }
}

func withSkills(c *skills.Catalog) envOption {
	return func(env *tools.Env) { env.Skills = c }
}

func testEnv(opts ...envOption) tools.Env {
	env := tools.Env{
		Tenant:    "t1",
		TenantKey: tenancy.KeyFor("https://tests.example", "t1"),
		RunID:     "r1",
		StepID:    "s1",
	}
	for _, opt := range opts {
		opt(&env)
	}
	return env
}

// invoke runs one tool from the full registry and fails the test on an
// infrastructure error, which every tool contract test treats as unexpected.
func invoke(t *testing.T, name, args string, opts ...envOption) tools.Result {
	t.Helper()

	r := tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...)
	res, err := r.Invoke(context.Background(), testEnv(opts...), llm.ToolCall{
		ID:        "call-1",
		Name:      name,
		Arguments: json.RawMessage(args),
	})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

// OpenAI-compatible endpoints (vLLM behind LiteLLM) reject the whole request
// if any tool name falls outside ^[a-zA-Z0-9_-]{1,64}$. The registry must
// never offer such a name to the model.
func TestValidToolName(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"python", "mcp_notes_create", "fx-convert", strings.Repeat("a", 64)} {
		if !tools.ValidToolName(ok) {
			t.Errorf("want valid: %q", ok)
		}
	}
	for _, bad := range []string{"", "mcp.notes.create", "a b", "naïve", strings.Repeat("a", 65)} {
		if tools.ValidToolName(bad) {
			t.Errorf("want invalid: %q", bad)
		}
	}
}

func TestRegistryDropsInvalidNames(t *testing.T) {
	t.Parallel()
	r := tools.NewRegistry(append(tools.Builtins(), namedTool("bad.name"))...)
	for _, s := range r.Specs() {
		if !tools.ValidToolName(s.Name) {
			t.Errorf("registry offers invalid tool name %q", s.Name)
		}
	}
	if _, ok := r.Lookup("bad.name"); ok {
		t.Error("invalid tool is still registered")
	}
}

func TestBuiltinAndSandboxToolNamesAreValid(t *testing.T) {
	t.Parallel()
	for _, tool := range append(tools.Builtins(), tools.SandboxTools()...) {
		if !tools.ValidToolName(tool.Spec().Name) {
			t.Errorf("invalid built-in tool name %q", tool.Spec().Name)
		}
	}
}

type stubTool struct{ name string }

func namedTool(name string) tools.Tool { return stubTool{name: name} }

func (s stubTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: s.name, Description: "stub", Parameters: json.RawMessage(`{"type":"object"}`)}
}
func (stubTool) Kind() tools.Kind { return tools.KindLocal }
func (stubTool) Approval() bool   { return false }
func (stubTool) Invoke(context.Context, tools.Env, json.RawMessage) (tools.Result, error) {
	return tools.Result{}, nil
}
