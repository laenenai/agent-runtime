package tools

import (
	"context"
	"encoding/json"
	"sort"

	"github.com/laenenai/agent-runtime/internal/llm"
)

// Registry is an immutable set of tools addressable by name. It is safe for
// concurrent use.
type Registry struct {
	tools map[string]Tool
}

// NewRegistry returns a Registry containing ts. A repeated name keeps the last
// tool registered; callers build the set from Builtins and SandboxTools, whose
// names do not collide.
func NewRegistry(ts ...Tool) *Registry {
	r := &Registry{tools: make(map[string]Tool, len(ts))}
	for _, tool := range ts {
		r.tools[tool.Spec().Name] = tool
	}
	return r
}

// Specs returns every tool's spec, sorted by name so the prompt and its
// transcript are deterministic.
func (r *Registry) Specs() []llm.ToolSpec {
	specs := make([]llm.ToolSpec, 0, len(r.tools))
	for _, tool := range r.tools {
		specs = append(specs, tool.Spec())
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })
	return specs
}

// Lookup returns the named tool.
func (r *Registry) Lookup(name string) (Tool, bool) {
	tool, ok := r.tools[name]
	return tool, ok
}

// Invoke routes call to its tool. An unknown name and arguments that are not
// JSON are returned as error results, never as Go errors: they come from the
// model, and the run should continue with the model's next message. A Go error
// is only an infrastructure failure reported by the tool itself.
func (r *Registry) Invoke(ctx context.Context, env Env, call llm.ToolCall) (Result, error) {
	tool, ok := r.Lookup(call.Name)
	if !ok {
		return Result{IsError: true, Content: "unknown tool: " + call.Name}, nil
	}
	if !json.Valid(call.Arguments) {
		return Result{IsError: true, Content: "invalid arguments: malformed JSON object"}, nil
	}
	return tool.Invoke(ctx, env, call.Arguments)
}
