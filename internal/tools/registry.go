package tools

import (
	"context"
	"encoding/json"
	"log/slog"
	"regexp"
	"sort"
	"sync/atomic"

	"github.com/laenenai/agent-runtime/internal/llm"
)

// Registry is a set of tools addressable by name. The set behind a Registry is
// immutable; Replace swaps in a whole new set atomically, so a Registry may be
// read by running handlers while a later discovery adds tools (the runtime
// rebuilds it once MCP tools become available). It is safe for concurrent use.
type Registry struct {
	tools atomic.Pointer[map[string]Tool]
}

// NewRegistry returns a Registry containing ts. A repeated name keeps the last
// tool registered; callers build the set from Builtins and SandboxTools, whose
// names do not collide.
func NewRegistry(ts ...Tool) *Registry {
	r := &Registry{}
	r.Replace(ts...)
	return r
}

// Replace makes ts the registry's whole tool set. A call that is already
// looking a tool up finishes against the set it began with; every lookup that
// starts afterwards sees ts.
//
// A tool whose name is not a valid function name for OpenAI-compatible
// endpoints is dropped and logged: one bad name makes the endpoint reject
// every request, so it must never reach the model.
func (r *Registry) Replace(ts ...Tool) {
	set := make(map[string]Tool, len(ts))
	for _, tool := range ts {
		name := tool.Spec().Name
		if !ValidToolName(name) {
			slog.Warn("tools: dropping tool with an invalid name", "name", name)
			continue
		}
		set[name] = tool
	}
	r.tools.Store(&set)
}

var toolNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// ValidToolName reports whether name is accepted as a function name by
// OpenAI-compatible endpoints (^[a-zA-Z0-9_-]{1,64}$).
func ValidToolName(name string) bool { return toolNamePattern.MatchString(name) }

// Specs returns every tool's spec, sorted by name so the prompt and its
// transcript are deterministic.
func (r *Registry) Specs() []llm.ToolSpec {
	set := r.lookupSet()
	specs := make([]llm.ToolSpec, 0, len(set))
	for _, tool := range set {
		specs = append(specs, tool.Spec())
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })
	return specs
}

// Lookup returns the named tool.
func (r *Registry) Lookup(name string) (Tool, bool) {
	tool, ok := r.lookupSet()[name]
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

// lookupSet is the set a single call reads. A zero-value Registry has none;
// NewRegistry installs a set before returning.
func (r *Registry) lookupSet() map[string]Tool {
	set := r.tools.Load()
	if set == nil {
		return nil
	}
	return *set
}
