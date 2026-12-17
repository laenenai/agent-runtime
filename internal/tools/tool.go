// Package tools is the runtime's tool layer: the tools an LLM may call, the
// registry that routes a call by name, and the mapping from a tool's outcome
// to what the model sees next.
//
// A tool call is untrusted input. The model chose the name and produced the
// arguments, so a name that is not registered and arguments that are not the
// tool's schema are the model's mistake and travel back to it as an error
// result, not as a Go error: the run continues and the model can correct
// itself. A Go error means something outside the model failed — the sandbox is
// unreachable, the event stream refused a publish — and the agent loop may
// retry the step rather than hand a transport failure to the model as if it
// were advice.
//
// Invariant: no tool puts file contents, user messages or a secret in an
// error, and every failure the model is told about is bounded, because the
// result becomes part of the next prompt.
package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/toolctx"
)

// Kind says where a tool runs. It is how the agent loop tells a tool that
// needs a live sandbox from one that only reads the loaded skill catalog.
type Kind string

// The kinds of tool. KindLocal and KindSandbox run in this repository;
// KindMCP is a tool on an MCP server reached through the agentgateway, and its
// call is journaled as one durable step.
const (
	KindLocal   Kind = "local"
	KindSandbox Kind = "sandbox"
	KindMCP     Kind = "mcp"
)

// Result is the model-visible outcome of one tool call. IsError marks a
// result the model should treat as a failed attempt rather than data.
type Result struct {
	Content string
	IsError bool
}

// Sandbox is the tool-facing view of a sandbox session. The bridge implements
// it; tools only describe what to run and how to present the answer.
type Sandbox interface {
	// Exec runs code in the session and returns the capped output streams.
	Exec(ctx context.Context, lang, code string, timeoutSec int) (proto.Result, error)
	// WriteFile writes data to path below the session's workspace root.
	WriteFile(ctx context.Context, path string, data []byte) error
	// ReadFile reads path below the session's workspace root.
	ReadFile(ctx context.Context, path string) ([]byte, error)
	// List returns the entries below path, relative to the workspace root.
	List(ctx context.Context, path string) ([]proto.FileInfo, error)
	// Export copies path to the tenant's workspace store and returns its key.
	Export(ctx context.Context, path string) (string, error)
}

// SandboxRefusal reports that a sandbox operation was refused for a reason
// the model caused — a path outside the workspace, a file that is too large, a
// file that does not exist. A Sandbox implementation returns *SandboxRefusal
// for anything the model caused, because Msg is safe to show the model; any
// other error is an infrastructure failure, and the agent loop must abort or
// retry the step rather than hand a transport fault to the model as advice.
type SandboxRefusal struct {
	Msg string
}

// Error implements error.
func (e *SandboxRefusal) Error() string { return e.Msg }

// Env is everything a tool may use during one call. It carries identifiers
// rather than a session: a tool cannot widen the tenant or run it publishes
// under, because it cannot construct a different Env.
type Env struct {
	// Tenant is the raw tenant id, kept for tool and MCP token claims only. It
	// never becomes an event address; TenantKey is the address.
	Tenant    string
	TenantKey tenancy.Key
	RunID     string
	StepID    string
	Skills    *skills.Catalog
	Sandbox   Sandbox
	Events    events.Publisher
	// Context is the run's trusted context. An internal tool may forward it to
	// its server; a web tool must not, because the destination is outside the
	// platform.
	Context toolctx.Context
	// MCP is the run's authority to call MCP tools. The tool router mints a
	// narrower tool token from it per call; nil or a nil signer refuses every
	// MCP call (fail closed).
	MCP *MCPAuth
}

// ApprovalLevel says how much human acknowledgement a tool call needs. A
// read-only tool needs none, a write a single yes, and a destructive action a
// second, typed confirmation of the phrase the runtime generated.
type ApprovalLevel string

const (
	// ApprovalNone is a tool that only reads.
	ApprovalNone ApprovalLevel = "none"
	// ApprovalSingle is a write: a person answers yes or no.
	ApprovalSingle ApprovalLevel = "single"
	// ApprovalDouble is a destructive action: after yes, the person must type
	// the phrase the runtime computed for this exact call.
	ApprovalDouble ApprovalLevel = "double"
)

// Valid reports whether l is one of the three levels.
func (l ApprovalLevel) Valid() bool {
	return l == ApprovalNone || l == ApprovalSingle || l == ApprovalDouble
}

// ApprovalPolicy is implemented by a tool that knows more than whether a call
// needs approval: how strong the acknowledgement must be and which argument
// names the object the call changes. A tool that does not implement it is
// single when Approval is true and none otherwise.
type ApprovalPolicy interface {
	Level() ApprovalLevel
	TargetArg() string
}

// LevelOf returns a tool's approval level. It is the one place the runtime
// decides between a yes and a typed phrase. A tool that implements the policy
// but names an unknown level fails closed as double; a tool that does not
// implement it is single when Approval is true and none otherwise.
func LevelOf(t Tool) ApprovalLevel {
	if policy, ok := t.(ApprovalPolicy); ok {
		if level := policy.Level(); level.Valid() {
			return level
		}
		return ApprovalDouble // an unknown level fails closed
	}
	if t.Approval() {
		return ApprovalSingle
	}
	return ApprovalNone
}

// TargetArgOf returns the argument that names a tool's target, or "" when the
// tool does not declare one.
func TargetArgOf(t Tool) string {
	if policy, ok := t.(ApprovalPolicy); ok {
		return policy.TargetArg()
	}
	return ""
}

// Tool is one callable tool. Spec is the model-facing description, Kind says
// whether it needs a sandbox, Approval says whether a call must be confirmed by
// a person before it runs, and Invoke runs it with raw, untrusted arguments.
type Tool interface {
	Spec() llm.ToolSpec
	Kind() Kind
	// Approval reports whether a call must be confirmed by the user before it
	// runs. It is true for a tool that changes something in a system the user
	// cares about; a read-only tool answers false.
	Approval() bool
	Invoke(ctx context.Context, env Env, args json.RawMessage) (Result, error)
}

// invalidArguments is the result for arguments that do not satisfy a tool's
// schema. It reports the decode error, which names the field and expected type
// but never quotes the model's argument text: arguments can contain user data,
// and the result is copied into the next prompt.
func invalidArguments(err error) Result {
	return Result{IsError: true, Content: fmt.Sprintf("invalid arguments: %v", err)}
}

// decode unmarshals args into v, returning the model-visible result and false
// when the arguments do not fit. Unknown fields are refused: a model that
// sends {"command": ...} where the tool takes "code" must hear so, not have
// an empty call succeed silently. The error names the fields the tool takes.
func decode(args json.RawMessage, v any) (Result, bool) {
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		msg := strings.TrimPrefix(err.Error(), "json: ")
		if fields := jsonFields(v); len(fields) > 0 {
			msg += "; this tool takes: " + strings.Join(fields, ", ")
		}
		return invalidArguments(errors.New(msg)), false
	}
	return Result{}, true
}

// jsonFields lists the JSON names of v's struct fields, quoted, in order.
func jsonFields(v any) []string {
	t := reflect.TypeOf(v)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct {
		return nil
	}
	var names []string
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names = append(names, strconv.Quote(name))
		}
	}
	return names
}

// funcTool adapts one spec and invoke function to the Tool interface. Every
// built-in and sandbox tool is one of these; a named type per tool would add
// nine empty structs and no behaviour.
type funcTool struct {
	spec   llm.ToolSpec
	kind   Kind
	invoke func(ctx context.Context, env Env, args json.RawMessage) (Result, error)
}

func (t funcTool) Spec() llm.ToolSpec { return t.spec }

func (t funcTool) Kind() Kind { return t.kind }

// Approval implements Tool. Every built-in and sandbox tool is either
// read-only or runs inside the sandbox, where the workspace is the user's own;
// only an MCP tool can change a system outside the runtime, so only it asks.
func (t funcTool) Approval() bool { return false }

func (t funcTool) Invoke(ctx context.Context, env Env, args json.RawMessage) (Result, error) {
	return t.invoke(ctx, env, args)
}

// newTool builds a tool from its JSON Schema parameters.
func newTool(name, description, parameters string, kind Kind, invoke func(context.Context, Env, json.RawMessage) (Result, error)) Tool {
	return funcTool{
		spec: llm.ToolSpec{
			Name:        name,
			Description: description,
			Parameters:  json.RawMessage(parameters),
		},
		kind:   kind,
		invoke: invoke,
	}
}
