package agent

import (
	"errors"
	"fmt"
	"strings"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// DefaultSandboxImage is the image a run uses when the workflow names none.
const DefaultSandboxImage = "base"

// modelMaxAttempts bounds how many times one model step may be attempted
// before it fails the run. It is a variable so a test can lower it.
var modelMaxAttempts uint = 6

// RunInput is the workflow's input: who the run is for, the transcript so far,
// and any files already staged in the tenant's workspace.
type RunInput struct {
	Tenant    string            `json:"tenant"`
	SessionID string            `json:"session_id"`
	RunID     string            `json:"run_id"`
	History   []llm.Message     `json:"history,omitempty"`
	Files     []proto.StageFile `json:"files,omitempty"`
}

// RunOutput is what the Session object appends to its history when the run
// finishes.
type RunOutput struct {
	Final      string        `json:"final"`
	StopReason string        `json:"stop_reason"`
	Messages   []llm.Message `json:"messages"`
}

// RunWorkflow is the Restate workflow that executes one agent run. It is
// registered as "Run" and keyed by run ID.
type RunWorkflow struct {
	LLM      llm.Client
	Model    string
	Image    string
	MaxSteps int
	Registry *tools.Registry
	Skills   *skills.Catalog
	Pub      events.Publisher
}

// ServiceName pins the registered workflow name. A caller addresses "Run",
// not the Go type, so the name may not follow a rename of this struct.
func (w *RunWorkflow) ServiceName() string { return "Run" }

// Run executes the loop, publishes the run's lifecycle events, then destroys
// the sandbox and completes the Session object.
func (w *RunWorkflow) Run(ctx restate.WorkflowContext, in RunInput) (RunOutput, error) {
	runID := restate.Key(ctx)
	if err := w.validate(runID, in); err != nil {
		return RunOutput{}, err
	}

	image := w.Image
	if image == "" {
		image = DefaultSandboxImage
	}
	maxSteps := w.MaxSteps
	if maxSteps <= 0 {
		maxSteps = DefaultMaxSteps
	}

	if err := w.publish(ctx, in.Tenant, runID, events.RunStarted, nil); err != nil {
		return RunOutput{}, err
	}

	d := &durableRun{
		ctx:    ctx,
		w:      w,
		tenant: in.Tenant,
		runID:  runID,
		image:  image,
		files:  in.Files,
	}
	out, err := Loop(d, LoopInput{
		System:   SystemPrompt(catalogList(w.Skills)),
		Model:    w.Model,
		History:  withFileNote(in),
		Tools:    w.Registry.Specs(),
		MaxSteps: maxSteps,
	})
	if err != nil {
		// A terminal error is our own bounded refusal (no sandbox capacity,
		// a session that is not active). It will never succeed on retry, so it
		// ends the run as RUN_ERROR instead of looping forever. Anything else
		// is a transient fault: returning it lets Restate retry the run, and a
		// replayed run does not republish the events it already journaled.
		if !restate.IsTerminalError(err) {
			return RunOutput{}, err
		}
		if err := w.publish(ctx, in.Tenant, runID, events.RunError, runErrorMessage(err)); err != nil {
			return RunOutput{}, err
		}
		// A failed run still has to release its sandbox and clear the
		// session's active-run slot, or the conversation could never start
		// another run. Completion carries no messages: a failed run adds
		// nothing to the transcript.
		if d.sandboxCreated {
			if err := destroySandbox(ctx, runID); err != nil {
				return RunOutput{}, err
			}
		}
		if err := completeSession(ctx, in.Tenant, in.SessionID, runID, nil); err != nil {
			return RunOutput{}, err
		}
		return RunOutput{}, err
	}

	result := RunOutput{Final: out.Final, StopReason: out.StopReason, Messages: out.Messages}
	if err := w.publish(ctx, in.Tenant, runID, events.RunFinished, finalPayload(out.Final)); err != nil {
		return RunOutput{}, err
	}
	if d.sandboxCreated {
		if err := destroySandbox(ctx, runID); err != nil {
			return RunOutput{}, err
		}
	}
	if err := completeSession(ctx, in.Tenant, in.SessionID, runID, out.Messages); err != nil {
		return RunOutput{}, err
	}
	return result, nil
}

// validate checks every value that reaches a NATS subject, a Restate key or a
// sandbox directory, plus the workflow's own configuration.
func (w *RunWorkflow) validate(runID string, in RunInput) error {
	switch {
	case !natsx.ValidID(runID):
		return restate.TerminalErrorf("run id: %v", natsx.ErrInvalidID)
	case in.RunID != "" && in.RunID != runID:
		return restate.TerminalErrorf("run input names a different run")
	case !natsx.ValidID(in.Tenant):
		return restate.TerminalErrorf("tenant: %v", natsx.ErrInvalidID)
	case !natsx.ValidID(in.SessionID):
		return restate.TerminalErrorf("session id: %v", natsx.ErrInvalidID)
	case w.LLM == nil, w.Registry == nil, w.Pub == nil:
		return restate.ToTerminalError(errors.New("agent: run workflow is missing a model client, registry or publisher"))
	case w.Model == "":
		return restate.TerminalErrorf("agent: no model configured")
	}
	return nil
}

// publish writes one run-level event inside a Restate Run step, so a replay
// does not duplicate it.
func (w *RunWorkflow) publish(ctx restate.Context, tenant, runID string, t events.Type, payload any) error {
	raw, err := encodePayload(payload)
	if err != nil {
		return fmt.Errorf("agent: encode %s: %w", t, err)
	}
	event := events.Event{Tenant: tenant, RunID: runID, Type: t, Payload: raw}
	return restate.RunVoid(ctx, func(rc restate.RunContext) error {
		return w.Pub.Publish(rc, event)
	})
}

// durableRun is the Durable the loop drives. Each method is one journaled
// step.
type durableRun struct {
	ctx    restate.WorkflowContext
	w      *RunWorkflow
	tenant string
	runID  string
	image  string
	files  []proto.StageFile

	// sandboxCreated is set once a sandbox tool has been invoked, so the run
	// destroys only a sandbox that Ensure could have made.
	sandboxCreated bool
}

// Model journals one model completion and its event stream. The retry budget
// is bounded: without it a LiteLLM outage would be retried forever and the
// Session would stay locked. When the budget is exhausted Restate returns a
// terminal error, which Run turns into RUN_ERROR.
func (d *durableRun) Model(stepID string, req llm.CompletionRequest) (llm.Completion, error) {
	meta := StepMeta{Tenant: d.tenant, RunID: d.runID, StepID: stepID}
	return restate.Run(d.ctx, func(rc restate.RunContext) (llm.Completion, error) {
		return StreamModelStep(rc, d.w.LLM, d.w.Pub, meta, req)
	},
		restate.WithMaxRetryAttempts(modelMaxAttempts),
		restate.WithInitialRetryInterval(time.Second),
		restate.WithMaxRetryInterval(30*time.Second),
	)
}

// Tool journals one tool call. A local tool runs entirely inside a Run step; a
// sandbox tool runs outside it because its own calls to the SandboxSession
// object are already journaled by Restate.
func (d *durableRun) Tool(stepID string, call llm.ToolCall) (tools.Result, error) {
	env := tools.Env{
		Tenant: d.tenant,
		RunID:  d.runID,
		StepID: stepID,
		Skills: d.w.Skills,
		Events: d.w.Pub,
	}
	if err := d.publishStep(stepID, events.ToolCallStart, toolStart{
		ToolCallID: call.ID,
		Name:       call.Name,
	}); err != nil {
		return tools.Result{}, err
	}

	var (
		result tools.Result
		err    error
	)
	tool, ok := d.w.Registry.Lookup(call.Name)
	switch {
	case !ok:
		// An unknown tool is the model's mistake: the registry turns it into
		// an error result and the run continues. It still gets a start and a
		// result event, so a viewer shows what the model tried.
		result, err = d.w.Registry.Invoke(d.ctx, env, call)
	case tool.Kind() == tools.KindSandbox:
		sb := session.NewRestateSandbox(d.ctx, d.runID, session.EnsureRequest{
			Tenant: d.tenant,
			Image:  d.image,
			Files:  d.files,
		})
		env.Sandbox = sb
		d.sandboxCreated = true
		result, err = d.w.Registry.Invoke(d.ctx, env, call)
	case tool.Kind() == tools.KindLocal:
		result, err = restate.Run(d.ctx, func(rc restate.RunContext) (tools.Result, error) {
			return d.w.Registry.Invoke(rc, env, call)
		})
	default:
		return tools.Result{}, restate.TerminalErrorf("agent: tool %s has an unknown kind", call.Name)
	}
	if err != nil {
		return tools.Result{}, err
	}

	if err := d.publishStep(stepID, events.ToolCallEnd, toolEnd{ToolCallID: call.ID}); err != nil {
		return tools.Result{}, err
	}
	if err := d.publishStep(stepID, events.ToolCallResult, toolResult{
		ToolCallID: call.ID,
		Content:    result.Content,
		IsError:    result.IsError,
	}); err != nil {
		return tools.Result{}, err
	}
	return result, nil
}

// publishStep journals one tool-step event.
func (d *durableRun) publishStep(stepID string, t events.Type, payload any) error {
	raw, err := encodePayload(payload)
	if err != nil {
		return fmt.Errorf("agent: encode %s: %w", t, err)
	}
	event := events.Event{
		Tenant:  d.tenant,
		RunID:   d.runID,
		StepID:  stepID,
		Type:    t,
		Payload: raw,
	}
	return restate.RunVoid(d.ctx, func(rc restate.RunContext) error {
		return d.w.Pub.Publish(rc, event)
	})
}

// destroySandbox tears down the run's sandbox. Destroy is idempotent, so a
// replayed run that already destroyed it returns the same result.
func destroySandbox(ctx restate.WorkflowContext, runID string) error {
	if _, err := restate.Object[restate.Void](ctx, "SandboxSession", runID, "Destroy").Request(restate.Void{}); err != nil {
		return fmt.Errorf("agent: destroy sandbox: %w", err)
	}
	return nil
}

// completeSession hands the run's new messages to the Session object.
func completeSession(ctx restate.WorkflowContext, tenant, sessionID, runID string, messages []llm.Message) error {
	key := tenant + "/" + sessionID
	if _, err := restate.Object[restate.Void](ctx, "Session", key, "Complete").Request(CompleteInput{
		RunID:    runID,
		Messages: messages,
	}); err != nil {
		return fmt.Errorf("agent: complete session: %w", err)
	}
	return nil
}

// withFileNote puts a user note naming the staged files before the history.
// The model sees the workspace paths, not the object keys they came from.
func withFileNote(in RunInput) []llm.Message {
	if len(in.Files) == 0 {
		return in.History
	}
	var b strings.Builder
	b.WriteString("These files are already in your workspace:\n")
	for _, f := range in.Files {
		b.WriteString("- /workspace/")
		b.WriteString(strings.TrimPrefix(f.Path, "/"))
		b.WriteString("\n")
	}
	out := make([]llm.Message, 0, len(in.History)+1)
	out = append(out, llm.Message{Role: "user", Content: strings.TrimSuffix(b.String(), "\n")})
	return append(out, in.History...)
}

func catalogList(c *skills.Catalog) []skills.Summary {
	if c == nil {
		return nil
	}
	return c.List()
}

// Tool-step event payloads. The result carries the model-visible content,
// which is what a viewer shows under the tool call.
type (
	toolStart struct {
		ToolCallID string `json:"tool_call_id"`
		Name       string `json:"name"`
	}
	toolEnd struct {
		ToolCallID string `json:"tool_call_id"`
	}
	toolResult struct {
		ToolCallID string `json:"tool_call_id"`
		Content    string `json:"content"`
		IsError    bool   `json:"is_error,omitempty"`
	}
	finalEvent struct {
		Final string `json:"final"`
	}
	errorEvent struct {
		Message string `json:"message"`
	}
)

func finalPayload(final string) any { return finalEvent{Final: final} }

func runErrorMessage(err error) any { return errorEvent{Message: err.Error()} }
