package agent

import (
	"errors"
	"strings"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// Thread state keys. They are part of the durable journal's meaning: changing
// one orphans the threads written before the change.
const (
	stateActiveRun = "active_run"
	stateHistory   = "history"
)

// SendInput is one user turn: the message, the model it chose and any files to
// stage first.
type SendInput struct {
	Message string            `json:"message"`
	Model   string            `json:"model,omitempty"`
	Files   []proto.StageFile `json:"files,omitempty"`
}

// SendOutput names the run the message started.
type SendOutput struct {
	RunID string `json:"run_id"`
}

// CompleteInput is the run's result, appended to the transcript when the run
// finishes.
type CompleteInput struct {
	RunID    string        `json:"run_id"`
	Messages []llm.Message `json:"messages"`
}

// ThreadObject is the Restate virtual object that owns one conversation's
// history and its active run. It is registered as "Thread" and keyed by
// "<tenant>/<thread>".
//
// Invariant: at most one run is active for a thread, and a completion is
// applied only to the run that is active. Two Send calls therefore cannot
// interleave into one history.
type ThreadObject struct{}

// ServiceName pins the registered object name.
func (o *ThreadObject) ServiceName() string { return "Thread" }

// Send appends the user message, claims the thread's active-run slot and
// schedules the Run workflow. A thread that already has a run gets a terminal
// 409: the caller waits for the current run rather than starting a second.
func (o *ThreadObject) Send(ctx restate.ObjectContext, in SendInput) (SendOutput, error) {
	tenant, threadID, err := parseThreadKey(restate.Key(ctx))
	if err != nil {
		return SendOutput{}, err
	}

	active, err := restate.Get[string](ctx, stateActiveRun)
	if err != nil {
		return SendOutput{}, err
	}
	if active != "" {
		return SendOutput{}, restate.ToTerminalError(
			errors.New("run in progress"),
			restate.WithErrorCode(409),
		)
	}

	runID := strings.ReplaceAll(restate.UUID(ctx).String(), "-", "")
	if !natsx.ValidID(runID) {
		return SendOutput{}, restate.TerminalErrorf("run id: %v", natsx.ErrInvalidID)
	}

	history, err := restate.Get[[]llm.Message](ctx, stateHistory)
	if err != nil {
		return SendOutput{}, err
	}
	history = append(history, llm.Message{Role: "user", Content: in.Message})
	restate.Set(ctx, stateHistory, history)
	restate.Set(ctx, stateActiveRun, runID)

	restate.WorkflowSend(ctx, "Run", runID, "Run").Send(RunInput{
		Tenant:   tenant,
		ThreadID: threadID,
		RunID:    runID,
		Model:    in.Model,
		History:  history,
		Files:    in.Files,
	})
	return SendOutput{RunID: runID}, nil
}

// Complete appends the run's new messages and clears the active run. A
// completion for a run that is not active is refused: it would append another
// run's transcript into this thread.
func (o *ThreadObject) Complete(ctx restate.ObjectContext, in CompleteInput) error {
	if _, _, err := parseThreadKey(restate.Key(ctx)); err != nil {
		return err
	}
	if !natsx.ValidID(in.RunID) {
		return restate.TerminalErrorf("run id: %v", natsx.ErrInvalidID)
	}

	active, err := restate.Get[string](ctx, stateActiveRun)
	if err != nil {
		return err
	}
	if active != in.RunID {
		return restate.ToTerminalError(
			errors.New("completion does not match the active run"),
			restate.WithErrorCode(409),
		)
	}

	history, err := restate.Get[[]llm.Message](ctx, stateHistory)
	if err != nil {
		return err
	}
	history = append(history, in.Messages...)
	restate.Set(ctx, stateHistory, history)
	restate.Set(ctx, stateActiveRun, "")
	return nil
}

// parseThreadKey splits "<tenant>/<thread>" and validates both halves, which
// become a workspace bucket name and a sandbox ID.
func parseThreadKey(key string) (tenant, threadID string, err error) {
	tenant, threadID, ok := strings.Cut(key, "/")
	switch {
	case !ok || tenant == "" || threadID == "" || strings.Contains(threadID, "/"):
		return "", "", restate.TerminalErrorf("thread key must be <tenant>/<thread>")
	case !natsx.ValidID(tenant):
		return "", "", restate.TerminalErrorf("tenant: %v", natsx.ErrInvalidID)
	case !natsx.ValidID(threadID):
		return "", "", restate.TerminalErrorf("thread id: %v", natsx.ErrInvalidID)
	}
	return tenant, threadID, nil
}
