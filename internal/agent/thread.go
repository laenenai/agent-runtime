package agent

import (
	"errors"
	"fmt"
	"strings"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
)

// Thread state keys. They are part of the durable journal's meaning: changing
// one orphans the threads written before the change.
const (
	stateActiveRun   = "active_run"
	stateHistory     = "history"
	stateIdleTimeout = "idle_timeout"
)

// SendInput is one user turn: the message, the model it chose and any files to
// stage first. IdleTimeout is the requester's sandbox idle timeout; zero means
// the thread keeps its stored choice (a skill's suggestion, or the platform
// default).
type SendInput struct {
	Message     string            `json:"message"`
	Model       string            `json:"model,omitempty"`
	Files       []proto.StageFile `json:"files,omitempty"`
	IdleTimeout time.Duration     `json:"idle_timeout,omitempty"`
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

	// A request is the highest-precedence choice and is stored for every later
	// message. Without one, the thread keeps the stored choice (which a skill
	// may have set), and the runtime falls back to its platform default.
	idle := in.IdleTimeout
	if idle > 0 {
		restate.Set(ctx, stateIdleTimeout, idle)
	} else {
		stored, err := restate.Get[time.Duration](ctx, stateIdleTimeout)
		if err != nil {
			return SendOutput{}, err
		}
		idle = stored
	}

	restate.WorkflowSend(ctx, "Run", runID, "Run").Send(RunInput{
		Tenant:         tenant,
		ThreadID:       threadID,
		RunID:          runID,
		Model:          in.Model,
		IdleTimeout:    idle,
		IdleTimeoutSet: in.IdleTimeout > 0,
		History:        history,
		Files:          in.Files,
	})
	return SendOutput{RunID: runID}, nil
}

// End archives the thread's workspace and destroys its sandbox. The archive
// stays in the tenant's bucket for its TTL, so a later restore is possible even
// though this thread has ended. A thread with no sandbox archives and destroys
// nothing, which makes End idempotent.
func (o *ThreadObject) End(ctx restate.ObjectContext) error {
	tenant, threadID, err := parseThreadKey(restate.Key(ctx))
	if err != nil {
		return err
	}
	active, err := restate.Get[string](ctx, stateActiveRun)
	if err != nil {
		return err
	}
	if active != "" {
		// Ending a thread under a live run would destroy the sandbox the run
		// is using and orphan its completion.
		return restate.ToTerminalError(errors.New("run in progress"), restate.WithErrorCode(409))
	}
	sandboxID := session.SandboxID(tenant, threadID)
	if !natsx.ValidID(sandboxID) {
		return restate.TerminalErrorf("sandbox id: %v", natsx.ErrInvalidID)
	}
	if _, err := session.Archive(ctx, sandboxID); err != nil {
		return fmt.Errorf("agent: end thread: %w", err)
	}
	if _, err := restate.Object[restate.Void](ctx, "SandboxSession", sandboxID, "Destroy").Request(restate.Void{}); err != nil {
		return fmt.Errorf("agent: end thread: destroy sandbox: %w", err)
	}
	restate.Set(ctx, stateActiveRun, "")
	return nil
}

// SetIdleTimeout stores an activated skill's sandbox idle-timeout suggestion
// for this and later messages. It never overrides a requester's explicit
// choice: the Run only calls it when the message set none.
func (o *ThreadObject) SetIdleTimeout(ctx restate.ObjectContext, d time.Duration) error {
	if _, _, err := parseThreadKey(restate.Key(ctx)); err != nil {
		return err
	}
	if d <= 0 {
		return restate.TerminalErrorf("thread idle timeout must be positive")
	}
	restate.Set(ctx, stateIdleTimeout, d)
	return nil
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
