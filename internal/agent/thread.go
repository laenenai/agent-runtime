package agent

import (
	"errors"
	"fmt"
	"strings"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
)

// Thread state keys. They are part of the durable journal's meaning: changing
// one orphans the threads written before the change. A thread holds
// coordination state only: the caller owns the conversation, so no key here
// carries message text.
const (
	stateActiveRun = "active_run"
	stateSettings  = "settings"
	stateLastUsed  = "last_used"
)

// threadStateTTL is how long an idle thread keeps its coordination state. It is
// a variable so a test can watch the state expire without waiting a day.
var threadStateTTL = 24 * time.Hour

// SendInput is one user turn: the caller's full conversation (ending with the
// new user message), the model it chose and any files to stage first.
// IdleTimeout is the requester's sandbox idle timeout; zero means the thread
// keeps its stored choice (a skill's suggestion, or the platform default).
//
// Tenant, Space, Roles, Label and Skills come from the verified run token, not
// from the request body. The Thread key already names the tenant, so Tenant is
// a consistency check rather than a second source: a disagreement means the
// gateway passed on a token for a different tenant, and the turn is refused.
type SendInput struct {
	Messages []llm.Message `json:"messages,omitempty"`
	// User is the authenticated user the run belongs to.
	User        string            `json:"user,omitempty"`
	Model       string            `json:"model,omitempty"`
	Files       []proto.StageFile `json:"files,omitempty"`
	IdleTimeout time.Duration     `json:"idle_timeout,omitempty"`

	Tenant string           `json:"tenant,omitempty"`
	Space  string           `json:"space,omitempty"`
	Roles  []string         `json:"roles,omitempty"`
	Label  string           `json:"label,omitempty"`
	Skills []authn.SkillRef `json:"skills,omitempty"`
	// OutputGrant is the app's presigned POST policy for this run's exports.
	// Nil keeps them in temporary storage for /get.
	OutputGrant *outputgrant.Grant `json:"output_grant,omitempty"`
}

// SendOutput names the run the message started.
type SendOutput struct {
	RunID string `json:"run_id"`
}

// CompleteInput identifies the run that finished. It carries no messages: the
// run returns those to the caller in RUN_FINISHED.
type CompleteInput struct {
	RunID string `json:"run_id"`
}

// threadSettings is the small set of choices a thread remembers between runs.
// It holds no content from the conversation.
type threadSettings struct {
	Model          string        `json:"model,omitempty"`
	SandboxTimeout time.Duration `json:"sandbox_timeout,omitempty"`
}

// ThreadObject is the Restate virtual object that owns one conversation's
// coordination state and its active run. It is registered as "Thread" and
// keyed by "<tenant>/<thread>".
//
// Invariant: at most one run is active for a thread, and a completion is
// applied only to the run that is active. The conversation itself lives with
// the caller; this object never stores a transcript.
type ThreadObject struct{}

// ServiceName pins the registered object name.
func (o *ThreadObject) ServiceName() string { return "Thread" }

// Send claims the thread's active-run slot and schedules the Run workflow with
// the caller's conversation. A thread that already has a run gets a terminal
// 409: the caller waits for the current run rather than starting a second.
func (o *ThreadObject) Send(ctx restate.ObjectContext, in SendInput) (SendOutput, error) {
	tenant, threadID, err := parseThreadKey(restate.Key(ctx))
	if err != nil {
		return SendOutput{}, err
	}
	if in.Tenant != "" && in.Tenant != tenant {
		// The key and the token disagree about who the run is for. There is no
		// safe way to pick one.
		return SendOutput{}, restate.ToTerminalError(
			errors.New("thread key names a different tenant"),
			restate.WithErrorCode(400),
		)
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

	settings, err := threadSettingsOf(ctx)
	if err != nil {
		return SendOutput{}, err
	}

	// A request is the highest-precedence choice and is stored for every later
	// message. Without one, the thread keeps the stored choice (which a skill
	// may have set), and the runtime falls back to its platform default.
	if in.Model != "" {
		settings.Model = in.Model
	}
	idle := in.IdleTimeout
	if idle > 0 {
		settings.SandboxTimeout = idle
	} else {
		idle = settings.SandboxTimeout
	}
	restate.Set(ctx, stateSettings, settings)

	restate.Set(ctx, stateActiveRun, runID)
	if err := touchThread(ctx); err != nil {
		return SendOutput{}, err
	}

	restate.WorkflowSend(ctx, "Run", runID, "Run").Send(RunInput{
		Tenant:         tenant,
		User:           in.User,
		ThreadID:       threadID,
		RunID:          runID,
		Model:          settings.Model,
		IdleTimeout:    idle,
		IdleTimeoutSet: in.IdleTimeout > 0,
		History:        in.Messages,
		Files:          in.Files,
		Space:          in.Space,
		Roles:          in.Roles,
		Label:          in.Label,
		Skills:         in.Skills,
		OutputGrant:    in.OutputGrant,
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
	settings, err := threadSettingsOf(ctx)
	if err != nil {
		return err
	}
	settings.SandboxTimeout = d
	restate.Set(ctx, stateSettings, settings)
	return nil
}

// Complete clears the active run. A completion for a run that is not active is
// refused: it would release a slot another run holds.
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

	restate.Set(ctx, stateActiveRun, "")
	if err := touchThread(ctx); err != nil {
		return err
	}
	return nil
}

// Expire clears the thread's coordination state once it has been idle for the
// TTL. Every Send and Complete schedules one; an Expire that arrives while a
// later turn has already touched the thread does nothing, because last_used is
// younger than the TTL.
func (o *ThreadObject) Expire(ctx restate.ObjectContext) error {
	if _, _, err := parseThreadKey(restate.Key(ctx)); err != nil {
		return err
	}
	lastUsed, err := restate.Get[time.Time](ctx, stateLastUsed)
	if err != nil {
		return err
	}
	if lastUsed.IsZero() {
		restate.ClearAll(ctx)
		return nil
	}
	now, nowErr := journaledNow(ctx)
	if nowErr != nil {
		return nowErr
	}
	idle := now.Sub(lastUsed)
	if idle < threadStateTTL {
		// The timer can fire a little early; remember the remainder instead of
		// leaving the state to expire never.
		scheduleThreadExpire(ctx, threadStateTTL-idle)
		return nil
	}
	restate.ClearAll(ctx)
	return nil
}

// StateKeys returns the names of the thread's state keys and nothing else. It
// is a shared handler so a viewer can prove the thread keeps no transcript
// without reading any value.
func (o *ThreadObject) StateKeys(ctx restate.ObjectSharedContext) ([]string, error) {
	if _, _, err := parseThreadKey(restate.Key(ctx)); err != nil {
		return nil, err
	}
	keys, err := restate.Keys(ctx)
	if err != nil {
		return nil, err
	}
	return keys, nil
}

// threadSettingsOf reads the thread's remembered choices, defaulting to none.
func threadSettingsOf(ctx restate.ObjectContext) (threadSettings, error) {
	settings, err := restate.Get[threadSettings](ctx, stateSettings)
	if err != nil {
		return threadSettings{}, err
	}
	return settings, nil
}

// touchThread records the time of this turn and schedules the thread's expiry.
// The time is journaled, so a replayed handler writes the same last_used.
func touchThread(ctx restate.ObjectContext) error {
	now, err := journaledNow(ctx)
	if err != nil {
		return err
	}
	restate.Set(ctx, stateLastUsed, now)
	scheduleThreadExpire(ctx, threadStateTTL)
	return nil
}

// scheduleThreadExpire queues one delayed Expire on this object.
func scheduleThreadExpire(ctx restate.ObjectContext, d time.Duration) {
	if d <= 0 {
		return
	}
	restate.ObjectSend(ctx, "Thread", restate.Key(ctx), "Expire").
		Send(restate.Void{}, restate.WithDelay(d))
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
