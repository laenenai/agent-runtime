package agent

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// Thread state keys. They are part of the durable journal's meaning: changing
// one orphans the threads written before the change. A thread holds
// coordination state only: the caller owns the conversation, so no key here
// carries message text.
const (
	stateActiveRun = "active_run"
	stateSettings  = "settings"
	stateLastUsed  = "last_used"
	// stateOwner records the person who created a App thread, once.
	stateOwner = "owner"
)

// threadStateTTL is how long an idle thread keeps its coordination state. It is
// a variable so a test can watch the state expire without waiting a day.
var threadStateTTL = 24 * time.Hour

// SendInput is one user turn: the caller's full conversation (ending with the
// new user message), the model it chose and any files to stage first.
// IdleTimeout is the requester's sandbox idle timeout; zero means the thread
// keeps its stored choice (a skill's suggestion, or the platform default).
//
// Tenant, TenantKey, Space, Roles, Label and Skills come from the verified run
// token, not from the request body. The Thread key already names the tenant
// key, so TenantKey is a required consistency check rather than a second
// source: a missing key, or a disagreement (the gateway passed on a token for
// a different tenant), refuses the turn. Tenant stays the raw tenant id, for claims only.
type SendInput struct {
	Messages []llm.Message `json:"messages,omitempty"`
	// User is the authenticated user the run belongs to.
	User        string            `json:"user,omitempty"`
	Model       string            `json:"model,omitempty"`
	Files       []proto.StageFile `json:"files,omitempty"`
	IdleTimeout time.Duration     `json:"idle_timeout,omitempty"`

	Tenant        string            `json:"tenant,omitempty"`
	TenantKey     tenancy.Key       `json:"tenant_key,omitzero"`
	Space         string            `json:"space,omitempty"`
	AppName       telemetry.AppName `json:"app_name,omitempty"`
	LiteLLMKeyRef string            `json:"litellm_key_ref,omitempty"`
	Roles         []string          `json:"roles,omitempty"`
	Label         string            `json:"label,omitempty"`
	Skills        []authn.SkillRef  `json:"skills,omitempty"`
	// OutputGrant is the app's presigned POST policy for this run's exports.
	// Nil keeps them in temporary storage for /get.
	OutputGrant *outputgrant.Grant `json:"output_grant,omitempty"`

	// RunID, when set, names the run the caller already reserved (the gateway
	// writes the mjti index for it before starting the run). Empty lets the
	// Thread generate one.
	RunID string `json:"run_id,omitempty"`

	// The fields below are the verified message's context; legacy runs leave
	// them zero.
	MessageIAT int64  `json:"message_iat,omitempty"`
	MJTI       string `json:"mjti,omitempty"`
	// Agent and Grant are the message token's agent and grant claims, copied
	// unchanged into the run's call tokens (§2.5); empty when it had none.
	Agent           string           `json:"agent,omitempty"`
	Grant           string           `json:"grant,omitempty"`
	StartLabel      labels.Label     `json:"start_label,omitempty"`
	StartedSettings appauth.Settings `json:"started_settings,omitempty"`

	// TraceContext is the gateway span's W3C trace context: traceparent only,
	// never tracestate. It is part of the durable input, so every replay sees
	// the same value; Send forwards it to the run unchanged.
	TraceContext map[string]string `json:"trace_context,omitempty"`

	// Continuation continues a held run (§9a); the gateway sets it only after
	// the held approval moved to decided.
	Continuation *Continuation `json:"continuation,omitempty"`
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
	// App is the newest verified App-signed settings document of a App thread,
	// and nil for a legacy thread. It shares the state key the design names
	// ("settings") with the caller's model choice, so neither overwrites the
	// other when Send or SetIdleTimeout rewrites the struct.
	//
	// Its Thread member is App's raw thread id. It is stored because call
	// tokens and audit need it; it is never used as a key, subject token or
	// bucket name, and never written to a log, span, metric label or error.
	App *appauth.Settings `json:"app,omitempty"`
	// Capabilities is the thread's capability snapshot, taken once at
	// CreateThread. Effective capabilities are this snapshot intersected with the
	// current issuer entry (design §12.2); a capability turned on later never
	// reaches an existing thread.
	Capabilities map[appauth.Capability]appauth.Endpoint `json:"capabilities,omitempty"`
	// Origin is the first settings document CreateThread stored. A delayed
	// retry of that same document stays idempotent after later updates, even
	// though its version is now below App's newest one (R5-1).
	Origin *appauth.Settings `json:"origin,omitempty"`
}

// ThreadObject is the Restate virtual object that owns one conversation's
// coordination state and its active run. It is registered as "Thread" and
// keyed by "<tenant key>/<thread>".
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
	tenantKey, threadID, err := parseThreadKey(restate.Key(ctx))
	if err != nil {
		return SendOutput{}, err
	}
	if in.TenantKey.IsZero() || in.TenantKey != tenantKey {
		// The key and the token disagree about who the run is for, or the
		// turn names no tenant at all. There is no safe way to pick one; the
		// gateway always names the verified token's tenant key.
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

	runID := in.RunID
	if runID == "" {
		runID = strings.ReplaceAll(restate.UUID(ctx).String(), "-", "")
	}
	if !natsx.ValidID(runID) {
		return SendOutput{}, restate.TerminalErrorf("run id: %v", natsx.ErrInvalidID)
	}

	settings, err := threadSettingsOf(ctx)
	if err != nil {
		return SendOutput{}, err
	}
	// A App thread's object may only be driven by the verified App message
	// path. A legacy caller that reaches the derived at_ key is refused here
	// even if it bypassed the gateway's own guard.
	if settings.App != nil && !appThreadSend(in) {
		return SendOutput{}, restate.ToTerminalError(
			errors.New("thread belongs to App"),
			restate.WithErrorCode(403),
		)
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
		Tenant:          in.Tenant,
		TenantKey:       tenantKey,
		User:            in.User,
		ThreadID:        threadID,
		RunID:           runID,
		Model:           settings.Model,
		IdleTimeout:     idle,
		IdleTimeoutSet:  in.IdleTimeout > 0,
		History:         in.Messages,
		Files:           in.Files,
		Space:           in.Space,
		AppName:         in.AppName,
		LiteLLMKeyRef:   in.LiteLLMKeyRef,
		Roles:           in.Roles,
		Label:           in.Label,
		Skills:          in.Skills,
		OutputGrant:     in.OutputGrant,
		MessageIAT:      in.MessageIAT,
		MJTI:            in.MJTI,
		Agent:           in.Agent,
		Grant:           in.Grant,
		StartLabel:      in.StartLabel,
		StartedSettings: in.StartedSettings,
		Capabilities:    maps.Clone(settings.Capabilities),
		// Forwarded from the journaled input, not injected from this handler's
		// context: a replay must send the same payload.
		TraceContext: telemetry.SanitizeTraceContext(in.TraceContext),
		Continuation: in.Continuation,
	})
	return SendOutput{RunID: runID}, nil
}

// End archives the thread's workspace and destroys its sandbox. The archive
// stays in the tenant's bucket for its TTL, so a later restore is possible even
// though this thread has ended. A thread with no sandbox archives and destroys
// nothing, which makes End idempotent.
func (o *ThreadObject) End(ctx restate.ObjectContext) error {
	tenantKey, threadID, err := parseThreadKey(restate.Key(ctx))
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
	sandboxID := session.SandboxID(tenantKey, threadID)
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

// PutResult is the version a thread holds after PutSettings. Noop reports that
// the document was the one already stored. Capabilities is the thread's
// capability snapshot after the call.
type PutResult struct {
	Version      uint64                                  `json:"version"`
	Noop         bool                                    `json:"noop"`
	Capabilities map[appauth.Capability]appauth.Endpoint `json:"capabilities,omitempty"`
}

// CreateThreadInput is what the gateway passes to create a thread: the verified
// first settings document and the capability snapshot of the issuer entry at
// creation (design §9a).
type CreateThreadInput struct {
	Settings     appauth.Settings                        `json:"settings"`
	Capabilities map[appauth.Capability]appauth.Endpoint `json:"capabilities,omitempty"`
}

// CreateThread stores App's first settings document and the issuer's capability
// snapshot atomically. The gateway has already verified the document; the
// snapshot is kept on the thread so a capability enabled later never reaches an
// existing thread.
func (o *ThreadObject) CreateThread(ctx restate.ObjectContext, in CreateThreadInput) (PutResult, error) {
	return o.putSettings(ctx, in.Settings, in.Capabilities, true)
}

// PutSettings stores App's newest verified settings for the thread. The
// gateway has already checked the signature, typ and aud; this handler owns the
// part that needs the stored state: the identity may not change, and the
// version must increase except for an identical repeat. The thread's capability
// snapshot is unchanged; only CreateThread sets it.
//
// Restate runs one exclusive handler per object key at a time, so two racing
// updates are ordered here and the highest version wins.
func (o *ThreadObject) PutSettings(ctx restate.ObjectContext, s appauth.Settings) (PutResult, error) {
	return o.putSettings(ctx, s, nil, false)
}

// putSettings is the shared body of CreateThread and PutSettings.
func (o *ThreadObject) putSettings(ctx restate.ObjectContext, s appauth.Settings, snapshot map[appauth.Capability]appauth.Endpoint, create bool) (PutResult, error) {
	tenantKey, threadID, err := parseThreadKey(restate.Key(ctx))
	if err != nil {
		return PutResult{}, err
	}
	// The object key is the internal id, never App's raw thread id. Re-derive
	// them from the document so a settings value cannot be stored on an object
	// that belongs to another (iss, thread) pair.
	if !appauth.ValidThreadID(s.Thread) ||
		tenancy.KeyFor(s.Iss, s.Tenant) != tenantKey ||
		appauth.InternalThreadID(s.Iss, s.Thread) != threadID {
		return PutResult{}, restate.ToTerminalError(
			errors.New("settings name a different thread"),
			restate.WithErrorCode(400),
		)
	}

	settings, err := threadSettingsOf(ctx)
	if err != nil {
		return PutResult{}, err
	}
	if settings.App == nil {
		// First document: the thread is created under this owner, once.
		restate.Set(ctx, stateOwner, s.Owner)
		if create {
			settings.Capabilities = maps.Clone(snapshot)
		}
		origin := s
		origin.Raw = ""
		settings.Origin = &origin
	} else {
		stored := *settings.App
		owner, err := restate.Get[string](ctx, stateOwner)
		if err != nil {
			return PutResult{}, err
		}
		if s.Iss != stored.Iss || s.Tenant != stored.Tenant ||
			s.Thread != stored.Thread || s.Owner != stored.Owner ||
			(owner != "" && owner != s.Owner) {
			return PutResult{}, restate.ToTerminalError(
				errors.New("settings change the thread identity"),
				restate.WithErrorCode(400),
			)
		}
		switch {
		case s.Version < stored.Version:
			if create && settings.Origin != nil && sameSettings(s, *settings.Origin) {
				return PutResult{Version: stored.Version, Noop: true, Capabilities: maps.Clone(settings.Capabilities)}, nil
			}
			return PutResult{}, staleSettings()
		case s.Version == stored.Version:
			if !sameSettings(s, stored) {
				return PutResult{}, staleSettings()
			}
			return PutResult{Version: stored.Version, Noop: true, Capabilities: maps.Clone(settings.Capabilities)}, nil
		}
	}

	// The raw payload is not persisted: Restate journals the typed value, and
	// the runtime never re-serves the signed form.
	s.Raw = ""
	settings.App = &s
	restate.Set(ctx, stateSettings, settings)
	return PutResult{Version: s.Version, Capabilities: maps.Clone(settings.Capabilities)}, nil
}

// staleSettings refuses a version at or below the stored one that is not an
// identical repeat of it.
func staleSettings() error {
	return restate.ToTerminalError(
		errors.New("settings version is not newer than the stored one"),
		restate.WithErrorCode(409),
	)
}

// sameSettings reports whether two documents carry the same settings. Raw is
// the signed form and is not stored, so it is not compared.
func sameSettings(a, b appauth.Settings) bool {
	a.Raw, b.Raw = "", ""
	return reflect.DeepEqual(a, b)
}

// Capabilities returns the thread's capability snapshot, taken at CreateThread.
// A thread with no snapshot returns an empty map.
func (o *ThreadObject) Capabilities(ctx restate.ObjectSharedContext) (map[appauth.Capability]appauth.Endpoint, error) {
	if _, _, err := parseThreadKey(restate.Key(ctx)); err != nil {
		return nil, err
	}
	settings, err := restate.Get[threadSettings](ctx, stateSettings)
	if err != nil {
		return nil, err
	}
	return maps.Clone(settings.Capabilities), nil
}

// Settings returns the newest verified App settings of the thread. A legacy
// thread has none, which is a terminal 404 rather than an empty document.
func (o *ThreadObject) Settings(ctx restate.ObjectSharedContext) (appauth.Settings, error) {
	if _, _, err := parseThreadKey(restate.Key(ctx)); err != nil {
		return appauth.Settings{}, err
	}
	settings, err := restate.Get[threadSettings](ctx, stateSettings)
	if err != nil {
		return appauth.Settings{}, err
	}
	if settings.App == nil {
		return appauth.Settings{}, restate.ToTerminalError(
			errors.New("thread has no App settings"),
			restate.WithErrorCode(404),
		)
	}
	return *settings.App, nil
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

// appThreadSend reports whether the turn belongs to an app thread: every such
// thread carries verified settings, while a legacy turn leaves StartedSettings
// zero.
func appThreadSend(in SendInput) bool {
	return in.StartedSettings.Iss != "" || in.StartedSettings.Version != 0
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

// parseThreadKey splits "<tenant key>/<thread>" and validates both halves,
// which become a sandbox ID and a workspace address. The tenant half is read
// back from the Restate key and must parse as a well-formed tenancy.Key.
func parseThreadKey(key string) (tenantKey tenancy.Key, threadID string, err error) {
	rawKey, threadID, ok := strings.Cut(key, "/")
	if !ok || rawKey == "" || threadID == "" || strings.Contains(threadID, "/") {
		return tenancy.Key{}, "", restate.TerminalErrorf("thread key must be <tenant key>/<thread>")
	}
	tenantKey, err = tenancy.ParseKey(rawKey)
	if err != nil {
		return tenancy.Key{}, "", restate.TerminalErrorf("tenant key: %v", tenancy.ErrInvalidKey)
	}
	if !natsx.ValidID(threadID) {
		return tenancy.Key{}, "", restate.TerminalErrorf("thread id: %v", natsx.ErrInvalidID)
	}
	return tenantKey, threadID, nil
}

// ThreadIndexObject records which tenant and App thread id own an internal
// thread id. The Thread object is keyed tenant key/thread, so without this
// index a second CreateThread for the same thread id under another tenant would
// create a second, unrelated thread instead of answering already_exists. Space
// is not part of ownership identity (erratum E-4).
type ThreadIndexObject struct{}

// ServiceName pins the registered object name.
func (o *ThreadIndexObject) ServiceName() string { return "ThreadIndex" }

// ThreadOwner is the tenant and App thread id an internal thread id was
// created for.
type ThreadOwner struct {
	Tenant string `json:"tenant"`
	// Thread is App's raw thread id. The index key is the derived internal id;
	// this member keeps the original for identity checks, call tokens and
	// audit. It is never used as a key, subject token or bucket name, and never
	// written to a log, span, metric label or error.
	Thread string `json:"thread"`
}

// stateThreadOwner is the index object's one state key.
const stateThreadOwner = "owner"

// Claim binds threadID to owner and returns the binding. It is idempotent for
// the same owner and refuses a different one with 409, which the gateway turns
// into already_exists.
func (o *ThreadIndexObject) Claim(ctx restate.ObjectContext, owner ThreadOwner) (ThreadOwner, error) {
	if !natsx.ValidID(restate.Key(ctx)) {
		return ThreadOwner{}, restate.TerminalErrorf("thread id: %v", natsx.ErrInvalidID)
	}
	if !natsx.ValidID(owner.Tenant) {
		return ThreadOwner{}, restate.TerminalErrorf("tenant: %v", natsx.ErrInvalidID)
	}
	if !appauth.ValidThreadID(owner.Thread) {
		return ThreadOwner{}, restate.ToTerminalError(
			errors.New("app thread id is invalid"),
			restate.WithErrorCode(400),
		)
	}
	stored, err := restate.Get[ThreadOwner](ctx, stateThreadOwner)
	if err != nil {
		return ThreadOwner{}, err
	}
	if stored.Tenant == "" && stored.Thread == "" {
		restate.Set(ctx, stateThreadOwner, owner)
		return owner, nil
	}
	if stored.Tenant != owner.Tenant || stored.Thread != owner.Thread {
		return ThreadOwner{}, restate.ToTerminalError(
			errors.New("thread id already belongs to another tenant"),
			restate.WithErrorCode(409),
		)
	}
	return stored, nil
}

// Owner returns the tenant and App thread id bound to threadID. An unknown
// thread is a terminal 404: an UpdateThreadSettings for it names a thread that
// was never created.
func (o *ThreadIndexObject) Owner(ctx restate.ObjectSharedContext) (ThreadOwner, error) {
	if !natsx.ValidID(restate.Key(ctx)) {
		return ThreadOwner{}, restate.TerminalErrorf("thread id: %v", natsx.ErrInvalidID)
	}
	stored, err := restate.Get[ThreadOwner](ctx, stateThreadOwner)
	if err != nil {
		return ThreadOwner{}, err
	}
	if stored.Tenant == "" && stored.Thread == "" {
		return ThreadOwner{}, restate.ToTerminalError(
			errors.New("thread id is not known"),
			restate.WithErrorCode(404),
		)
	}
	return stored, nil
}
