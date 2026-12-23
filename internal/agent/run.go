package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/toolctx"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// DefaultSandboxImage is the image a run uses when the workflow names none.
const DefaultSandboxImage = "base"

// promiseCancel is the durable promise a run's Cancel handler resolves and the
// loop peeks before every step. It is part of the durable journal's meaning:
// changing it orphans the runs recorded before the change.
const promiseCancel = "cancel"

// stateSandboxID is the run's sandbox key, written before the first sandbox
// use so the Cancel shared handler can reach a command that is already running.
const stateSandboxID = "sandbox_id"

// cancelledMessage is what a cancelled run tells its viewer. It says the user
// did it, because nothing failed.
const cancelledMessage = "cancelled by user"

// minIdleTimeout and defaultIdleTimeoutMax bound a requester-defined sandbox
// idle timeout. The platform default is lower; a requester may not ask for a
// shorter sandbox than a minute, nor for longer than the configured maximum.
const (
	minIdleTimeout          = time.Minute
	defaultIdleTimeoutMax   = 2 * time.Hour
	maxUnexportedPaths      = 20
	restorePrefix           = "[sandbox restored: files kept, Python variables reset]\n"
	skillIdleTimeoutMetaKey = "x-runtime.sandbox.idle-timeout"
	skillImageMetaKey       = "x-runtime.sandbox.image"
)

// errCancelled ends a run the user cancelled. It is terminal, so Restate does
// not retry it, and Run publishes it as cancelledMessage rather than as a
// fault.
var errCancelled = restate.ToTerminalError(errors.New(cancelledMessage))

// agentTracer creates the run's own spans. Spans start in the handler context,
// never inside restate.Run. The tracer is looked up on every use so a provider
// installed after package init (Setup, or a test exporter) is the one used.
func agentTracer() trace.Tracer { return otel.Tracer("agent-runtime/agent") }

// cancelSignal is the value the cancel promise carries; only its presence
// matters.
type cancelSignal struct{}

// modelMaxAttempts bounds how many times one model step may be attempted
// before it fails the run. It is a variable so a test can lower it.
var modelMaxAttempts uint = 6

// RunInput is the workflow's input: who the run is for, the transcript so far,
// and any files already staged in the tenant's workspace.
//
// Space, Roles, Label and Skills are the verified run token's identity, carried
// through from the gateway. Space, roles and the skill names bound what the run
// may do; Label seeds its classification.
type RunInput struct {
	// Tenant is the raw tenant id, kept for claims only. It never becomes an
	// address; TenantKey is the address derived from the verified issuer and
	// tenant.
	Tenant    string      `json:"tenant"`
	TenantKey tenancy.Key `json:"tenant_key"`
	// User is the authenticated user the run belongs to.
	User        string        `json:"user,omitempty"`
	ThreadID    string        `json:"thread_id"`
	RunID       string        `json:"run_id"`
	Model       string        `json:"model,omitempty"`
	IdleTimeout time.Duration `json:"idle_timeout,omitempty"`
	// IdleTimeoutSet distinguishes a requester's explicit choice from a value
	// the Thread object remembers from an earlier skill suggestion.
	IdleTimeoutSet bool              `json:"idle_timeout_set,omitempty"`
	History        []llm.Message     `json:"history,omitempty"`
	Files          []proto.StageFile `json:"files,omitempty"`

	Space string `json:"space,omitempty"`
	// AppName is the verified issuer's registry name, the app label on every
	// instrument, span and log line. It is copied once from the gateway's
	// issuer lookup and never re-derived from a token.
	AppName telemetry.AppName `json:"app_name,omitempty"`
	// LiteLLMKeyRef is the issuer's optional OpenBao model-key reference.
	LiteLLMKeyRef string           `json:"litellm_key_ref,omitempty"`
	Roles         []string         `json:"roles,omitempty"`
	Label         string           `json:"label,omitempty"`
	Skills        []authn.SkillRef `json:"skills,omitempty"`
	// OutputGrant is the app's presigned POST policy for this run's exports.
	// Nil keeps them in temporary storage and reachable through /get.
	OutputGrant *outputgrant.Grant `json:"output_grant,omitempty"`

	// MessageIAT is the iat of that message token, the origin of the run's
	// maximum life.
	MessageIAT int64 `json:"message_iat,omitempty"`
	// MJTI is the message token's jti: the run's correlation id on a App thread.
	MJTI string `json:"mjti,omitempty"`
	// Agent and Grant are the message token's agent and grant claims, copied
	// unchanged into the run's call tokens (§2.5).
	Agent string `json:"agent,omitempty"`
	Grant string `json:"grant,omitempty"`
	// StartLabel is the join of the message's input labels; a App run's label
	// may never fall below it.
	StartLabel labels.Label `json:"start_label,omitempty"`
	// StartedSettings is the verified thread settings the run started from.
	StartedSettings appauth.Settings `json:"started_settings,omitempty"`
	// Capabilities is the thread's capability snapshot, taken at CreateThread.
	Capabilities map[appauth.Capability]appauth.Endpoint `json:"capabilities,omitempty"`

	// TraceContext is the W3C trace context of the request that started the
	// run (the gateway's RPC span), carried through the Thread object:
	// traceparent only, never tracestate. The run span is its child. It is part
	// of the durable input, so a replay has the same parent.
	TraceContext map[string]string `json:"trace_context,omitempty"`

	// Continuation, when set, makes this run the continuation of a held run
	// (§9a): it carries no history of its own and starts from the held state.
	Continuation *Continuation `json:"continuation,omitempty"`
}

// RunOutput is what the Thread object appends to its history when the run
// finishes.
type RunOutput struct {
	Final      string        `json:"final"`
	StopReason string        `json:"stop_reason"`
	Messages   []llm.Message `json:"messages"`
}

// RunWorkflow is the Restate workflow that executes one agent run. It is
// registered as "Run" and keyed by run ID.
type RunWorkflow struct {
	LLM llm.Client
	// Model is the default a run gets when its input names none.
	Model string
	// Models is the allowlist a run's model must appear in. Empty means the
	// default is the only allowed model.
	Models []string
	// ModelClasses maps a model name to ModelClassLocal or ModelClassPublic.
	// A App thread's model policy checks against it; a model with no entry is
	// unknown and may not run on a App thread.
	ModelClasses map[string]string
	// ModelWindows maps a model name to its input window, read once from
	// LiteLLM at startup. An unknown model uses DefaultContextWindow.
	ModelWindows map[string]int
	// DefaultLabel is the run's data label until the request carries one.
	DefaultLabel string
	// IdleTimeoutMax caps a requester-defined sandbox idle timeout. Zero means
	// defaultIdleTimeoutMax.
	IdleTimeoutMax time.Duration
	Image          string
	// SandboxImages is the deployment's image allowlist. A skill may request an
	// image only when it is on this list; the deployment Image must be on it.
	SandboxImages []string
	// ImageTools maps an image name to the operator's description of the tools
	// it provides. The model sees the default image's in the system prompt and
	// another image's when a skill switches to it. Missing means no description.
	ImageTools map[string]string
	MaxSteps   int
	// MaxStepsCeiling caps the step budget an activated skill may raise a run
	// to (x-runtime.max-steps). Zero means DefaultMaxStepsCeiling.
	MaxStepsCeiling int
	// Registry is the tools a model may call.
	Registry *tools.Registry
	// DestructiveTools lists runtime tool names that always need a typed
	// acknowledgement, beyond what the tool's own metadata declares. It is the
	// tenant's DESTRUCTIVE_TOOLS override.
	DestructiveTools []string
	// TargetArgs maps a runtime tool name to the argument that names its
	// target, overriding the tool's own _meta. It is the tenant's TARGET_ARGS
	// override.
	TargetArgs map[string]string
	// Signer mints the per-call MCP tool tokens. Nil refuses every MCP call:
	// without a key the runtime cannot prove a tool call's identity.
	Signer *toolauth.Signer
	// BaselineTools are server-side MCP tool names the tenant allows without
	// an active skill. Skills' allowed-tools are added per run.
	BaselineTools []string
	// Skills is the configured catalogue; each run restricts it to the names
	// its token allows.
	Skills *skills.Catalog
	// SkillSource, when set, builds each run's catalogue from the bundles the
	// run token allows. Every bundle is hash-verified before use; the static
	// Skills catalogue remains for tests and the in-process path.
	SkillSource skills.Source
	Controls    Controls
	// AppControls holds the app-signed stop, resume and cancel records. Nil
	// skips the app-control checks (legacy tests and deployments without app
	// controls).
	AppControls AppControlStore
	// Ingress makes the out-of-run Restate calls an operator switch needs:
	// resolving a pending approval awakeable. Production always sets it; nil
	// leaves a pending approval waiting for its own timeout.
	Ingress Ingress
	// Outputs delivers exports to the app's storage when a run carries an
	// output grant. Nil refuses such a run at its first export: the runtime
	// cannot deliver without the policy that validates the target.
	Outputs *outputgrant.Uploader
	Pub     events.Publisher
	// Audit is the JetStream connection a finished run publishes its
	// content-free audit record to. Production always sets it.
	Audit jetstream.JetStream
	// JS is the JetStream connection that holds the tenant's temporary
	// workspace bucket, read to deliver exports. Production sets it to the
	// same connection as Audit.
	JS jetstream.JetStream
	// Keys unwraps the workspace DEKs for the export upload. The store returns
	// plaintext; the raw sealed bytes are never read here.
	Keys keyring.KeyManager
	// Issuers is the accepted-app issuer registry. Every run step reads the
	// issuer's generation from it before doing anything; nil skips the check for
	// a legacy run or a test that does not configure one.
	Issuers IssuerRegistry
	// Records is the durable run-record store. When set, the run writes its
	// record at start and updates its state at the end.
	Records *runrecord.Store
	// Approvals is the approval state store. When set, every approval record
	// change goes through RunSignals/Transition (W3-2).
	Approvals ApprovalStore
	// ModelKeys resolves the per-app LiteLLM key and the keyed tenancy tag.
	// Nil is the legacy/test path (no key override, no metadata); production
	// always sets it, and an app with litellm_key_ref fails closed without it.
	ModelKeys ModelKeys
	// MCPKeys computes each MCP call's Idempotency-Key (R3 Task 16g):
	// modelkeys.Resolver in production. Nil refuses every MCP call.
	MCPKeys tools.MCPIdempotencyKeyer
	// AbandonKeys computes the MAC of the stuck-run sweep's Run/Abandon
	// idempotency key. Without it the sweep does nothing.
	AbandonKeys AbandonKeyer
	// Lander receives a held run awaiting approval. Nil uses the R3 noopLander;
	// R4 supplies LandRun.
	Lander Lander
}

// ApprovalStore is the read side of the approval state store the run polls
// while waiting for a decision. RunSignals is the only writer (W3-2).
type ApprovalStore interface {
	Get(ctx context.Context, key string) (approvalstate.Record, error)
}

// ModelKeys is the runtime's resolver for per-app model keys and the keyed
// tenancy tag. modelkeys.Resolver implements it.
type ModelKeys interface {
	ModelKey(ctx context.Context, ref string) (string, error)
	TenancyTag(ctx context.Context, app telemetry.AppName, tk tenancy.Key) (string, error)
}

// ServiceName pins the registered workflow name. A caller addresses "Run",
// not the Go type, so the name may not follow a rename of this struct.
func (w *RunWorkflow) ServiceName() string { return "Run" }

// runFailForTest, when set, can fail a run at a named step: "skills" (the
// approved-skill load, before the loop) or "exports" (the export delivery
// after it). Tests use it to reach exits that otherwise need a broken
// dependency.
var runFailForTest func(step string) error

// failBeforeLoop ends a run that failed terminally after its record was
// written and before its loop state exists: it frees the thread, finishes the
// record with failed and sends run_stopped with that same reason, then
// returns cause. Without it the record stayed running and the thread's
// active-run slot was never released.
func (w *RunWorkflow) failBeforeLoop(ctx restate.WorkflowContext, runID, attempt string, in RunInput, cause error) error {
	d := w.identityRun(ctx, runID, attempt, in)
	if err := completeThread(ctx, in.TenantKey, in.ThreadID, runID); err != nil {
		return err
	}
	if runFailForTest != nil {
		if err := runFailForTest("before-loop-failed"); err != nil {
			return err
		}
	}
	stopReason := runsignals.ReasonFailed
	won, err := d.setRunFinished(stopReason)
	if err != nil {
		return err
	}
	if !won {
		// Whoever moved the record emitted its run_stopped; adopt it.
		return d.adoptRecorded(cause)
	}
	if err := d.emitRunStopped(stopReason); err != nil {
		return err
	}
	return cause
}

// recordAbandoned reads the run record's abandoned mark directly, outside the
// journal, with a short timeout. A failed read counts as not abandoned.
func (w *RunWorkflow) recordAbandoned(ctx context.Context, runID string, in RunInput) bool {
	if w.Records == nil || !appThreadInput(in) {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, appControlCheckTimeout)
	defer cancel()
	abandoned, err := w.Records.Abandoned(cctx, in.TenantKey, runID)
	return err == nil && abandoned
}

// identityRun is a durableRun holding only the run's identity, for the exits
// that happen before the loop's state exists.
func (w *RunWorkflow) identityRun(ctx restate.WorkflowContext, runID, attempt string, in RunInput) *durableRun {
	return &durableRun{
		ctx:             ctx,
		w:               w,
		attempt:         attempt,
		tenant:          in.Tenant,
		tenantKey:       in.TenantKey,
		user:            in.User,
		threadID:        in.ThreadID,
		runID:           runID,
		space:           in.Space,
		appName:         in.AppName,
		appThread:       appThreadInput(in),
		messageIAT:      in.MessageIAT,
		mjti:            in.MJTI,
		agent:           in.Agent,
		grant:           in.Grant,
		startedSettings: in.StartedSettings,
		effective:       in.StartedSettings,
		capabilities:    in.Capabilities,
	}
}

// putRunRecord writes the durable run record at start for an App run. Legacy
// runs have no App issuer and never take signed approvals, so they have no
// record. The write is journaled so a replay does not repeat it.
func (w *RunWorkflow) putRunRecord(ctx restate.WorkflowContext, runID string, in RunInput) error {
	if w.Records == nil || !appThreadInput(in) {
		return nil
	}
	rec := runrecord.Record{
		TenantKey: in.TenantKey,
		IssuerKey: tenancy.IssuerKeyFor(in.StartedSettings.Iss),
		AT:        in.ThreadID,
		MJTI:      in.MJTI,
		Space:     in.Space,
		State:     runrecord.StateRunning,
	}
	if in.MessageIAT > 0 {
		rec.MaxEnd = appauth.MaxRunEnd(in.MessageIAT, in.StartedSettings, in.StartedSettings).Unix()
	}
	if _, err := restate.Run(ctx, func(rc restate.RunContext) (struct{}, error) {
		// The start time is read inside the step: only the step's (empty)
		// result is journaled, so the journal is unchanged and a replay does
		// not write it again.
		started := rec
		started.Started = time.Now().Unix()
		return struct{}{}, w.Records.Put(rc, runID, started)
	}); err != nil {
		return fmt.Errorf("agent: write run record: %w", err)
	}
	return nil
}

// setRunFinished moves the run record from running to finished and records
// reason, the reason of the run_stopped this run emits (empty for a normal
// finish or a hold), in the same journaled CAS. A run without a record, or a
// legacy run, has nothing to update.
func (d *durableRun) setRunFinished(reason string) (bool, error) {
	if d.w.Records == nil || !d.appThread {
		return true, nil
	}
	won, err := restate.Run(d.ctx, func(rc restate.RunContext) (bool, error) {
		won, err := d.w.Records.SetFinished(rc, d.tenantKey, d.runID, runrecord.StateRunning, reason)
		if err == nil && runFailForTest != nil {
			// A test loses the result after the write applied.
			if herr := runFailForTest("finish-cas-applied"); herr != nil {
				return false, herr
			}
		}
		return won, err
	})
	if err != nil {
		return false, fmt.Errorf("agent: update run record: %w", err)
	}
	return won, nil
}

// setRunCancelled moves the run record from the from state to cancelled and
// records reason, run_stopped's reason, in the same journaled CAS. A run
// without a record, or a legacy run, has nothing to update and counts as won.
func (d *durableRun) setRunCancelled(from, reason string) (bool, error) {
	if d.w.Records == nil || !d.appThread {
		return true, nil
	}
	won, err := restate.Run(d.ctx, func(rc restate.RunContext) (bool, error) {
		won, err := d.w.Records.SetCancelled(rc, d.tenantKey, d.runID, from, reason)
		if err == nil && runFailForTest != nil {
			// A test loses the result after the write applied.
			if herr := runFailForTest("cancel-cas-applied"); herr != nil {
				return false, herr
			}
		}
		return won, err
	})
	if err != nil {
		return false, fmt.Errorf("agent: update run record: %w", err)
	}
	return won, nil
}

// cancelledStopReason is run_stopped's reason for this cancelled run: the
// reason a canceller's Transition already emitted (stored on the approval and
// set by the hold path), else policy for an operator's kill switch, else
// cancelStopReason's journaled answer, read once and reused.
func (d *durableRun) cancelledStopReason() (string, error) {
	if d.cancelReason != "" {
		return d.cancelReason, nil
	}
	if d.operatorStopped {
		// An operator's kill switch is a policy stop (outcome stopped),
		// not a cancel: such a run still lands (ruling on P-1).
		return runsignals.ReasonPolicy, nil
	}
	reason, err := d.cancelStopReason()
	if err != nil {
		return "", err
	}
	d.cancelReason = reason
	return reason, nil
}

// Run executes the loop, publishes the run's lifecycle events, archives the
// thread's workspace and completes the Thread object. The sandbox is not
// destroyed: it belongs to the thread and expires on its own idle or maximum
// lifetime.
func (w *RunWorkflow) Run(ctx restate.WorkflowContext, in RunInput) (result RunOutput, retErr error) {
	runID := restate.Key(ctx)
	if err := w.validate(runID, in); err != nil {
		return RunOutput{}, err
	}
	in.AppName = runAppName(in)
	correlation := runCorrelationID(in, runID)
	if correlation == runID {
		// A legacy run correlates by its run id, which leaves on DEBUG log
		// lines only (R3 Task 16h).
		ctx = restate.WrapContext(ctx, telemetry.WithRunIDCorrelation(ctx, correlation))
	} else {
		ctx = restate.WrapContext(ctx, telemetry.WithCorrelation(ctx, correlation))
	}
	attempt := invocationAttempt(ctx)
	// Our own hop is trusted: the request's span is the parent. A missing or
	// malformed value leaves whatever context Restate supplied.
	ctx = restate.WrapContext(ctx, telemetry.WithTraceContext(ctx, in.TraceContext))
	runCtx, runSpan := agentTracer().Start(ctx, "run", trace.WithAttributes(runSpanAttrs(runID, correlation, attempt, in)...))
	ctx = restate.WrapContext(ctx, runCtx)
	// The SDK's own lines for this invocation (its completion or failure) are
	// logged on its base context; bind the run's ids so they carry them too.
	telemetry.BindLogScope(ctx)
	idAttrs := runLogAttrs(runID, in)
	runLog(ctx, ctx, "run started", idAttrs...)
	runStartedAt := time.Now()
	defer func() {
		outcome := runOutcome(result.StopReason, retErr)
		runSpan.SetAttributes(attribute.String(telemetry.AttrOutcome, string(outcome)))
		if retErr != nil && !errors.Is(retErr, errCancelled) {
			runSpan.SetStatus(codes.Error, "error")
		}
		runSpan.End()
		// A transient fault is retried; only a finished attempt is a run.
		if retErr == nil || restate.IsTerminalError(retErr) {
			m := telemetry.Metrics()
			m.Runs.Add(ctx, outcome, in.AppName)
			m.RunDuration.Record(ctx, outcome, in.AppName, time.Since(runStartedAt))
			runLog(ctx, ctx, "run finished", append(slices.Clip(idAttrs), slog.String(telemetry.AttrOutcome, string(outcome)))...)
		} else {
			runLog(ctx, ctx, "run attempt failed; Restate retries it", idAttrs...)
		}
	}()

	if w.Records != nil && appThreadInput(in) {
		// Cancel's tenant check needs the owner before the first external
		// record write, not only once the run has reached its main loop.
		restate.Set(ctx, stateAbandon, abandonInfo{
			TenantKey: in.TenantKey,
			ThreadID:  in.ThreadID,
			Binding:   w.identityRun(ctx, runID, attempt, in).signalBinding(),
		})
	}
	sandboxID := session.SandboxID(in.TenantKey, in.ThreadID)
	if !natsx.ValidID(sandboxID) {
		return RunOutput{}, restate.TerminalErrorf("sandbox id: %v", natsx.ErrInvalidID)
	}
	// The Cancel shared handler reads this to release an in-flight command.
	restate.Set(ctx, stateSandboxID, sandboxID)
	if runFailForTest != nil {
		if herr := runFailForTest("before-record"); herr != nil {
			return RunOutput{}, herr
		}
	}
	if err := w.putRunRecord(ctx, runID, in); err != nil {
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
	startLabel := labels.Label{}
	if appThreadInput(in) {
		parsed, err := labels.Parse(in.StartLabel.Level, in.StartLabel.Compartments)
		if err != nil {
			return RunOutput{}, w.failBeforeLoop(ctx, runID, attempt, in,
				restate.ToTerminalError(fmt.Errorf("agent: run start label: %w", err)))
		}
		startLabel = parsed
		// A App run's step budget is the thread's model_calls. A skill may still
		// raise the loop budget; effectiveSettings caps the calls it may take.
		maxSteps = min(maxSteps, int(in.StartedSettings.Limits.ModelCalls))
	}
	_, maxLifetime := session.Lifecycle()
	startedAt, err := journaledNow(ctx)
	if err != nil {
		return RunOutput{}, err
	}
	// The token names the approved skill versions; fetch and verify them before
	// the run can activate anything. Without a source the configured catalogue
	// is restricted to the token's names. The source caches by hash, so a retry
	// of this handler (or a later turn) does not depend on the URL still working.
	// The fetch is not deterministic, so its verdict is journaled first: a
	// load that failed on the first attempt fails on every replay (the run
	// already journaled its failure path), and one that succeeded is only
	// re-done on a replay, where a failure is retried rather than taken as a
	// failed load.
	// The verdict also holds the loaded set's identity (each skill's name, its
	// approved hash and the digest of its files), so a replay runs with
	// exactly that set or not at all. The control scope (d.skillRefs) comes
	// from in.Skills, the token's approved refs in the journaled run input.
	var (
		runSkills      *skills.Catalog
		skillsVerified bool
		skillsLoaded   bool
	)
	verdict, err := restate.Run(ctx, func(rc restate.RunContext) (skillVerdict, error) {
		catalog, verified, lerr := w.loadSkills(rc, in)
		var loaded []journaledSkill
		if lerr == nil {
			loaded, lerr = catalogIdentity(catalog, in.Skills)
		}
		if errors.Is(lerr, skills.ErrLoadBusy) {
			// This node's skill-load memory budget is full: local and
			// transient. Restate retries the step; nothing is journaled.
			return skillVerdict{}, fmt.Errorf("agent: load approved skills: %w", lerr)
		}
		if lerr != nil {
			return skillVerdict{Failure: "agent: load approved skills: " + lerr.Error()}, nil
		}
		runSkills, skillsVerified, skillsLoaded = catalog, verified, true
		return skillVerdict{Skills: loaded}, nil
	})
	if err != nil {
		return RunOutput{}, err
	}
	if verdict.Failure != "" {
		return RunOutput{}, w.failBeforeLoop(ctx, runID, attempt, in, restate.ToTerminalError(errors.New(verdict.Failure)))
	}
	if !skillsLoaded {
		// A replay of a journaled success: load again, and accept only the
		// journaled set (same names, approved hashes and files). A failure or
		// a different set is transient: Restate retries the invocation. Each
		// one is counted and logged. Nothing may be journaled here (the
		// journal already holds what followed the load), so a run whose
		// reload never works is ended by Abandon from the stuck-run sweep;
		// once it has, this invocation ends without doing work.
		// No early return here even for an abandoned run: this is a replay,
		// and ending the handler before the journal's next entry is a journal
		// mismatch. The journaled checks that follow stop it at its first
		// live step.
		runSkills, skillsVerified, err = w.reloadSkills(ctx, in, verdict.Skills)
		if err != nil {
			// An abandoned run's stuck replay is expected to keep failing
			// until its retry policy kills it: it is neither counted nor
			// logged, so it does not inflate skill_source errors. The read is
			// not journaled; a failed read counts the failure.
			if !w.recordAbandoned(ctx, runID, in) {
				telemetry.Metrics().DependencyErrors.Add(ctx, telemetry.DependencySkillSource)
				slog.Warn(skillReloadFailedLog)
			}
			return RunOutput{}, err
		}
	}
	if runFailForTest != nil {
		if herr := runFailForTest("after-skills"); herr != nil {
			return RunOutput{}, herr
		}
	}

	// The caller owns the history, so the run starts at the highest level any
	// submitted message carries, and never below the level the app's token
	// assigned. The event tells a viewer before any data moves.
	label := highestLabel(w.historyLabel(in.History), in.Label)
	if appThreadInput(in) {
		// The App start label is the joined label of the message's inputs and
		// the thread; it is what the ceiling is checked against.
		label = startLabel.Level
	}
	d := &durableRun{
		ctx:             ctx,
		w:               w,
		attempt:         attempt,
		tenant:          in.Tenant,
		tenantKey:       in.TenantKey,
		user:            in.User,
		threadID:        in.ThreadID,
		runID:           runID,
		model:           w.runModel(in),
		label:           label,
		space:           in.Space,
		appName:         in.AppName,
		keyRef:          in.LiteLLMKeyRef,
		roles:           append([]string(nil), in.Roles...),
		skills:          runSkills,
		skillsVerified:  skillsVerified,
		skillRefs:       appSkillRefs(in.Skills),
		claims:          tokenClaimsOf(in),
		sandboxID:       sandboxID,
		image:           image,
		defaultImage:    image,
		files:           in.Files,
		idleTimeout:     w.effectiveIdleTimeout(in.IdleTimeout, 0),
		maxLifetime:     maxLifetime,
		requested:       in.IdleTimeoutSet,
		startedAt:       startedAt,
		exported:        make(map[string]bool),
		staged:          stagedPaths(in.Files),
		outputGrant:     in.OutputGrant,
		outputs:         w.Outputs,
		restoredSeen:    false,
		applied:         make(map[string]bool),
		active:          make(map[string]bool),
		maxSteps:        maxSteps,
		appThread:       appThreadInput(in),
		messageIAT:      in.MessageIAT,
		mjti:            in.MJTI,
		agent:           in.Agent,
		grant:           in.Grant,
		runLabel:        startLabel,
		startedSettings: in.StartedSettings,
		effective:       in.StartedSettings,
		capabilities:    in.Capabilities,
		transcript:      append([]llm.Message(nil), withFileNote(in, untrustedHistory(in.History))...),
	}
	// A run abandoned while it could not get this far (a replay whose skill
	// reload kept failing) stops here, before its first event.
	if abandoned, aerr := d.checkAbandoned(); aerr != nil {
		return RunOutput{}, aerr
	} else if abandoned {
		return RunOutput{}, errAbandoned
	}
	if err := d.publish(events.RunStarted, correlation, runStarted{
		Label: label,
		User:  in.User,
		Space: in.Space,
	}); err != nil {
		return RunOutput{}, err
	}
	// Runs are tracked under the empty tool name so a `runs` switch can reach
	// this invocation through its existing Cancel handler.
	doneRun := processInflight.Track(d.tenantKey.String(), "", d.runID, "", nil)
	defer doneRun()

	var out LoopOutput
	history := withFileNote(in, untrustedHistory(in.History))
	// heldMessages answer a continuation's held assistant turn; they lead the
	// run's new messages so the app's transcript stays well formed (§9a.7).
	var heldMessages []llm.Message
	err = d.checkRunStart()
	if err == nil && in.Continuation != nil && d.startStopReason() == "" {
		// A continuation claims and runs the held action only after the run
		// start checks passed; it then carries on from the held transcript,
		// which is already in its untrusted form.
		history, heldMessages, err = d.continueHeld(in.Continuation)
	}
	if err == nil {
		if reason := d.startStopReason(); reason != "" {
			// The thread's policy refuses this run's model before any call.
			out.StopReason = reason
		} else {
			out, err = Loop(d, LoopInput{
				System:   SystemPrompt(catalogList(runSkills), image, w.ImageTools[image]),
				Model:    d.model,
				Window:   w.contextWindow(d.model),
				History:  history,
				Tools:    w.Registry.Specs(),
				MaxSteps: maxSteps,
			})
		}
	}
	if len(heldMessages) > 0 {
		out.Messages = append(append([]llm.Message(nil), heldMessages...), out.Messages...)
	}
	if err == nil && out.StopReason != stopAwaitingApproval {
		// The finish boundary (§10a.4): a cancel accepted while the last
		// model call streamed ends the run cancelled, before it archives,
		// delivers exports or records a finish. A held run has already
		// landed; a cancel of it goes through the hold's own path.
		if cancelled, cerr := d.checkCancelled(); cerr != nil {
			err = cerr
		} else if cancelled {
			err = errCancelled
		}
	}
	if errors.Is(err, errAbandoned) || errors.Is(err, errRunEnded) {
		// Abandoned from outside, or ended elsewhere: end quietly, with no event, record write
		// or signal of this invocation's own.
		return RunOutput{}, err
	}
	if err != nil {
		if reason, stopped := stopReasonOf(err); stopped {
			// An app stop or control read failure at the run-start check is a
			// normal stopped outcome, not RUN_ERROR.
			out.StopReason = reason
			err = nil
		}
	}
	if err != nil {
		// A terminal error is our own bounded refusal (no sandbox capacity,
		// a sandbox that is not active). It will never succeed on retry, so it
		// ends the run as RUN_ERROR instead of looping forever. Anything else
		// is a transient fault: returning it lets Restate retry the run, and a
		// replayed run does not republish the events it already journaled.
		if !restate.IsTerminalError(err) {
			return RunOutput{}, err
		}
		if abandoned, aerr := d.checkAbandoned(); aerr != nil {
			return RunOutput{}, aerr
		} else if abandoned {
			return RunOutput{}, errAbandoned
		}
		cancelled := errors.Is(err, errCancelled)
		if cancelled {
			// An interrupted command leaves the sandbox alive; stop its work
			// and keep its files.
			if err := d.interrupt(); err != nil {
				return RunOutput{}, err
			}
		}
		// Every terminal run archives what it has, so the next run of the
		// thread keeps the files whether this one succeeded or not.
		if err := d.archive(); err != nil {
			return RunOutput{}, err
		}
		payload := runErrorMessage(err)
		if cancelled {
			// A cancelled run is not a failure the user should read as one.
			payload = errorEvent{Message: cancelledMessage}
		}
		// A failed run still clears the thread's active-run slot, or the
		// conversation could never start another run. The slot is released
		// BEFORE RUN_ERROR is published, so a client that sends its next
		// message on seeing the event finds the thread free.
		if err := d.completeThreadFenced(); err != nil {
			return RunOutput{}, err
		}
		// run_stopped's reason is decided before the record changes, so a
		// cancelled record carries it in the same CAS (a replayed cancel
		// re-enqueues run_stopped with it).
		stopReason := runsignals.ReasonFailed
		switch {
		case cancelled:
			reason, rerr := d.cancelledStopReason()
			if rerr != nil {
				return RunOutput{}, rerr
			}
			stopReason = reason
		case d.operatorStopped:
			stopReason = runsignals.ReasonPolicy
		}
		// The record carries the reason the run_stopped below sends. Only
		// the CAS winner sends it: a lost CAS means another writer ended the
		// run (a canceller, or the stuck-run sweep) and sent its own.
		var won bool
		var casErr error
		if cancelled {
			won, casErr = d.setRunCancelled(runrecord.StateRunning, stopReason)
		} else {
			won, casErr = d.setRunFinished(stopReason)
		}
		if casErr != nil {
			return RunOutput{}, casErr
		}
		if !won {
			if abandoned, aerr := d.checkAbandoned(); aerr != nil {
				return RunOutput{}, aerr
			} else if abandoned {
				return RunOutput{}, errAbandoned
			}
		}
		finishedAt, nowErr := journaledNow(ctx)
		if nowErr != nil {
			return RunOutput{}, nowErr
		}
		outcome := audit.OutcomeError
		if cancelled {
			outcome = audit.OutcomeCancelled
		}
		if err := w.publishAudit(ctx, d.auditRecord(outcome, finishedAt)); err != nil {
			return RunOutput{}, err
		}
		// A cancelled or failed run emits run_stopped (§17): its pending
		// approval is resolved first, then the final event is published, then
		// the signal is enqueued by a journaled call right after it.
		if won {
			if rerr := d.resolveOpenApproval(); rerr != nil {
				return RunOutput{}, rerr
			}
		}
		if err := d.publish(events.RunError, "", payload); err != nil {
			return RunOutput{}, err
		}
		if won {
			if serr := d.emitRunStopped(stopReason); serr != nil {
				return RunOutput{}, serr
			}
		}
		return RunOutput{}, err
	}

	// Nothing leaves the runtime for an abandoned run: no archive of the
	// shared sandbox, no export, no event, no record write, no signal.
	if abandoned, aerr := d.checkAbandoned(); aerr != nil {
		return RunOutput{}, aerr
	} else if abandoned {
		return RunOutput{}, errAbandoned
	}
	if err := d.archive(); err != nil {
		return RunOutput{}, err
	}
	if err := d.deliverExports(); err != nil {
		// A failed delivery is not a finished run: the app never received a
		// file it was promised. End the run the same way a terminal loop error
		// does, with the grant's own (URL-free) reason.
		deliveryErr := err
		payload := runErrorMessage(deliveryErr)
		if err := d.completeThreadFenced(); err != nil {
			return RunOutput{}, err
		}
		// One reason for the record and the run_stopped below.
		stopReason := runsignals.ReasonFailed
		won, err := d.setRunFinished(stopReason)
		if err != nil {
			return RunOutput{}, err
		}
		if !won {
			return RunOutput{}, d.adoptRecorded(restate.ToTerminalError(deliveryErr))
		}
		finishedAt, err := journaledNow(ctx)
		if err != nil {
			return RunOutput{}, err
		}
		if err := w.publishAudit(ctx, d.auditRecord(audit.OutcomeError, finishedAt)); err != nil {
			return RunOutput{}, err
		}
		if rerr := d.resolveOpenApproval(); rerr != nil {
			return RunOutput{}, rerr
		}
		if err := d.publish(events.RunError, "", payload); err != nil {
			return RunOutput{}, err
		}
		if serr := d.emitRunStopped(stopReason); serr != nil {
			return RunOutput{}, serr
		}
		// The delivery's own error, not the last step's (which was nil), and
		// terminal: RUN_ERROR and run_stopped are journaled, so a retry could
		// never end differently.
		if !restate.IsTerminalError(deliveryErr) {
			deliveryErr = restate.ToTerminalError(deliveryErr)
		}
		return RunOutput{}, deliveryErr
	}
	unexported := d.unexported()
	result = RunOutput{Final: out.Final, StopReason: out.StopReason, Messages: out.Messages}
	// Release the thread before announcing the end (see the error path).
	if err := d.completeThreadFenced(); err != nil {
		return RunOutput{}, err
	}
	// run_stopped's reason is decided once, here: the finishing CAS records
	// it and the signal below sends it (empty: a normal finish or a hold).
	stopReason, stopped := runStopReason(out.StopReason)
	if runFailForTest != nil {
		if herr := runFailForTest("before-finish"); herr != nil {
			return RunOutput{}, herr
		}
	}
	won, err := d.setRunFinished(stopReason)
	if err != nil {
		return RunOutput{}, err
	}
	if runFailForTest != nil {
		if herr := runFailForTest("after-finish"); herr != nil {
			return RunOutput{}, herr
		}
	}
	if !won {
		// Another writer ended the run first and sent its run_stopped (or,
		// for the stuck-run sweep, ended it quietly for this invocation):
		// adopt its outcome and emit nothing of our own.
		if err := d.adoptRecorded(nil); err != nil {
			return RunOutput{}, err
		}
		stopped = false
	}
	finishedAt, err := journaledNow(ctx)
	if err != nil {
		return RunOutput{}, err
	}
	auditOutcome := audit.OutcomeFinished
	refusalReason := ""
	switch out.StopReason {
	case stopAwaitingApproval:
		auditOutcome = audit.OutcomeAwaitingApproval
	case stopHoldStateTooLarge:
		auditOutcome = audit.OutcomeRefused
		refusalReason = stopHoldStateTooLarge
	}
	auditRec := d.auditRecord(auditOutcome, finishedAt)
	auditRec.RefusalReason = refusalReason
	if err := w.publishAudit(ctx, auditRec); err != nil {
		return RunOutput{}, err
	}
	newMessages := newMessagesFor(runID, label, out.Messages)
	if stopped {
		if err := d.resolveOpenApproval(); err != nil {
			return RunOutput{}, err
		}
	}
	if err := d.publish(events.RunFinished, "", finalPayload(out.Final, out.StopReason, unexported, d.artifacts, newMessages)); err != nil {
		return RunOutput{}, err
	}
	if stopped {
		// A stop from the closed list emits run_stopped right after the final
		// event; a normal finish and a hold emit none (§17).
		if err := d.emitRunStopped(stopReason); err != nil {
			return RunOutput{}, err
		}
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
	case in.TenantKey.IsZero():
		return restate.TerminalErrorf("tenant key: %v", tenancy.ErrInvalidKey)
	case in.User != "" && !natsx.ValidID(in.User):
		return restate.TerminalErrorf("user: %v", natsx.ErrInvalidID)
	case in.Space != "" && !natsx.ValidID(in.Space):
		return restate.TerminalErrorf("space: %v", natsx.ErrInvalidID)
	case !natsx.ValidID(in.ThreadID):
		return restate.TerminalErrorf("thread id: %v", natsx.ErrInvalidID)
	case !validRoles(in.Roles), !validSkillNames(in.Skills):
		// The gateway checked these already; a run started another way must not
		// carry a value the rest of the system cannot name.
		return restate.TerminalErrorf("run token claims are not valid identifiers")
	case in.MJTI != "" && !natsx.ValidID(in.MJTI):
		return restate.TerminalErrorf("mjti: %v", natsx.ErrInvalidID)
	case appThreadInput(in) && in.MessageIAT <= 0:
		return restate.TerminalErrorf("agent: App run input has no message iat")
	case appThreadInput(in) && in.StartedSettings.Limits.ModelCalls == 0:
		return restate.TerminalErrorf("agent: App run input has no settings")
	case appThreadInput(in) && in.StartLabel.Level == "":
		return restate.TerminalErrorf("agent: App run input has no start label")
	case in.Continuation != nil && (!appThreadInput(in) || len(in.History) != 0 || len(in.Files) != 0):
		return restate.TerminalErrorf("agent: a continuation is an App run with no history or files")
	case in.Continuation != nil && in.Continuation.validate() != nil:
		return restate.TerminalErrorf("agent: continuation: %v", in.Continuation.validate())
	case appThreadInput(in) && in.AppName.IsZero():
		// The gateway copies the verified issuer's registry name onto every
		// app run; without it the run could not be labelled or tagged.
		return restate.TerminalErrorf("agent: App run input has no app name")
	case w.LLM == nil, w.Registry == nil, w.Pub == nil:
		return restate.ToTerminalError(errors.New("agent: run workflow is missing a model client, registry or publisher"))
	case w.Model == "":
		return restate.TerminalErrorf("agent: no model configured")
	case !w.allows(w.runModel(in)):
		// The gateway checks the same list; refusing here as well keeps a
		// caller that bypasses the API from choosing an arbitrary model.
		return restate.TerminalErrorf("model not allowed: %s", w.runModel(in))
	}
	return nil
}

// allows reports whether model is on the workflow's allowlist. An empty list
// means the default is the only allowed model.
func (w *RunWorkflow) allows(model string) bool {
	if len(w.Models) == 0 {
		return model == w.Model
	}
	for _, m := range w.Models {
		if m == model {
			return true
		}
	}
	return false
}

// validRoles reports whether every role the token carried is an identifier.
// A role is a claim the runtime acts on (approver, admin), never a free-form
// job title, so an unrecognisable one is refused rather than ignored.
func validRoles(roles []string) bool {
	for _, role := range roles {
		if !natsx.ValidID(role) {
			return false
		}
	}
	return true
}

// validSkillNames reports whether every skill the token allows has a name the
// skill registry can address.
func validSkillNames(skills []authn.SkillRef) bool {
	for _, skill := range skills {
		if !natsx.ValidID(skill.Name) {
			return false
		}
	}
	return true
}

// skillNames returns the token's skill names, which is all a run needs from a
// SkillRef: the hash and URL belong to the fetch step, not the catalogue.
func skillNames(skills []authn.SkillRef) []string {
	names := make([]string, 0, len(skills))
	for _, skill := range skills {
		names = append(names, skill.Name)
	}
	return names
}

// runModel is the model this run uses: the input's choice, or the default.
func (w *RunWorkflow) runModel(in RunInput) string {
	if in.Model != "" {
		return in.Model
	}
	return w.Model
}

// effectiveIdleTimeout applies the precedence request > activated skill >
// platform default, then clamps the result to [1m, the platform maximum]. The
// maximum lifetime is deliberately not raisable here.
func (w *RunWorkflow) effectiveIdleTimeout(requested, skillSuggested time.Duration) time.Duration {
	switch {
	case requested > 0:
		return clampIdleTimeout(requested, w.idleTimeoutMax())
	case skillSuggested > 0:
		return clampIdleTimeout(skillSuggested, w.idleTimeoutMax())
	default:
		// The platform default is an operator setting, not a requester value:
		// a test or a deployment may run a shorter sandbox than a requester
		// could ask for.
		d, _ := session.Lifecycle()
		return d
	}
}

func (w *RunWorkflow) idleTimeoutMax() time.Duration {
	if w.IdleTimeoutMax > 0 {
		return w.IdleTimeoutMax
	}
	return defaultIdleTimeoutMax
}

// clampIdleTimeout bounds one idle timeout to the platform's range.
func clampIdleTimeout(d, maximum time.Duration) time.Duration {
	if maximum <= 0 {
		maximum = defaultIdleTimeoutMax
	}
	switch {
	case d < minIdleTimeout:
		return minIdleTimeout
	case d > maximum:
		return maximum
	default:
		return d
	}
}

// DeliveryExhausted is the shared handler ApprovalDelivery calls once its retry
// budget for an approval decision is spent. It resolves the approval's durable
// promise; the waiting run stops only when its record reads are also failing.
func (w *RunWorkflow) DeliveryExhausted(ctx restate.WorkflowSharedContext, in ApprovalDeliveryExhausted) error {
	runID := restate.Key(ctx)
	if !natsx.ValidID(runID) {
		return restate.TerminalErrorf("run id: %v", natsx.ErrInvalidID)
	}
	if !natsx.ValidID(in.ApprovalID) {
		return restate.TerminalErrorf("approval id: %v", natsx.ErrInvalidID)
	}
	promise := restate.Promise[*approvalDeliveryExhausted](ctx, approvalDeliveryExhaustedPromise(in.ApprovalID))
	resolved, err := promise.Peek()
	if err != nil {
		return fmt.Errorf("agent: approval delivery exhausted: %w", err)
	}
	if resolved != nil {
		return nil
	}
	if err := promise.Resolve(&approvalDeliveryExhausted{}); err != nil {
		return fmt.Errorf("agent: approval delivery exhausted: %w", err)
	}
	return nil
}

// errCancelTenant refuses a Run/Cancel whose tenant key is not the run's own:
// the same answer as a run that does not exist, and nothing changes.
var errCancelTenant = restate.ToTerminalError(errors.New("run not found"), restate.WithErrorCode(http.StatusNotFound))

// Cancel asks the run to stop. It resolves the durable cancel promise the loop
// peeks before every step, ends a HELD run (whose invocation has already ended,
// so nothing would see the promise) through cancelHeldRun, then releases a
// sandbox command that is waiting on a node so a long exec does not delay the
// stop. Cancelling twice is a no-op.
//
// in.TenantKey is the tenant key the caller holds the run under (R3 Task 16g):
// it is required, and a run that recorded its own tenant key (an App-thread
// run, in its abandon state) refuses another one before anything changes.
// A live legacy thread keeps no owner and is cancelled as before. Otherwise a
// missing record is not-found, including an aged-out held run named by the
// wrong tenant; records are read only under <tenant>.<run>, never by run id
// alone (R3 Task 16i).
func (w *RunWorkflow) Cancel(ctx restate.WorkflowSharedContext, in RunCancelInput) error {
	runID := restate.Key(ctx)
	if !natsx.ValidID(runID) {
		return restate.TerminalErrorf("run id: %v", natsx.ErrInvalidID)
	}
	if in.TenantKey.IsZero() || !natsx.ValidID(in.TenantKey.String()) {
		return restate.TerminalErrorf("tenant key: %v", natsx.ErrInvalidID)
	}
	owner, err := restate.Get[*abandonInfo](ctx, stateAbandon)
	if err != nil {
		return fmt.Errorf("agent: cancel: read the run's tenant: %w", err)
	}
	if owner != nil && owner.TenantKey != in.TenantKey {
		return errCancelTenant
	}
	sandboxID, err := restate.Get[string](ctx, stateSandboxID)
	if err != nil {
		return fmt.Errorf("agent: cancel: read sandbox id: %w", err)
	}
	// A live legacy run has no owner state but does have its sandbox state.
	// With neither, require a record under the signed tenant: a completed
	// app run's workflow state may have aged out while its held record lives on.
	recordRequired := owner == nil && !natsx.ValidID(sandboxID)
	if recordRequired && w.Records != nil {
		if err := w.checkCancelRecord(ctx, in.TenantKey, runID); err != nil {
			return err
		}
	}

	promise := restate.Promise[*cancelSignal](ctx, promiseCancel)
	resolved, err := promise.Peek()
	if err != nil {
		return fmt.Errorf("agent: cancel: %w", err)
	}
	if resolved == nil {
		if err := promise.Resolve(&cancelSignal{}); err != nil {
			return fmt.Errorf("agent: cancel: %w", err)
		}
	}
	// After the promise: a run still moving to held checks for the cancel
	// after its record CAS, so either it sees the promise or this sees held.
	if err := w.cancelHeldRun(ctx, in.TenantKey, runID, recordRequired); err != nil {
		return err
	}

	// Releasing an in-flight command runs on every call, not only the one that
	// resolved the promise: a retry after a failed assignment read must still
	// interrupt the exec, or the run would wait it out.
	if !natsx.ValidID(sandboxID) {
		// The run has not reached the sandbox yet; the resolved promise is
		// enough for the loop to stop at its next step.
		return nil
	}
	// The session cancels its running command inside the object: no command
	// id or signal name reaches this journal.
	if err := session.CancelCommand(ctx, sandboxID); err != nil {
		return fmt.Errorf("agent: cancel: %w", err)
	}
	return nil
}

// The stop reasons a App thread's settings give a run. limit_steps and
// limit_time are the contract's RunOutcome values; stopped is the fail-closed
// answer for a tightened ceiling or a model policy that allows nothing.
const (
	stopLimitSteps          = "limit_steps"
	stopLimitTime           = "limit_time"
	stopPolicy              = "stopped"
	stopRegistryPolicy      = "policy"
	stopRegistryUnavailable = "registry_unavailable"
	// stopDecisionDeliveryFailed is the contract's reason for a run whose
	// approval decision could not be delivered and whose record is unreadable.
	stopDecisionDeliveryFailed = "decision_delivery_failed"
	stopModelKeyUnavailable    = "model_key_unavailable"
	// stopAwaitingApproval is the RUN_FINISHED outcome of a held run that ended
	// awaiting approval (§9a).
	stopAwaitingApproval = "awaiting_approval"
	// stopHoldStateTooLarge refuses a hold whose sealed state would exceed the
	// held-state limit (never truncated).
	stopHoldStateTooLarge = "hold_state_too_large"
)

// appStop ends a run that a App limit refuses. The loop turns it into a normal
// run outcome rather than a failure, so the run still archives and completes.
type appStop struct{ reason string }

// Error implements error. It carries no settings value or person id.
func (e *appStop) Error() string { return "agent: run stopped by the App thread settings" }

// stopReason is the outcome the run reports.
func (e *appStop) stopReason() string { return e.reason }

// stopReasonOf reports whether err ends a run at a App limit, and with which
// outcome.
func stopReasonOf(err error) (string, bool) {
	var stopped interface{ stopReason() string }
	if errors.As(err, &stopped) {
		return stopped.stopReason(), true
	}
	return "", false
}

// effectiveSettings reads the thread's newest settings at a step boundary and
// returns the stricter of the document the run started with and that one
// (§2.8). A tightening therefore applies from the next step and a loosening
// from the next run. The read is a journaled Restate call, so a replay sees the
// same document at the same step.
func (d *durableRun) effectiveSettings() (appauth.Settings, error) {
	if !d.appThread {
		return d.startedSettings, nil
	}
	newest, err := restate.Object[appauth.Settings](d.ctx, "Thread", ThreadKey(d.tenantKey, d.threadID), "Settings").
		Request(restate.Void{})
	if err != nil {
		return appauth.Settings{}, fmt.Errorf("agent: read thread settings: %w", err)
	}
	return appauth.Stricter(d.startedSettings, newest), nil
}

// CheckStep is the loop's step boundary on a App thread. It refuses the next
// step when a tightened setting is already exceeded: the label is above the
// ceiling, the model calls are spent, the active seconds are spent, or the
// run's maximum age has passed. done is the number of model calls already
// made. A legacy run has no boundary.
func (d *durableRun) CheckStep(done int) (string, error) {
	if !d.appThread {
		return "", nil
	}
	if reason, err := d.checkIssuerRegistry(); err != nil || reason != "" {
		return reason, err
	}
	effective, err := d.effectiveSettings()
	if err != nil {
		return "", err
	}
	d.effectiveCapabilities = appauth.EffectiveCapabilities(d.capabilities, appauth.Issuer{Capabilities: d.issuerCapabilities})
	// Holding needs both signals and landing in the effective set; a live thread
	// that lost either treats approval_hold_seconds as 0 (design §9a(1), §12.1).
	if !appauth.CapabilitiesAllowHold(d.effectiveCapabilities) {
		effective.ApprovalHoldSeconds = 0
	}
	d.effective = effective
	if !d.modelAllowed(effective.ModelPolicy) {
		// An empty policy allows no model, and neither does one whose class or
		// model list excludes this run's model. It must not be read as allow-all.
		return stopPolicy, nil
	}
	// currentLabel equals the message's start label until R4 raises it on reads.
	currentLabel := d.runLabel
	if !effective.Ceiling.Covers(currentLabel) {
		return stopPolicy, nil
	}
	if done >= int(effective.Limits.ModelCalls) {
		return stopLimitSteps, nil
	}
	now, err := journaledNow(d.ctx)
	if err != nil {
		return "", err
	}
	if d.activeElapsed(now) >= time.Duration(effective.Limits.Seconds)*time.Second {
		return stopLimitTime, nil
	}
	if !now.Before(appauth.MaxRunEnd(d.messageIAT, d.startedSettings, effective)) {
		return stopLimitTime, nil
	}
	return "", nil
}

// modelAllowed reports whether this run's model satisfies a thread policy: the
// deployment must have classified it, its class must be allowed, and, when
// allowed_models names any, the model must be on that list. A model with no
// class, or with a class token the policy does not name, is refused.
func (d *durableRun) modelAllowed(policy appauth.ModelPolicy) bool {
	class, ok := d.w.ModelClasses[d.model]
	if !ok {
		return false
	}
	var contractClass string
	switch class {
	case ModelClassLocal:
		contractClass = "MODEL_CLASS_LOCAL"
	case ModelClassPublic:
		contractClass = "MODEL_CLASS_PUBLIC"
	default:
		return false
	}
	if !slices.Contains(policy.AllowedClasses, contractClass) {
		return false
	}
	if len(policy.AllowedModels) > 0 && !slices.Contains(policy.AllowedModels, d.model) {
		return false
	}
	return true
}

// startStopReason is the run-start enforcement of the thread's model policy.
// It uses the settings the run started with; CheckStep re-checks the newest at
// every step boundary. A legacy run has no policy.
func (d *durableRun) startStopReason() string {
	if !d.appThread {
		return ""
	}
	if !d.modelAllowed(d.effective.ModelPolicy) {
		return stopPolicy
	}
	return ""
}

// activeElapsed is the run's age less the time it spent waiting for people.
// limits.seconds excludes approval waits; MaxRunEnd does not.
func (d *durableRun) activeElapsed(now time.Time) time.Duration {
	elapsed := now.Sub(d.startedAt) - d.approvalWait
	if elapsed < 0 {
		return 0
	}
	return elapsed
}

// BudgetStopReason reports how a App run that used its model_calls ended. A
// run stopped by a smaller deployment budget, or a legacy run, returns "" and
// keeps the loop's max_steps.
func (d *durableRun) BudgetStopReason(done int) string {
	if d.appThread && done >= int(d.effective.Limits.ModelCalls) {
		return stopLimitSteps
	}
	return ""
}

// nextEvent builds the next run event envelope. EventID is drawn from
// restate.UUID outside any Run step so a replay reproduces it; cause is the id
// of the causing event, defaulting to the previous event when empty. It updates
// lastEventID.
func (d *durableRun) nextEvent(t events.Type, cause string) events.Event {
	if cause == "" {
		cause = d.lastEventID
	}
	id := restate.UUID(d.ctx).String()
	ev := events.Event{
		TenantKey:     d.tenantKey,
		RunID:         d.runID,
		EventID:       id,
		CorrelationID: d.correlationID(),
		CausationID:   cause,
		TraceID:       traceIDFromContext(d.ctx),
		Type:          t,
	}
	d.lastEventID = id
	return ev
}

// correlationID is the run's correlation id: the message token's mjti on a App
// thread, the run id otherwise.
func (d *durableRun) correlationID() string {
	if d.appThread && d.mjti != "" {
		return d.mjti
	}
	if d.runID != "" {
		return d.runID
	}
	return telemetry.CorrelationFrom(d.ctx)
}

// runCorrelationID computes the correlation id for a run before durableRun exists.
func runCorrelationID(in RunInput, runID string) string {
	if appThreadInput(in) && in.MJTI != "" {
		return in.MJTI
	}
	return runID
}

// runAppName is the run's app label: the registry name the gateway copied
// for an app run (validate refuses one without), and the reserved legacy label
// for a legacy run-token run, which may predate the label. No run records a
// metric with an empty app. TODO(R3 Task 12): the legacy branch goes with the
// legacy path.
func runAppName(in RunInput) telemetry.AppName {
	if in.AppName.IsZero() && !appThreadInput(in) {
		return telemetry.LegacyAppName()
	}
	return in.AppName
}

// appThreadInput reports whether the run belongs to an app thread: every such
// thread carries verified settings, while a legacy run leaves StartedSettings
// zero.
func appThreadInput(in RunInput) bool {
	return in.StartedSettings.Iss != "" || in.StartedSettings.Version != 0
}

// traceIDFromContext returns the hex trace id of ctx's span, or "" when tracing
// is off.
func traceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return ""
	}
	return sc.TraceID().String()
}

// runLog writes one content-free run line through the invocation's logger, so
// a line already written by an earlier attempt is not repeated while the SDK
// replays the journal. logCtx supplies the trace, span and correlation ids; the
// attrs must be allow-listed ids or enums, never content.
//
// The line is written once, at INFO, without the run id and at_ thread key
// (R3 Task 16h: they leave on DEBUG lines only; the INFO line correlates
// through trace_id and correlation_id). Only when DEBUG is enabled is a
// second, DEBUG line written with just the ids.
func runLog(logCtx context.Context, rc restate.Context, msg string, attrs ...slog.Attr) {
	var ids, rest []slog.Attr
	for _, a := range attrs {
		if runIDLogKeys[a.Key] {
			ids = append(ids, a)
			continue
		}
		rest = append(rest, a)
	}
	l := rc.Log()
	l.LogAttrs(logCtx, slog.LevelInfo, msg, rest...)
	if len(ids) > 0 && l.Enabled(logCtx, slog.LevelDebug) {
		l.LogAttrs(logCtx, slog.LevelDebug, msg, ids...)
	}
}

// runIDLogKeys are runLogAttrs' id keys: the run id and the at_ thread key.
var runIDLogKeys = map[string]bool{"run": true, "at": true}

// runLogAttrs identifies a run in its log lines: the run id and, for a App
// thread, its derived at_ key. A legacy thread id is client-chosen and stays
// out, as on the run span.
func runLogAttrs(runID string, in RunInput) []slog.Attr {
	attrs := []slog.Attr{slog.String("run", runID)}
	if appThreadInput(in) {
		attrs = append(attrs, slog.String("at", in.ThreadID))
	}
	if !in.AppName.IsZero() {
		attrs = append(attrs, slog.String("app", in.AppName.String()))
	}
	return attrs
}

// runSpanAttrs are the attributes the run span carries. A legacy thread's id is
// client-chosen, so only a App thread's derived at_ key is exported.
func runSpanAttrs(runID, correlation, attempt string, in RunInput) []attribute.KeyValue {
	attrs := []attribute.KeyValue{
		attribute.String(telemetry.AttrRunID, runID),
		attribute.String(telemetry.AttrCorrelationID, correlation),
	}
	if appThreadInput(in) {
		attrs = append(attrs, attribute.String(telemetry.AttrThread, in.ThreadID))
	}
	if !in.AppName.IsZero() {
		attrs = append(attrs, attribute.String(telemetry.AttrApp, in.AppName.String()))
	}
	if attempt != "" {
		attrs = append(attrs, attribute.String(telemetry.AttrAttempt, attempt))
	}
	return attrs
}

// runOutcome maps one terminal attempt onto the metric and span outcome.
func runOutcome(stopReason string, err error) telemetry.Outcome {
	switch {
	case err != nil && errors.Is(err, errCancelled):
		return telemetry.OutcomeCancelled
	case err != nil:
		return telemetry.OutcomeFailed
	}
	switch stopReason {
	case "", "final":
		return telemetry.OutcomeFinal
	case stopLimitSteps:
		return telemetry.OutcomeLimitSteps
	case stopLimitTime:
		return telemetry.OutcomeLimitTime
	case stopAwaitingApproval:
		return telemetry.OutcomeAwaitingApproval
	case stopHoldStateTooLarge:
		// The refusal reason is recorded on agentruntime.app.refusals; the run
		// outcome remains stopped.
		return telemetry.OutcomeStopped
	default:
		return telemetry.OutcomeStopped
	}
}

// invocationAttempt identifies Restate's invocation attempt. A numeric attempt
// header wins when the runtime sends one; otherwise the per-attempt Restate span
// in the extracted trace context is the identifier, so a retry is still
// distinguishable from the attempt it replaces.
func invocationAttempt(ctx context.Context) string {
	if req, ok := ctx.(interface{ Request() *restate.Request }); ok && req.Request() != nil {
		for key, values := range req.Request().AttemptHeaders {
			if len(values) == 0 || !strings.Contains(strings.ToLower(key), "attempt") {
				continue
			}
			if n, err := strconv.Atoi(strings.TrimSpace(values[0])); err == nil && n > 0 {
				return strconv.Itoa(n)
			}
		}
	}
	sc := trace.SpanContextFromContext(ctx)
	if sc.IsValid() && sc.IsRemote() {
		return sc.SpanID().String()
	}
	return ""
}

// stepSpanAttrs are the attributes of one run.step span.
func stepSpanAttrs(stepID, attempt string) []attribute.KeyValue {
	attrs := []attribute.KeyValue{attribute.String(telemetry.AttrStep, stepID)}
	if attempt != "" {
		attrs = append(attrs, attribute.String(telemetry.AttrAttempt, attempt))
	}
	return attrs
}

// toolSpanAttrs are the attributes of one tool.call span. The tool's
// model-facing name is exported only when it is one of the runtime's own tools
// and carries no id; any other tool (an MCP tool's qualified name embeds a
// connection id, an unknown name is the model's free text) is described by its
// kind alone.
func toolSpanAttrs(stepID, name string, kind telemetry.ToolKind, attempt string) []attribute.KeyValue {
	attrs := []attribute.KeyValue{
		attribute.String(telemetry.AttrToolKind, string(kind)),
		attribute.String(telemetry.AttrStep, stepID),
	}
	if spanToolName(name, kind) {
		attrs = append(attrs, attribute.String(telemetry.AttrToolName, name))
	}
	if attempt != "" {
		attrs = append(attrs, attribute.String(telemetry.AttrAttempt, attempt))
	}
	return attrs
}

// exportableToolNames are the runtime's own tools, whose fixed names may be a
// span attribute. A tool not listed here is exported by its kind only.
var exportableToolNames = map[string]bool{
	"activate_skill":  true,
	"read_skill_file": true,
	"update_plan":     true,
	"bash":            true,
	"python":          true,
	"read_file":       true,
	"write_file":      true,
	"list_files":      true,
	"export_artifact": true,
	"web_search":      true,
	"fetch_url":       true,
}

// spanToolName reports whether a tool's name may be exported on its span: a
// registered builtin on the allow-list whose name contains no id.
func spanToolName(name string, kind telemetry.ToolKind) bool {
	return kind == telemetry.ToolKindBuiltin && exportableToolNames[name] && !telemetry.LooksLikeID(name)
}

// telemetryModelClass is the bounded metric label for a model.
func telemetryModelClass(class string) telemetry.ModelClass {
	switch class {
	case ModelClassLocal:
		return telemetry.ModelClassLocal
	case ModelClassPublic:
		return telemetry.ModelClassPublic
	default:
		return telemetry.ModelClassUnknown
	}
}

// telemetryToolKind maps a tool onto the bounded tool_kind label. A tool the
// registry does not know is other; the runtime's local and sandbox tools are
// builtin.
func telemetryToolKind(tool tools.Tool, ok bool) telemetry.ToolKind {
	if !ok {
		return telemetry.ToolKindOther
	}
	switch tool.Kind() {
	case tools.KindLocal, tools.KindSandbox:
		return telemetry.ToolKindBuiltin
	case tools.KindMCP:
		return telemetry.ToolKindMCP
	default:
		return telemetry.ToolKindOther
	}
}

// publishEvent writes an event inside a Restate step, so a replay does not
// publish it again.
func (d *durableRun) publishEvent(ev events.Event) error {
	return restate.RunVoid(d.ctx, func(rc restate.RunContext) error {
		return d.w.Pub.Publish(rc, ev)
	})
}

// publish builds and journals one run-level event.
func (d *durableRun) publish(t events.Type, cause string, payload any) error {
	raw, err := encodePayload(payload)
	if err != nil {
		return fmt.Errorf("agent: encode %s: %w", t, err)
	}
	ev := d.nextEvent(t, cause)
	ev.Payload = raw
	return d.publishEvent(ev)
}

// durableRun is the Durable the loop drives. Each method is one journaled
// step.
type durableRun struct {
	ctx restate.WorkflowContext
	// cancelPromise is the run's one handle on its cancel promise, made on
	// first use: making a handle journals a get of the promise, so every
	// check and wait shares this one.
	cancelPromise restate.DurablePromise[*cancelSignal]
	w             *RunWorkflow
	tenant        string
	tenantKey     tenancy.Key
	user          string
	threadID      string
	runID         string
	sandboxID     string
	image         string
	// lastEventID is the most recently built event's id; lastStepFinished is
	// the last STEP_FINISHED (or RUN_STARTED) event id. Together they carry
	// the spec §4.3 causation chain across journaled steps.
	lastEventID      string
	lastStepFinished string
	lastStepStarted  string
	// stepSpan is the current model step's span context, so a tool.call span
	// nests under the step that produced it.
	stepSpan trace.SpanContext
	// attempt identifies Restate's invocation attempt on every span.
	attempt string
	// defaultImage is the deployment's image, used when no activated skill
	// declares one.
	defaultImage string
	files        []proto.StageFile

	// model is fixed for the run; label is the data classification its tools
	// receive. tokensUsed is the last completion's prompt plus completion
	// tokens, which is what the next tool call reports.
	model      string
	label      string
	tokensUsed int
	// appName and keyRef are the verified issuer's registry name and optional
	// model-key reference, fixed for the run.
	appName telemetry.AppName
	keyRef  string
	// space and roles are the verified token's, carried into the audit record.
	// skills is this run's catalogue: exactly the token's skills, fetched and
	// hash-verified through SkillSource when one is configured, otherwise
	// intersected with the configured catalogue.
	space          string
	roles          []string
	skills         *skills.Catalog
	skillsVerified bool
	// skillRefs are the token's skills with their pinned hashes, for
	// app-control version stops.
	skillRefs []appcontrols.SkillRef
	// claims is the run token's identity as an internal tool call sees it, or
	// nil when the run was started without one. It carries no skill URL.
	claims *toolctx.TokenClaims

	// audit accumulates the run's content-free record.
	audit auditState

	idleTimeout time.Duration
	maxLifetime time.Duration
	// requested is true when the message set an idle timeout explicitly, so a
	// skill's suggestion must not override it.
	requested bool
	startedAt time.Time

	// sandboxUsed is set once a sandbox tool has been invoked, so the run
	// archives only a thread that has a sandbox.
	sandboxUsed bool
	// restoredSeen is set after the restore notice has been added once.
	restoredSeen bool
	// exported records the workspace paths this run exported, so the
	// RUN_FINISHED payload can name the ones it did not.
	exported map[string]bool
	// staged records the workspace paths the caller supplied in RunInput.Files.
	// They are present because staging wrote them during the run; they are not
	// files the agent created and must not appear as unexported work.
	staged map[string]bool
	// outputGrant is the app's presigned POST policy, or nil. artifacts is
	// what the app's storage accepted, in export order.
	outputGrant *outputgrant.Grant
	outputs     *outputgrant.Uploader
	artifacts   []outputgrant.Artifact
	// applied records the switches whose control.applied event was published,
	// so each switch is announced once per run.
	applied map[string]bool
	// active records the skills this run activated, so a call to one of their
	// tools inherits the skill's stop.
	active map[string]bool
	// stagedGen is the sandbox generation every active skill's files were
	// staged into. A sandbox tool call that finds a different generation (a
	// new, restored or switched sandbox) stages them again first.
	stagedGen int
	// activation is the image change an activate_skill call made before it
	// staged its files, read back by recordTool.
	activation *skillActivation
	// maxSteps is the run's step limit: the deployment's, raised by an
	// activated skill's x-runtime.max-steps. The loop reads it through
	// StepBudget after every step.
	maxSteps int

	// App thread settings. appThread is false for a legacy run, whose limits
	// stay the deployment's. startedSettings is the verified document the run
	// began with and effective is the stricter-of view for the step in
	// progress; both are read through effectiveSettings.
	appThread  bool
	messageIAT int64
	mjti       string
	// runLabel is the run's current label, which the ceiling is checked
	// against. It equals the message's start label until R4 raises it on reads.
	runLabel        labels.Label
	startedSettings appauth.Settings
	effective       appauth.Settings
	// capabilities is the thread's snapshot and issuerCapabilities is the
	// current issuer entry's capabilities, read at the last step boundary. Their
	// intersection is the effective set (design §12.2).
	capabilities          map[appauth.Capability]appauth.Endpoint
	issuerCapabilities    map[appauth.Capability]appauth.Endpoint
	effectiveCapabilities map[appauth.Capability]appauth.Endpoint
	// approvals counts the requests this run has asked, and approvalWait is
	// the time spent waiting for people, which limits.seconds excludes.
	approvals    int
	approvalWait time.Duration
	// transcript is the conversation so far (caller history plus this run's
	// assistant and tool messages), kept for the sealed held state (§9a).
	transcript []llm.Message
	// registryGeneration is the last generation a step read from the issuer
	// registry. It is journaled with the step decision.
	registryGeneration uint64
	// agent and grant are the message token's claims, copied into the run's
	// call tokens (§2.5).
	agent, grant string
	// pendingRequest is the approval_requested signal of the approval being
	// created, and lastApprovalID the last approval this run asked; the final
	// step resolves it before run_stopped (W4-1).
	pendingRequest *runsignals.Signal
	lastApprovalID string
	// operatorStopped marks a run an operator's runs or model kill switch
	// ended at a decision point; its run_stopped reason is policy.
	operatorStopped bool
	// cancelReason memoizes cancelledStopReason's journaled answer, so the
	// hold path and the final step record and emit the same reason.
	cancelReason string
	// heldDecision is a continuation's decision on its held call, applied by
	// Tool instead of a new approval request (§9a.7).
	heldDecision *heldDecision
	// heldAttempted is set once the held call's tool was invoked.
	heldAttempted bool
}

// skillActivation is what choosing an activated skill's image changed: the
// image before it, and whether an active sandbox of another image is replaced.
type skillActivation struct {
	previous string
	notice   bool
}

// Model journals one model completion and its event stream. The retry budget
// is bounded: without it a LiteLLM outage would be retried forever and the
// Thread would stay locked. When the budget is exhausted Restate returns a
// terminal error, which Run turns into RUN_ERROR.
func (d *durableRun) Model(stepID string, req llm.CompletionRequest) (llm.Completion, error) {
	// checkModelStep checks for a cancel first (the cancel promise included).
	if err := d.checkModelStep(); err != nil {
		return llm.Completion{}, err
	}
	hidden, err := d.hiddenTools(stepID)
	if err != nil {
		return llm.Completion{}, err
	}
	req.Tools = withoutTools(req.Tools, hidden)
	// The step's event ids are drawn here, outside the Run step, and handed to
	// StreamModelStep so a retried attempt reuses them.
	startedID := restate.UUID(d.ctx).String()
	finishedID := restate.UUID(d.ctx).String()
	cause := d.lastStepFinished
	if cause == "" {
		cause = d.lastEventID
	}
	meta := StepMeta{
		TenantKey:      d.tenantKey,
		RunID:          d.runID,
		StepID:         stepID,
		CorrelationID:  d.correlationID(),
		CauseID:        cause,
		StepStartedID:  startedID,
		StepFinishedID: finishedID,
		TraceID:        traceIDFromContext(d.ctx),
	}
	stepCtx, stepSpan := agentTracer().Start(d.ctx, "run.step", trace.WithAttributes(stepSpanAttrs(stepID, d.attempt)...))
	defer stepSpan.End()
	d.stepSpan = stepSpan.SpanContext()
	stepAttrs := []slog.Attr{
		slog.String("run", d.runID),
		slog.String(telemetry.AttrStep, stepID),
	}
	if cause != "" {
		stepAttrs = append(stepAttrs, slog.String(telemetry.AttrCausationID, cause))
	}
	runLog(stepCtx, d.ctx, "run step started", stepAttrs...)
	stepStarted := time.Now()
	c, err := restate.Run(d.ctx, func(rc restate.RunContext) (llm.Completion, error) {
		// The per-app key and the tenancy tag are resolved inside the step, so
		// the key lives only in this attempt's request and never in the journal.
		callReq, err := d.authorizeModelCall(rc, req)
		if err != nil {
			return llm.Completion{}, err
		}
		c, err := StreamModelStep(trace.ContextWithSpan(rc, stepSpan), d.w.LLM, d.w.Pub, meta, callReq)
		var se *llm.StatusError
		if errors.As(err, &se) && se.Permanent() {
			// The request itself is wrong (e.g. a 400); retrying cannot help.
			return c, restate.ToTerminalError(err)
		}
		return c, err
	},
		restate.WithMaxRetryAttempts(modelMaxAttempts),
		restate.WithInitialRetryInterval(time.Second),
		restate.WithMaxRetryInterval(30*time.Second),
	)
	class := telemetryModelClass(d.w.ModelClasses[d.model])
	m := telemetry.Metrics()
	if modelKeyUnavailable(err) {
		// Fail closed (T-1): no call was sent, neither with the deployment key
		// nor without metadata.
		stepSpan.SetStatus(codes.Error, "error")
		m.ModelErrors.Add(d.ctx, d.appName, class, telemetry.ModelErrorKeyUnavailable)
		m.DependencyErrors.Add(d.ctx, telemetry.DependencyOpenBao)
		runLog(stepCtx, d.ctx, "run step finished", append(slices.Clip(stepAttrs), slog.String(telemetry.AttrOutcome, stopModelKeyUnavailable))...)
		return llm.Completion{}, &appStop{reason: stopModelKeyUnavailable}
	}
	if err != nil {
		stepSpan.SetStatus(codes.Error, "error")
		m.ModelCalls.Add(d.ctx, d.appName, telemetry.Model(d.model), class, telemetry.OutcomeError)
		m.ModelDuration.Record(d.ctx, d.appName, class, time.Since(stepStarted))
		m.ModelErrors.Add(d.ctx, d.appName, class, classifyModelError(err))
		m.DependencyErrors.Add(d.ctx, telemetry.DependencyLiteLLM)
		runLog(stepCtx, d.ctx, "run step finished", append(slices.Clip(stepAttrs), slog.String(telemetry.AttrOutcome, string(telemetry.OutcomeError)))...)
		return c, err
	}
	runLog(stepCtx, d.ctx, "run step finished", append(slices.Clip(stepAttrs), slog.String(telemetry.AttrOutcome, string(telemetry.OutcomeSuccess)))...)
	m.ModelCalls.Add(d.ctx, d.appName, telemetry.Model(d.model), class, telemetry.OutcomeSuccess)
	m.ModelDuration.Record(d.ctx, d.appName, class, time.Since(stepStarted))
	m.ModelTokens.Add(d.ctx, d.appName, class, telemetry.DirectionInput, int64(c.Usage.PromptTokens))
	m.ModelTokens.Add(d.ctx, d.appName, class, telemetry.DirectionOutput, int64(c.Usage.CompletionTokens))
	d.lastEventID = finishedID
	d.lastStepFinished = finishedID
	d.lastStepStarted = startedID
	d.tokensUsed = c.Usage.PromptTokens + c.Usage.CompletionTokens
	d.recordModel(c)
	d.transcript = append(d.transcript, c.Message)
	return c, nil
}

// codeModelKeyUnavailable is the terminal code of a model step refused because
// the app's model key or the tenancy-tag secret could not be read. Restate
// rebuilds a journaled failure from its code and message only, so the code is
// what survives a replay.
const codeModelKeyUnavailable restate.Code = 424

// errModelKeyUnavailable is the fixed refusal; it never carries a key, a tag
// or an OpenBao response.
var errModelKeyUnavailable = errors.New("agent: model key unavailable")

// modelKeyUnavailable reports whether err is the model step's key refusal.
func modelKeyUnavailable(err error) bool {
	te := restate.AsTerminalError(err)
	return te != nil && te.Code() == codeModelKeyUnavailable
}

// authorizeModelCall returns req with the app's model key (when its issuer
// entry names one) and the LiteLLM metadata {app, tenancy}. A key or tag that
// cannot be read refuses the call with a terminal codeModelKeyUnavailable:
// there is no fallback to the deployment key and no call without metadata.
// A workflow without ModelKeys (tests and legacy runs; production always sets
// it) sends no metadata and refuses an entry that names a key.
func (d *durableRun) authorizeModelCall(rc restate.RunContext, req llm.CompletionRequest) (llm.CompletionRequest, error) {
	refuse := func(cause error) (llm.CompletionRequest, error) {
		if cause != nil {
			// The resolver's error names no secret value; it is logged for the
			// operator and never returned.
			rc.Log().LogAttrs(rc, slog.LevelWarn, "model key unavailable", slog.String("run", d.runID), slog.String("err", cause.Error()))
		}
		return llm.CompletionRequest{}, restate.ToTerminalError(errModelKeyUnavailable, restate.WithErrorCode(codeModelKeyUnavailable))
	}
	if d.w.ModelKeys == nil {
		if d.keyRef != "" {
			return refuse(nil)
		}
		return req, nil
	}
	if d.keyRef != "" {
		key, err := d.w.ModelKeys.ModelKey(rc, d.keyRef)
		if err != nil || key == "" {
			return refuse(err)
		}
		req.APIKey = key
	}
	tag, err := d.w.ModelKeys.TenancyTag(rc, d.appName, d.tenantKey)
	if err != nil || tag == "" {
		return refuse(err)
	}
	req.Metadata = llm.Metadata{App: d.appName.String(), Tenancy: tag}
	return req, nil
}

// classifyModelError maps one failed model call onto the bounded model error
// kinds: timeout, rate_limited, upstream_5xx, refused.
func classifyModelError(err error) telemetry.ModelErrorKind {
	var se *llm.StatusError
	if errors.As(err, &se) {
		switch {
		case se.Code == 429:
			return telemetry.ModelErrorRateLimited
		case se.Code >= 500:
			return telemetry.ModelErrorUpstream5xx
		default:
			return telemetry.ModelErrorRefused
		}
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.As(err, &ne) && ne.Timeout() {
		return telemetry.ModelErrorTimeout
	}
	return telemetry.ModelErrorRefused
}

// context is the trusted context every tool call of this run carries. It is
// built from the run's own state, never from tool arguments.
func (d *durableRun) context() toolctx.Context {
	return toolctx.Context{
		Tenant:        d.tenant,
		User:          d.user,
		Thread:        d.threadID,
		Run:           d.runID,
		Model:         d.model,
		Label:         d.label,
		ContextWindow: d.w.contextWindow(d.model),
		TokensUsed:    d.tokensUsed,
		Claims:        d.claims,
	}
}

// appSkillRefs keeps each token skill's name and pinned hash for the
// app-control check. The URL never leaves the fetch step.
func appSkillRefs(refs []authn.SkillRef) []appcontrols.SkillRef {
	out := make([]appcontrols.SkillRef, 0, len(refs))
	for _, ref := range refs {
		out = append(out, appcontrols.SkillRef{Name: ref.Name, Hash: ref.Hash})
	}
	return out
}

// tokenClaimsOf narrows the run token's identity to what a tool call carries:
// the space (which may be empty, erratum E-4), the roles and the skill names.
// A skill's hash and URL stay behind, because a signed URL is a bearer
// credential and a tool context is a value that may be rendered.
func tokenClaimsOf(in RunInput) *toolctx.TokenClaims {
	names := make([]string, 0, len(in.Skills))
	for _, skill := range in.Skills {
		names = append(names, skill.Name)
	}
	return &toolctx.TokenClaims{
		Space:  in.Space,
		Roles:  append([]string(nil), in.Roles...),
		Skills: names,
	}
}

// Compact journals the context.compacted notice for a model step that had to
// drop earlier messages. It is a journaled step of its own, so a replay
// returns the recorded publication rather than publishing it again.
func (d *durableRun) Compact(stepID string, c ContextCompacted) error {
	_, err := d.publishStep(stepID, "", events.Custom, c)
	return err
}

// Tool journals one tool call. A local or MCP tool runs entirely inside a Run
// step; a sandbox tool runs outside it because its own calls to the
// SandboxSession object are already journaled by Restate.
func (d *durableRun) Tool(stepID string, call llm.ToolCall) (tools.Result, error) {
	// checkCancelled reads the cancel promise as well as the app records.
	if cancelled, err := d.checkCancelled(); err != nil {
		return tools.Result{}, err
	} else if cancelled {
		return tools.Result{}, errCancelled
	}
	var parent context.Context = d.ctx
	if d.stepSpan.IsValid() {
		parent = trace.ContextWithSpanContext(d.ctx, d.stepSpan)
	}
	tool, ok := d.w.Registry.Lookup(call.Name)
	toolKind := telemetryToolKind(tool, ok)
	toolCtx, toolSpan := agentTracer().Start(parent, "tool.call", trace.WithAttributes(toolSpanAttrs(stepID, call.Name, toolKind, d.attempt)...))
	defer toolSpan.End()
	env := tools.Env{
		Tenant:    d.tenant,
		TenantKey: d.tenantKey,
		RunID:     d.runID,
		StepID:    stepID,
		Skills:    d.skills,
		Events:    d.w.Pub,
		Context:   d.context(),
		MCP:       d.mcpAuth(),
	}
	startEvent, startErr := d.publishStep(stepID, d.lastStepStarted, events.ToolCallStart, toolStart{
		ToolCallID: call.ID,
		Name:       call.Name,
	})
	if startErr != nil {
		return tools.Result{}, startErr
	}
	// isHeld marks a continuation's held call: a stop it meets is a failed
	// re-check that ends the run, never a result the model reads.
	isHeld := d.heldDecision.matches(call)
	if content, stopped, err := d.checkToolCall(call); err != nil {
		return tools.Result{}, err
	} else if stopped {
		if isHeld {
			return tools.Result{}, &heldCallStopped{operator: operatorStopContent(content)}
		}
		return d.stoppedToolResult(stepID, startEvent.EventID, call, content)
	}

	var (
		result tools.Result
		err    error
	)
	level, targetArg := tools.ApprovalNone, ""
	if ok {
		level, targetArg = d.approvalPolicy(call.Name, tool)
	}
	// A tool that changes something outside the runtime waits for a person
	// before it runs. A denial is a result the model reads, not a Go error: the
	// run continues and the model can propose something else.
	approval := approvalOutcomeNone
	approved := true
	if held := d.takeHeldDecision(call); held != nil {
		// The continuation's gateway already moved the held approval to
		// decided; a reject never runs the tool, whatever its policy now.
		approval, approved = approvalOutcomeApproved, held.approved
		if !approved {
			approval = approvalOutcomeDenied
			result = tools.Result{IsError: true, Content: approvalDeniedResult}
		}
	} else if ok && level != tools.ApprovalNone {
		var denial string
		approval, denial, err = d.requestApproval(stepID, call, level, targetArg)
		if err != nil {
			return tools.Result{}, err
		}
		approved = approval == approvalOutcomeApproved
		if !approved {
			result = tools.Result{IsError: true, Content: denial}
		}
	}
	if approved {
		// A cancel or stop that landed while the approval was pending, or
		// after the run read the decision, applies before the approved action
		// runs: both checks are repeated after the decision, never only before
		// the wait. checkCancelled peeks at the run's cancel promise as well
		// as the app cancel record, so a promise-only cancel (CancelRun, an
		// operator's stop) is seen here too. A cancel that lands after this
		// check finds the action already started; it stops the run at the
		// next boundary.
		if cancelled, err := d.checkCancelled(); err != nil {
			return tools.Result{}, err
		} else if cancelled {
			return tools.Result{}, errCancelled
		}
		content, stopped, checkErr := d.checkToolCall(call)
		if checkErr != nil {
			return tools.Result{}, checkErr
		}
		if stopped && isHeld {
			return tools.Result{}, &heldCallStopped{operator: operatorStopContent(content)}
		}
		if stopped {
			result = tools.Result{IsError: true, Content: content}
		} else {
			if isHeld {
				// From here the held action may have taken effect: a later
				// failure consumes the held state instead of giving it back.
				d.heldAttempted = true
			}
			switch {
			case !ok:
				// An unknown tool is the model's mistake: the registry turns it into
				// an error result and the run continues. It still gets a start and a
				// result event, so a viewer shows what the model tried.
				result, err = d.w.Registry.Invoke(toolCtx, env, call)
			case tool.Kind() == tools.KindSandbox:
				// An activated skill's image is chosen before its files are
				// staged, so they land in the sandbox of that image rather than in
				// one the next call replaces.
				if call.Name == "activate_skill" {
					if err := d.chooseActivationImage(call); err != nil {
						return tools.Result{}, err
					}
				}
				sb := d.newSandbox()
				env.Sandbox = sb
				d.sandboxUsed = true
				d.noteSandbox(sb)
				var refused bool
				result, refused, err = d.restageSkills(sb)
				if err != nil {
					return tools.Result{}, err
				}
				if !refused {
					// A sandbox call is aborted by the session's OpInterrupt handler,
					// sent from outside the run; cancelling the local context would
					// only abandon the client side of a durable request.
					done := processInflight.Track(d.tenantKey.String(), call.Name, d.runID, d.sandboxID, nil)
					result, err = d.w.Registry.Invoke(toolCtx, env, call)
					done()
				}
				d.noteSandbox(sb)
				if err == nil && !result.IsError && call.Name == "activate_skill" {
					// The activated skill is staged in this sandbox, and so is
					// every skill active before it.
					if g, ok := sandboxGen(sb); ok && g > 0 {
						d.stagedGen = g
					}
				}
				if err == nil {
					if restored, ok := sb.(interface{ Restored() bool }); ok && restored.Restored() && !d.restoredSeen {
						result.Content = restorePrefix + result.Content
						d.restoredSeen = true
					}
				}
			case tool.Kind() == tools.KindLocal, tool.Kind() == tools.KindMCP:
				// A local tool and an MCP call both finish inside one journaled step.
				// For MCP that also covers the retry: a replay reuses the journaled
				// result, and a retry after a crash carries the same idempotency key.
				result, err = restate.Run(d.ctx, func(rc restate.RunContext) (tools.Result, error) {
					// Each attempt reads the abandoned mark first, so a tool
					// retrying past an abandon never acts again.
					if ferr := d.fenceAttempt(rc); ferr != nil {
						return tools.Result{}, ferr
					}
					if runFailForTest != nil {
						if herr := runFailForTest("tool-attempt"); herr != nil {
							return tools.Result{}, herr
						}
					}
					callCtx, cancel := context.WithCancel(trace.ContextWithSpan(rc, toolSpan))
					defer cancel()
					done := processInflight.Track(d.tenantKey.String(), call.Name, d.runID, "", cancel)
					defer done()
					res, invokeErr := d.w.Registry.Invoke(callCtx, env, call)
					if invokeErr != nil && callCtx.Err() != nil {
						// A switch cancelled the request. The operator check below
						// turns this into the switch's reason instead of a
						// transport failure.
						return tools.Result{IsError: true, Content: operatorAbortedResult}, nil
					}
					return res, invokeErr
				})
			default:
				return tools.Result{}, restate.TerminalErrorf("agent: tool %s has an unknown kind", call.Name)
			}
		}
	}
	if err != nil {
		return tools.Result{}, err
	}
	// A call aborted by a switch reports the operator's reason. The switch is
	// read after the abort, so a user /cancel - which resolves no switch - is
	// left to the cancellation path below.
	if result.IsError {
		result, err = d.operatorStopResult(call, result)
		if err != nil {
			return tools.Result{}, err
		}
	}
	kind := ""
	if ok {
		kind = string(tool.Kind())
	}
	d.recordToolUse(call.Name, kind, result.IsError, approval, string(level), level == tools.ApprovalDouble && approval == approvalOutcomeApproved)
	result, err = d.recordTool(call, result)
	if err != nil {
		return tools.Result{}, err
	}
	outcome := telemetry.OutcomeSuccess
	if result.IsError {
		outcome = telemetry.OutcomeError
		toolSpan.SetStatus(codes.Error, "error")
	}
	toolSpan.SetAttributes(attribute.String(telemetry.AttrOutcome, string(outcome)))
	telemetry.Metrics().ToolCalls.Add(d.ctx, d.appName, toolKind, outcome)
	// A cancelled run does not report the interrupted call as the tool's
	// answer: the model never continues, so the result would only be a stale
	// tool message on a viewer that stayed open.
	if err := d.stopIfCancelled(); err != nil {
		return tools.Result{}, err
	}

	if _, err := d.publishStep(stepID, "", events.ToolCallEnd, toolEnd{ToolCallID: call.ID}); err != nil {
		return tools.Result{}, err
	}
	if _, err := d.publishStep(stepID, startEvent.EventID, events.ToolCallResult, toolResult{
		ToolCallID: call.ID,
		Content:    result.Content,
		IsError:    result.IsError,
	}); err != nil {
		return tools.Result{}, err
	}
	d.appendToolMessage(call, result)
	return result, nil
}

// appendToolMessage keeps the run's transcript in step with the tool message
// the loop will add to its own output, so a later hold seals the whole
// conversation so far.
func (d *durableRun) appendToolMessage(call llm.ToolCall, result tools.Result) {
	content := result.Content
	if result.IsError {
		content = "ERROR: " + content
	}
	d.transcript = append(d.transcript, llm.Message{
		Role:       "tool",
		ToolCallID: call.ID,
		Content:    content,
	})
}

// approvalPolicy is the effective approval policy for one tool call: the
// tool's own metadata with the tenant's DESTRUCTIVE_TOOLS and TARGET_ARGS
// overrides applied last.
func (d *durableRun) approvalPolicy(name string, tool tools.Tool) (tools.ApprovalLevel, string) {
	level := tools.LevelOf(tool)
	if containsString(d.w.DestructiveTools, name) {
		level = tools.ApprovalDouble
	}
	target := tools.TargetArgOf(tool)
	if arg, ok := d.w.TargetArgs[name]; ok {
		target = arg
	}
	return level, target
}

// stoppedToolResult publishes the events for a tool call an operator stopped.
// The model still sees what it tried and the operator's reason; the tool itself
// is never invoked.
func (d *durableRun) stoppedToolResult(stepID, startEventID string, call llm.ToolCall, content string) (tools.Result, error) {
	result := tools.Result{IsError: true, Content: content}
	kind := ""
	level := tools.ApprovalNone
	if tool, ok := d.w.Registry.Lookup(call.Name); ok {
		kind = string(tool.Kind())
		level, _ = d.approvalPolicy(call.Name, tool)
	}
	d.recordToolUse(call.Name, kind, true, approvalOutcomeNone, string(level), false)
	result, err := d.recordTool(call, result)
	if err != nil {
		return tools.Result{}, err
	}
	if _, err := d.publishStep(stepID, "", events.ToolCallEnd, toolEnd{ToolCallID: call.ID}); err != nil {
		return tools.Result{}, err
	}
	if _, err := d.publishStep(stepID, startEventID, events.ToolCallResult, toolResult{
		ToolCallID: call.ID,
		Content:    content,
		IsError:    true,
	}); err != nil {
		return tools.Result{}, err
	}
	d.appendToolMessage(call, result)
	return result, nil
}

// newSandbox returns the tool-facing sandbox for this run. It is created per
// tool call, but Ensure inside it is idempotent.
func (d *durableRun) newSandbox() tools.Sandbox {
	return session.NewRestateSandbox(d.ctx, d.sandboxID, d.runID, d.threadID, session.EnsureRequest{
		TenantKey:   d.tenantKey,
		Thread:      d.threadID,
		Image:       d.image,
		AppName:     d.appName,
		IdleTimeout: d.idleTimeout,
		MaxLifetime: d.maxLifetime,
		Files:       d.files,
	})
}

// recordTool records the run-level effects a tool result has: an exported path,
// a skill's sandbox-timeout suggestion, or the sandbox image an activated skill
// requests. It returns the result with the one-time image-switch notice the
// model reads when an active sandbox has to be replaced.
func (d *durableRun) recordTool(call llm.ToolCall, result tools.Result) (tools.Result, error) {
	activation := d.activation
	d.activation = nil
	if result.IsError {
		// A failed activation does not keep the image it chose.
		if activation != nil {
			d.image = activation.previous
		}
		return result, nil
	}
	switch call.Name {
	case "export_artifact":
		var in struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(call.Arguments, &in) == nil {
			if path := exportsPath(in.Path); path != "" {
				d.exported[path] = true
			}
		}
	case "activate_skill":
		var in struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(call.Arguments, &in) != nil {
			return result, nil
		}
		if d.skills != nil {
			if skill, ok := d.skills.Get(in.Name); ok {
				d.recordSkill(skill)
				d.markSkillActive(skill.Name)
				d.raiseStepBudget(skill)
				// The image was chosen before the tool staged the skill's files.
				previous, notice := d.image, false
				if activation != nil {
					previous, notice = activation.previous, activation.notice
				}
				if notice {
					result.Content = strings.TrimRight(result.Content, "\n") + "\n\n" +
						fmt.Sprintf("The sandbox switches to image %q: files are kept, Python variables are reset.", d.image)
				}
				// The description comes from the workflow's static config and
				// d.image, which applySkillImage set only after the allowlist
				// check, so replay appends the same text.
				if d.image != previous {
					if desc := d.w.ImageTools[d.image]; desc != "" {
						result.Content = strings.TrimRight(result.Content, "\n") +
							fmt.Sprintf("\n\nSandbox image %q provides:\n%s", d.image, desc)
					}
				}
			}
		}
		if d.requested {
			return result, nil
		}
		duration, ok := d.skillIdleTimeout(in.Name)
		if !ok {
			return result, nil
		}
		if err := session.SetIdleTimeout(d.ctx, d.sandboxID, duration); err != nil {
			return tools.Result{}, err
		}
		d.idleTimeout = duration
		if _, err := restate.Object[restate.Void](d.ctx, "Thread", ThreadKey(d.tenantKey, d.threadID), "SetIdleTimeout").Request(duration); err != nil {
			return tools.Result{}, fmt.Errorf("agent: store skill idle timeout: %w", err)
		}
	}
	return result, nil
}

// chooseActivationImage applies the image of the skill an activate_skill call
// names before the call stages the skill's files. recordTool reads what it
// changed. A call that names no known skill changes nothing.
func (d *durableRun) chooseActivationImage(call llm.ToolCall) error {
	var in struct {
		Name string `json:"name"`
	}
	if d.skills == nil || json.Unmarshal(call.Arguments, &in) != nil {
		return nil
	}
	skill, ok := d.skills.Get(in.Name)
	if !ok {
		return nil
	}
	previous := d.image
	notice, err := d.applySkillImage(skill)
	if err != nil {
		return err
	}
	d.activation = &skillActivation{previous: previous, notice: notice}
	return nil
}

// generational is the part of the run's sandbox that reports which sandbox of
// the session it reached.
type generational interface {
	Ensure() error
	Gen() int
}

// sandboxGen is the generation sb reached, if it reports one.
func sandboxGen(sb tools.Sandbox) (int, bool) {
	g, ok := sb.(generational)
	if !ok {
		return 0, false
	}
	return g.Gen(), true
}

// restageSkills stages the files of every skill active in this run when sb is
// a sandbox they were not staged into: a new, restored or switched one, whose
// archive never carries the staging directory. It runs once per sandbox
// generation, before the tool call. A refusal from the sandbox becomes the
// call's error result, and refused is true. Skills are staged in name order so
// a replay sends the same commands.
func (d *durableRun) restageSkills(sb tools.Sandbox) (tools.Result, bool, error) {
	if d.skills == nil || len(d.active) == 0 {
		return tools.Result{}, false, nil
	}
	g, ok := sb.(generational)
	if !ok {
		return tools.Result{}, false, nil
	}
	if err := g.Ensure(); err != nil {
		return tools.Result{}, false, err
	}
	if g.Gen() == d.stagedGen {
		return tools.Result{}, false, nil
	}
	names := make([]string, 0, len(d.active))
	for name := range d.active {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := tools.StageSkill(d.ctx, sb, d.skills, name); err != nil {
			var refusal *tools.SandboxRefusal
			if errors.As(err, &refusal) {
				return tools.Result{IsError: true, Content: refusal.Msg}, true, nil
			}
			return tools.Result{}, false, fmt.Errorf("agent: restage skills: %w", err)
		}
	}
	d.stagedGen = g.Gen()
	return tools.Result{}, false, nil
}

// applySkillImage makes the most recently activated skill that declares an
// image the run's requested image. It reports whether the thread's sandbox is
// active with a different image, so the caller can tell the model its next
// sandbox tool will switch (Ensure archives, destroys and recreates).
func (d *durableRun) applySkillImage(skill skills.Skill) (bool, error) {
	image := skillSandboxImage(skill)
	if image == "" || image == d.image || !d.imageAllowed(image) {
		return false, nil
	}
	d.image = image
	current, active, err := session.CurrentImage(d.ctx, d.sandboxID)
	if err != nil {
		return false, err
	}
	return active && current != image, nil
}

// skillSandboxImage is the image a skill requests, or "" when it declares none.
func skillSandboxImage(skill skills.Skill) string {
	return strings.TrimSpace(skill.Metadata[skillImageMetaKey])
}

// imageAllowed reports whether a skill may request image. With no configured
// allowlist (the test and in-process construction path), only the deployment
// image is allowed, which is what SANDBOX_IMAGES defaults to.
func (d *durableRun) imageAllowed(image string) bool {
	if !natsx.ValidID(image) {
		return false
	}
	if len(d.w.SandboxImages) == 0 {
		return image == d.defaultImage
	}
	return containsString(d.w.SandboxImages, image)
}

// skillIdleTimeout parses an activated skill's suggested sandbox idle timeout.
func (d *durableRun) skillIdleTimeout(name string) (time.Duration, bool) {
	if d.skills == nil {
		return 0, false
	}
	skill, ok := d.skills.Get(name)
	if !ok {
		return 0, false
	}
	raw := skill.Metadata[skillIdleTimeoutMetaKey]
	if raw == "" {
		return 0, false
	}
	suggested, err := time.ParseDuration(raw)
	if err != nil || suggested <= 0 {
		return 0, false
	}
	return d.w.effectiveIdleTimeout(0, suggested), true
}

// interrupt stops the sandbox's running work without destroying its files.
func (d *durableRun) interrupt() error {
	if !d.sandboxUsed {
		return nil
	}
	return session.Interrupt(d.ctx, d.sandboxID)
}

// archive copies the thread's workspace to its archive key. A run that never
// touched a sandbox has nothing to archive. A workspace over the platform
// limit is not saved and the viewer is told so with a CUSTOM event.
func (d *durableRun) archive() error {
	if !d.sandboxUsed {
		return nil
	}
	res, err := session.Archive(d.ctx, d.sandboxID)
	if err != nil {
		return err
	}
	if res.TooLarge {
		return d.publish(events.Custom, "", workspaceNotSaved{
			Name:   "workspace.not_saved",
			Reason: "too large",
		})
	}
	return nil
}

// deliverExports uploads every export to the app's storage and announces what
// landed. Without a grant the files stay in temporary storage; that is the
// CLI and development path, and it is deliberately untouched.
//
// The upload is one journaled step: a replayed run returns the artifacts it
// already delivered instead of uploading twice. The grant never enters the
// event or audit record — only the resolved key, size and plaintext hash do.
func (d *durableRun) deliverExports() error {
	if runFailForTest != nil {
		if err := runFailForTest("exports"); err != nil {
			return err
		}
	}
	if len(d.exported) == 0 || d.outputGrant == nil {
		return nil
	}
	if d.outputs == nil || d.w.JS == nil || d.w.Keys == nil {
		return restate.TerminalErrorf("agent: output grants are not configured")
	}
	paths := make([]string, 0, len(d.exported))
	for p := range d.exported {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	artifacts, err := restate.Run(d.ctx, func(rc restate.RunContext) ([]outputgrant.Artifact, error) {
		if ferr := d.fenceAttempt(rc); ferr != nil {
			return nil, ferr
		}
		store, err := natsx.WorkspaceBucket(rc, d.w.JS, d.tenantKey, d.w.Keys)
		if err != nil {
			return nil, fmt.Errorf("agent: open the workspace: %w", err)
		}
		return uploadExports(rc, store, d.outputs, d.tenantKey, d.tenant, d.outputGrant, d.threadID, d.runID, paths)
	})
	if err != nil {
		return err
	}
	d.artifacts = artifacts
	return d.publish(events.Custom, "", artifactExported{
		Name:      "artifact.exported",
		Artifacts: artifacts,
	})
}

// uploadExports is the whole delivery decision, separated from Restate so a
// test can prove the no-grant path leaves temporary storage alone. A nil grant
// delivers nothing and deletes nothing: that is the CLI and development path.
func uploadExports(
	ctx context.Context,
	store *natsx.SealedStore,
	uploader *outputgrant.Uploader,
	tenantKey tenancy.Key,
	tenant string,
	grant *outputgrant.Grant,
	threadID, runID string,
	paths []string,
) ([]outputgrant.Artifact, error) {
	if grant == nil || len(paths) == 0 {
		return nil, nil
	}
	if uploader == nil {
		return nil, errors.New("agent: output grants are not configured")
	}
	delivered := make([]outputgrant.Artifact, 0, len(paths))
	for _, p := range paths {
		name := natsx.ArtifactKey(threadID, runID, p)
		info, err := store.Stat(ctx, tenantKey, threadID, name)
		if err != nil {
			return nil, restate.ToTerminalError(errors.New("agent: read an export's size"))
		}
		// Get returns the object's plaintext: the sealed store unwraps the
		// DEK and decrypts. The uploader's one pass age-encrypts that stream;
		// the raw sealed bytes are never read here.
		plaintext, err := store.Get(ctx, tenantKey, threadID, name)
		if err != nil {
			return nil, restate.ToTerminalError(errors.New("agent: read an export to upload"))
		}
		artifact, err := uploader.Upload(ctx, tenant, *grant, path.Base(p), plaintext, info.Size)
		closeErr := plaintext.Close()
		if err != nil {
			return nil, restate.ToTerminalError(fmt.Errorf("agent: upload export %q: %w", path.Base(p), err))
		}
		if closeErr != nil {
			// seal authenticates unread frames on Close; a failed close means
			// the object did not decrypt cleanly.
			return nil, restate.ToTerminalError(fmt.Errorf("agent: verify export %q: %w", path.Base(p), closeErr))
		}
		delivered = append(delivered, artifact)
	}
	return delivered, nil
}

// artifactExported is the CUSTOM payload that tells a viewer what reached the
// app's storage while the run is still live.
type artifactExported struct {
	Name      string                 `json:"name"`
	Artifacts []outputgrant.Artifact `json:"artifacts"`
}

// stagedPaths is the set of workspace paths the caller supplied. Staging writes
// them after the run started, so without this set every uploaded input would
// look like unexported work the agent produced.
func stagedPaths(files []proto.StageFile) map[string]bool {
	set := make(map[string]bool, len(files))
	for _, f := range files {
		if f.Unpack {
			continue
		}
		if p := exportsPath(f.Path); p != "" {
			set[p] = true
		}
	}
	return set
}

// workspaceNotSaved is the CUSTOM payload for an archive the platform refused.
type workspaceNotSaved struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// unexported lists the workspace files this run modified but did not export,
// capped so one wide workspace cannot bloat RUN_FINISHED. A failed listing is
// advisory only: it must not fail an otherwise successful run.
func (d *durableRun) unexported() []string {
	if !d.sandboxUsed {
		return nil
	}
	sb := d.newSandbox()
	files, err := sb.List(d.ctx, "")
	if err != nil {
		return nil
	}
	var paths []string
	for _, f := range files {
		if f.IsDir || !f.ModTime.After(d.startedAt) {
			continue
		}
		p := exportsPath(f.Path)
		if p == "" || isHiddenPath(p) || d.exported[p] || d.staged[p] {
			continue
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	if len(paths) > maxUnexportedPaths {
		paths = paths[:maxUnexportedPaths]
	}
	return paths
}

// exportsPath normalises a model-supplied workspace path to the form a
// workspace listing returns.
func exportsPath(p string) string {
	p = strings.TrimPrefix(p, "/workspace/")
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return ""
	}
	clean := path.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return ""
	}
	return clean
}

// isHiddenPath reports whether any segment of a clean workspace path begins
// with ".". A dot-directory is a tool's cache or profile (fontconfig, dconf,
// LibreOffice, a skill's .skills/), never a file the user asked the agent for,
// so it is excluded from the files a run names as left behind.
func isHiddenPath(p string) bool {
	for _, segment := range strings.Split(p, "/") {
		if strings.HasPrefix(segment, ".") {
			return true
		}
	}
	return false
}

// publishStep journals one step event and returns the built event so a caller
// can chain a later event's causation to it.
func (d *durableRun) publishStep(stepID, cause string, t events.Type, payload any) (events.Event, error) {
	raw, err := encodePayload(payload)
	if err != nil {
		return events.Event{}, fmt.Errorf("agent: encode %s: %w", t, err)
	}
	ev := d.nextEvent(t, cause)
	ev.StepID = stepID
	ev.Payload = raw
	if err := d.publishEvent(ev); err != nil {
		return events.Event{}, err
	}
	return ev, nil
}

// stopIfCancelled reports errCancelled once the run's cancel promise is
// resolved. It runs after a tool returns, so a cancelled exec ends the run
// without recording the interrupted tool as its answer, and after each wake of
// an approval wait. Model and tool steps check through checkCancelled, which
// reads the same promise.
func (d *durableRun) stopIfCancelled() error {
	requested, err := d.cancelRequested()
	if err != nil {
		return err
	}
	if requested {
		return errCancelled
	}
	return nil
}

// cancelHandle returns the run's handle on its cancel promise, making it on
// first use (a journaled get of the promise, once per run).
func (d *durableRun) cancelHandle() restate.DurablePromise[*cancelSignal] {
	if d.cancelPromise == nil {
		d.cancelPromise = restate.Promise[*cancelSignal](d.ctx, promiseCancel)
	}
	return d.cancelPromise
}

// cancelRequested peeks, without blocking, at the run's cancel promise. The
// peek is a journaled command, so a replay sees the answer the first
// execution saw.
func (d *durableRun) cancelRequested() (bool, error) {
	resolved, err := d.cancelHandle().Peek()
	if err != nil {
		return false, fmt.Errorf("agent: cancel check: %w", err)
	}
	return resolved != nil, nil
}

// journaledNow records an instant in the workflow journal, so a replay uses the
// same value.
func journaledNow(ctx restate.Context) (time.Time, error) {
	return restate.Run(ctx, func(restate.RunContext) (time.Time, error) {
		return time.Now().UTC(), nil
	})
}

// completeThread clears the Thread object's active-run slot.
// completeThreadFenced releases the thread's active-run slot. A 409 (the slot
// is not this run's) after the stuck-run sweep abandoned the run, which freed
// the slot itself, ends the run quietly.
func (d *durableRun) completeThreadFenced() error {
	if runFailForTest != nil {
		if herr := runFailForTest("before-complete"); herr != nil {
			return herr
		}
	}
	err := completeThread(d.ctx, d.tenantKey, d.threadID, d.runID)
	if err == nil || !isConflict(err) {
		return err
	}
	if abandoned, aerr := d.checkAbandoned(); aerr != nil {
		return aerr
	} else if abandoned {
		return errAbandoned
	}
	return err
}

// isConflict reports a terminal 409 from a Restate call.
func isConflict(err error) bool {
	return restate.IsTerminalError(err) && restate.AsTerminalError(err).Code() == http.StatusConflict
}

func completeThread(ctx restate.WorkflowContext, tenantKey tenancy.Key, threadID, runID string) error {
	key := ThreadKey(tenantKey, threadID)
	if _, err := restate.Object[restate.Void](ctx, "Thread", key, "Complete").Request(CompleteInput{
		RunID: runID,
	}); err != nil {
		return fmt.Errorf("agent: complete thread: %w", err)
	}
	return nil
}

// withFileNote puts a user note naming the staged files before history.
// The model sees the workspace paths, not the object keys they came from.
func withFileNote(in RunInput, history []llm.Message) []llm.Message {
	if len(in.Files) == 0 {
		return history
	}
	var b strings.Builder
	b.WriteString("These files are already in your workspace:\n")
	for _, f := range in.Files {
		b.WriteString("- /workspace/")
		b.WriteString(strings.TrimPrefix(f.Path, "/"))
		b.WriteString("\n")
	}
	out := make([]llm.Message, 0, len(history)+1)
	out = append(out, llm.Message{Role: "user", Content: strings.TrimSuffix(b.String(), "\n")})
	return append(out, history...)
}

func catalogList(c *skills.Catalog) []skills.Summary {
	if c == nil {
		return nil
	}
	return c.List()
}

// skillCatalog builds this run's catalogue from the skills its token allows.
// With a Source, every bundle is fetched and its canonical hash verified; a
// failure stops the run rather than starting it with an unapproved version.
// Without one, the configured catalogue is restricted to the token's names,
// which is the development and test path.
// skillVerdict is the journaled outcome of the run's skill load: the failure
// message, or the identity of the loaded set.
type skillVerdict struct {
	Failure string           `json:"failure,omitempty"`
	Skills  []journaledSkill `json:"skills,omitempty"`
}

// journaledSkill is one loaded skill: its name, the hash the token approved
// (empty when the token named none) and the digest of its files.
type journaledSkill struct {
	Name   string `json:"name"`
	Ref    string `json:"ref,omitempty"`
	Digest string `json:"digest"`
}

// catalogIdentity lists the loaded catalogue's skills by name with the
// approved hash and the files' digest.
func catalogIdentity(catalog *skills.Catalog, refs []authn.SkillRef) ([]journaledSkill, error) {
	approved := make(map[string]string, len(refs))
	for _, ref := range refs {
		approved[ref.Name] = ref.Hash
	}
	summaries := catalogList(catalog)
	out := make([]journaledSkill, 0, len(summaries))
	for _, summary := range summaries {
		digest, err := catalog.Digest(summary.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, journaledSkill{Name: summary.Name, Ref: approved[summary.Name], Digest: digest})
	}
	return out, nil
}

// errSkillSetChanged is a replay's reload that produced another set than the
// one journaled: a skill missing or added, or other files under a name.
var errSkillSetChanged = errors.New("agent: reloaded skills differ from the journaled set")

// reloadSkills loads the run's skills again on a replay and accepts the result
// only when its identity equals the journaled one. Every error is non-terminal.
func (w *RunWorkflow) reloadSkills(ctx context.Context, in RunInput, journaled []journaledSkill) (*skills.Catalog, bool, error) {
	catalog, verified, err := w.loadSkills(ctx, in)
	if err != nil {
		return nil, false, fmt.Errorf("agent: reload approved skills: %w", err)
	}
	got, err := catalogIdentity(catalog, in.Skills)
	if err != nil {
		return nil, false, fmt.Errorf("agent: reload approved skills: %w", err)
	}
	if !slices.Equal(got, journaled) {
		return nil, false, errSkillSetChanged
	}
	return catalog, verified, nil
}

// loadSkills is skillCatalog with the test hook that can fail the load.
func (w *RunWorkflow) loadSkills(ctx context.Context, in RunInput) (*skills.Catalog, bool, error) {
	catalog, verified, err := w.skillCatalog(ctx, in)
	if err == nil && runFailForTest != nil {
		err = runFailForTest("skills")
	}
	return catalog, verified, err
}

func (w *RunWorkflow) skillCatalog(ctx context.Context, in RunInput) (*skills.Catalog, bool, error) {
	if w.SkillSource == nil {
		return w.Skills.Restrict(skillNames(in.Skills)), false, nil
	}
	catalog, err := skills.Resolve(ctx, w.SkillSource, in.TenantKey, in.Skills)
	if err != nil {
		return nil, false, err
	}
	return catalog, len(in.Skills) > 0, nil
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
		Final       string                 `json:"final"`
		Outcome     string                 `json:"outcome,omitempty"`
		Unexported  []string               `json:"unexported,omitempty"`
		Artifacts   []outputgrant.Artifact `json:"artifacts,omitempty"`
		NewMessages []newMessage           `json:"new_messages"`
	}
	errorEvent struct {
		Message string `json:"message"`
	}
	// runStarted is RUN_STARTED's payload: the label the run begins at, plus
	// the run's own user and space. The gateway reads those two to decide who
	// may answer the run's approvals; they are identity, not secret.
	runStarted struct {
		Label string `json:"label"`
		User  string `json:"user,omitempty"`
		Space string `json:"space,omitempty"`
	}
	// newMessage is one assistant or tool message a run produced, in the
	// AG-UI field names the caller sends back on its next turn. Label is the
	// run's label, so the caller can send the message back at the same level.
	newMessage struct {
		ID         string        `json:"id"`
		Role       string        `json:"role"`
		Content    string        `json:"content,omitempty"`
		ToolCalls  []newToolCall `json:"toolCalls,omitempty"`
		ToolCallID string        `json:"toolCallId,omitempty"`
		Label      string        `json:"label"`
	}
	newToolCall struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		Arguments string `json:"arguments,omitempty"`
	}
)

// finalPayload builds RUN_FINISHED's payload. The outcome field is carried only
// for a run that ended awaiting_approval (§9a); every other run's RUN_FINISHED
// stays byte-identical to the pre-hold payload with no outcome field.
func finalPayload(final, outcome string, unexported []string, artifacts []outputgrant.Artifact, newMessages []newMessage) any {
	if outcome != stopAwaitingApproval {
		outcome = ""
	}
	return finalEvent{Final: final, Outcome: outcome, Unexported: unexported, Artifacts: artifacts, NewMessages: newMessages}
}

// newMessagesFor converts the run's messages to the caller-facing form. IDs are
// deterministic within the run, so a replayed RUN_FINISHED carries the same
// ones. Every message carries the run's label, so the caller can send the
// conversation back at the level the run reached.
func newMessagesFor(runID, label string, messages []llm.Message) []newMessage {
	out := make([]newMessage, 0, len(messages))
	for i, m := range messages {
		message := newMessage{
			ID:         fmt.Sprintf("%s-%d", runID, i+1),
			Role:       m.Role,
			Content:    m.Content,
			ToolCallID: m.ToolCallID,
			Label:      label,
		}
		for _, call := range m.ToolCalls {
			message.ToolCalls = append(message.ToolCalls, newToolCall{
				ID:        call.ID,
				Name:      call.Name,
				Arguments: string(call.Arguments),
			})
		}
		out = append(out, message)
	}
	return out
}

// runErrorMessage is the RUN_ERROR payload. A terminal error is the run's own
// bounded refusal, so its message is the reason shown; a wrapper's context
// ("agent: model step m1:") would only obscure it.
func runErrorMessage(err error) any {
	message := err.Error()
	if terminal := restate.AsTerminalError(err); terminal != nil {
		message = terminal.Message()
	}
	return errorEvent{Message: message}
}
