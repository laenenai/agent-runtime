package agent

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
)

// stopTimeout bounds one out-of-run interrupt. A switch watcher must not block
// on a slow ingress: the next switch is what stops everything else.
const stopTimeout = 10 * time.Second

// operatorAbortedResult is what a tool call returns when its context was
// cancelled by an operator's switch. The switch check after the abort replaces
// it with the operator's reason; a resume that removed the switch in the
// meantime leaves this neutral result for the model.
const operatorAbortedResult = "tool call aborted"

// entry is one in-flight tool call or run. Tool is empty for a run. SandboxID
// is set for a sandbox tool, whose abort is an OpInterrupt rather than a context
// cancellation. cancel is the in-process way to abort an MCP or web request,
// or to resolve a pending approval; a run is cancelled through the ingress
// instead. Tenant is the tenant key's wire form, so it compares with the scope
// a switch carries.
type entry struct {
	tenant    string
	tool      string
	run       string
	sandboxID string
	cancel    context.CancelFunc
	approval  *approvalWait
}

// approvalWait is the pending approval a tracked entry is waiting on. Its scope
// lets an app stop event decide whether the stop covers this run or tool.
type approvalWait struct {
	id     string
	thread string
	space  string
	skills []appcontrols.SkillRef
}

// inflight is the process-local registry of calls a control switch may
// interrupt. It is ephemeral bookkeeping, not durable state: a process restart
// loses it, and Restate's journal remains the record of what a run decided.
//
// Invariant: a switch only ever matches entries of the tenant it names, or of
// every tenant when it is global. A tenant's switch can never stop another
// tenant's in-flight work.
type inflight struct {
	mu      sync.Mutex
	entries map[*entry]struct{}
}

// Track registers one in-flight call and returns the function that removes it.
// Track is called before the call starts, so a switch arriving while it runs
// finds it; the returned function is safe to call more than once.
func (r *inflight) Track(tenant, tool, run, sandboxID string, cancel context.CancelFunc) (done func()) {
	return r.track(&entry{tenant: tenant, tool: tool, run: run, sandboxID: sandboxID, cancel: cancel})
}

// TrackApproval registers a pending approval wait so an app stop covering its
// run or tool can cancel the approval through RunSignals/Transition and resolve
// the awakeable.
func (r *inflight) TrackApproval(tenant, tool, run, thread, space string, skills []appcontrols.SkillRef, approvalID string, cancel context.CancelFunc) (done func()) {
	return r.track(&entry{
		tenant: tenant,
		tool:   tool,
		run:    run,
		cancel: cancel,
		approval: &approvalWait{
			id:     approvalID,
			thread: thread,
			space:  space,
			skills: append([]appcontrols.SkillRef(nil), skills...),
		},
	})
}

func (r *inflight) track(e *entry) (done func()) {
	r.mu.Lock()
	if r.entries == nil {
		r.entries = make(map[*entry]struct{})
	}
	r.entries[e] = struct{}{}
	r.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			delete(r.entries, e)
			r.mu.Unlock()
		})
	}
}

// Match returns the in-flight calls sw stops. An expired switch matches
// nothing: it takes no capability away any more.
func (r *inflight) Match(sw controls.Switch) []entry {
	if sw.Until != nil && !time.Now().UTC().Before(*sw.Until) {
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	var out []entry
	for e := range r.entries {
		if !matchesSwitch(sw, e) {
			continue
		}
		out = append(out, *e)
	}
	return out
}

// MatchApp returns the pending-approval entries a stop covers.
func (r *inflight) MatchApp(stop *controls.AppStop) []entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []entry
	for e := range r.entries {
		if e.approval == nil {
			continue
		}
		if stop != nil && stop.Decided > 0 && stop.DurationSeconds > 0 {
			end := time.Unix(stop.Decided, 0).Add(time.Duration(stop.DurationSeconds) * time.Second)
			if !time.Now().UTC().Before(end) {
				continue
			}
		}
		if matchesAppStop(stop, e) {
			out = append(out, *e)
		}
	}
	return out
}

// matchesAppStop applies an app stop's target to a pending approval entry.
func matchesAppStop(stop *controls.AppStop, e *entry) bool {
	if stop == nil || e.approval == nil {
		return false
	}
	if stop.Tenant.IsZero() || e.tenant != stop.Tenant.String() {
		return false
	}
	space := e.approval.space
	switch stop.Kind {
	case "tenant":
		return true
	case "space":
		return stop.Name != "" && space == stop.Name
	case "thread":
		return e.approval.thread != "" && e.approval.thread == stop.Name
	case "run":
		return e.run == stop.Name
	case "tool":
		if e.tool != stop.Name {
			return false
		}
		return stop.Space == "" || space == stop.Space
	case "skill":
		for _, skill := range e.approval.skills {
			if skill.Name != stop.Name {
				continue
			}
			if stop.Hash != "" && skill.Hash != stop.Hash {
				continue
			}
			if stop.Space != "" && space != stop.Space {
				continue
			}
			return true
		}
		return false
	default:
		return false
	}
}

// matchesSwitch applies the switch's kind, name and tenant to one entry.
func matchesSwitch(sw controls.Switch, e *entry) bool {
	if sw.Tenant != "" && e.tenant != sw.Tenant {
		return false
	}
	switch sw.Kind {
	case controls.KindRuns:
		return e.tool == ""
	case controls.KindTool:
		return e.tool != "" && e.tool == sw.Name
	default:
		// Skill and model switches are enforced at the run's journaled
		// decision points; they do not abort a call that is already running.
		return false
	}
}

// Ingress is the outbound Restate surface the runtime uses to stop work that
// is already executing: a sandbox's Interrupt handler, a run's Cancel handler,
// an approval awakeable, and the stuck-run sweep's Abandon. internal/restatex.Ingress implements it.
type Ingress interface {
	Call(ctx context.Context, service, key, handler string, in, out any) error
	// CallIdempotent is Call with an idempotency key: a second call with the
	// same key attaches to the first invocation instead of starting another.
	CallIdempotent(ctx context.Context, service, key, handler, idempotencyKey string, in, out any) error
	ResolveAwakeable(ctx context.Context, id string, payload any) error
}

// processInflight is the one registry per process.
var processInflight = &inflight{}

// StopInFlight applies one switch to every matching in-flight call: it
// interrupts a sandbox, cancels an MCP or web request, denies a pending
// approval, or asks a run to cancel through its existing Cancel handler.
//
// A failure is logged and does not stop the remaining entries: one broken
// ingress call must not leave the rest of the work running.
func StopInFlight(ctx context.Context, sw controls.Switch, ing Ingress) {
	if sw.App != nil {
		stopAppInFlight(ctx, sw.App, ing)
		return
	}
	for _, e := range processInflight.Match(sw) {
		switch {
		case e.tool == "":
			stopRun(ctx, e, ing)
		case e.sandboxID != "":
			stopSandbox(ctx, e, ing)
		case e.cancel != nil:
			e.cancel()
		}
	}
}

// stopAppInFlight cancels every pending approval an app stop covers through
// RunSignals/Transition (pending -> cancelled, outcome stopped_by_app) and then
// resolves its awakeable with an app denial. A stop that loses to a decision is
// left to the post-approval app check before the tool runs.
func stopAppInFlight(ctx context.Context, stop *controls.AppStop, ing Ingress) {
	if stop == nil || ing == nil {
		return
	}
	for _, e := range processInflight.MatchApp(stop) {
		if e.approval == nil || !natsx.ValidID(e.run) || !natsx.ValidID(e.approval.id) {
			slog.Warn("agent: cancel app-stopped approval: invalid id", "error", natsx.ErrInvalidID)
			continue
		}
		approvalKey, err := approvalstate.Key(stop.Tenant, e.run, e.approval.id)
		if err != nil {
			slog.Warn("agent: cancel app-stopped approval: approval key", "error", err)
			continue
		}
		objKey, err := runsignals.ObjectKey(stop.Tenant, e.run)
		if err != nil {
			slog.Warn("agent: cancel app-stopped approval: run signals key", "error", err)
			continue
		}
		// The app learns the approval is gone from approval_resolved
		// {cancelled}, enqueued by the same Transition (§17).
		resolved, err := runsignals.ApprovalResolved(e.run, e.approval.id, runsignals.OutcomeCancelled)
		if err != nil {
			slog.Warn("agent: cancel app-stopped approval: signal", "error", err)
			continue
		}
		callCtx, cancel := context.WithTimeout(ctx, stopTimeout)
		author := "appstop:" + stop.Tenant.String() + ":" + stop.Kind + ":" + strconv.FormatUint(stop.Seq, 10)
		var res runsignals.TransitionResult
		err = ing.Call(callCtx, "RunSignals", objKey, "Transition", runsignals.TransitionInput{
			ApprovalKey: approvalKey,
			From:        approvalstate.StatePending,
			To:          approvalstate.StateCancelled,
			Author:      author,
			Outcome:     stopAppStopped,
			Signals:     []runsignals.Signal{resolved},
		}, &res)
		if err != nil {
			cancel()
			// The ingress error path carries the tenant key and run id; log only
			// a fixed message.
			slog.Warn("agent: cancel app-stopped approval: transition failed")
			continue
		}
		if res.Won {
			// The payload is advisory: the run acts on the cancelled record.
			// The record names the awakeable the run waits on now.
			if err := ing.ResolveAwakeable(callCtx, res.Current.WakeID(e.approval.id), approvalDecision{
				Approved:     false,
				StoppedByApp: true,
				StopKind:     stop.Kind,
				StopReason:   stop.Reason,
			}); err != nil {
				slog.Warn("agent: cancel app-stopped approval: resolve awakeable", "error", err)
			}
		}
		cancel()
	}
}

// ingressFailureReason is the bounded reason an in-flight stop log carries for
// a failed ingress call. The error itself is never logged: its path and body
// name the run or sandbox id.
func ingressFailureReason(err error) string {
	var httpErr *restatex.HTTPError
	switch {
	case errors.As(err, &httpErr) && httpErr.Status >= 500:
		return "http_5xx"
	case errors.As(err, &httpErr):
		return "http_4xx"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		return "timeout"
	default:
		return "transport"
	}
}

// stopRun resolves a matching run's cancel promise through the workflow's
// existing shared handler, so the run ends the same way a user's /cancel does.
func stopRun(ctx context.Context, e entry, ing Ingress) {
	if ing == nil {
		return
	}
	if !natsx.ValidID(e.run) {
		slog.Warn("agent: stop run: invalid run id", "error", natsx.ErrInvalidID)
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()
	if err := ing.Call(callCtx, "Run", e.run, "Cancel", nil, nil); err != nil {
		slog.Warn("agent: stop run: ingress", "reason", ingressFailureReason(err))
	}
}

// stopSandbox interrupts a running sandbox command. The object's Interrupt
// handler is exclusive, so it cannot run while the command's own Do handler
// holds the object. The dispatcher therefore first resolves the pending
// command's cancel awakeable - the same signal a user /cancel sends - which
// makes Do return, and then sends OpInterrupt through the existing handler to
// kill the node job and restart the Python kernel. The sandbox and its files
// stay.
func stopSandbox(ctx context.Context, e entry, ing Ingress) {
	if ing == nil {
		return
	}
	if !natsx.ValidID(e.sandboxID) {
		slog.Warn("agent: stop sandbox: invalid sandbox id", "error", natsx.ErrInvalidID)
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()

	var a session.Assignment
	if err := ing.Call(callCtx, "SandboxSession", e.sandboxID, "GetAssignment", nil, &a); err != nil {
		slog.Warn("agent: stop sandbox: assignment", "reason", ingressFailureReason(err))
		return
	}
	if a.CancelAwakeable == "" {
		// No command is waiting on a result: there is nothing to release, and
		// an OpInterrupt now could reach the next command instead.
		return
	}
	if err := ing.ResolveAwakeable(callCtx, a.CancelAwakeable, session.CancelSignal); err != nil {
		slog.Warn("agent: stop sandbox: cancel awakeable", "reason", ingressFailureReason(err))
		return
	}
	if err := ing.Call(callCtx, "SandboxSession", e.sandboxID, "Interrupt", nil, nil); err != nil {
		slog.Warn("agent: stop sandbox: interrupt", "reason", ingressFailureReason(err))
	}
}
