// Package runsignals is the run's durable signal outbox (§17, addendum W-1).
//
// RunSignals is a Restate virtual object keyed "<tenant key>/<run>". Its
// exclusive handlers are short and make no network call:
//   - Transition is the single writer of the run's approval records (W3-2): it
//     CASes the record with its author and, in the same handler, enqueues the
//     transition's signals, so the object assigns seq in the order the states
//     change;
//   - Enqueue queues signals that are not an approval transition (run_stopped);
//   - Ack, Fail and Drop advance the in-flight head, and apply only when the
//     chain id, the signal id and the attempt number all match it.
//
// Its shared handler Head is read-only, so the delivery service
// (RunSignalDelivery) reads the in-flight signal without waiting for or
// holding the object's lock. At most one signal is in flight per run.
//
// Pending bodies are sealed under a run key (W1-6) and opened only to send.
// No raw tenant, thread, run, approval or signal id, and no signal body, is
// put in an error, a log line or a metric label.
package runsignals

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	restate "github.com/restatedev/sdk-go"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// StateNone is the From value of an approval record's first transition.
const StateNone = "none"

// The delivery answers Ack accepts.
const (
	ResultAccepted  = "accepted"
	ResultDuplicate = "duplicate"
	ResultStale     = "stale"
)

// The reasons Drop accepts.
const (
	DropExpired       = "expired"
	DropCapabilityOff = "capability_off"
)

// stateOutbox is the object's one state key: the run's queue, seen ids,
// counter, chain and binding are read and written together.
const stateOutbox = "outbox"

// Default retry schedule (§17): 1 s doubling to 5 minutes.
const (
	DefaultInitialBackoff = time.Second
	DefaultMaxBackoff     = 5 * time.Minute
)

// auditTimeout bounds one audit publish inside a handler step, and
// sealTimeout one seal step's key reads.
const (
	auditTimeout = 5 * time.Second
	sealTimeout  = 10 * time.Second
)

// afterTransitionKVWriteForTest is invoked inside the CAS step, after the
// approval store answered and before the step's result is journaled. A
// non-nil error makes Restate retry the step, as a crash after the KV write
// would. onAlreadyMineForTest is invoked when a retried step finds the record
// already in its target state by its own author. Both exist only in the test
// binary (SIG-15).
var (
	afterTransitionKVWriteForTest func(approvalKey string, won bool) error
	onAlreadyMineForTest          func(approvalKey string)
)

// sealRetryDuration bounds the seal step's retries: at most a third of a
// caller's 10 s budget (§17).
var sealRetryDuration = 3 * time.Second

// Binding is what delivery needs to address and authorise a run's signals: the
// call token's run binding (§2.5), the internal thread id that addresses the
// run key, the issuer and its app name, the thread's snapshot of the signals
// capability, and the run's maximum end. The run supplies it with its first
// transition or enqueue; a run whose snapshot has no signals capability gets
// no signals (§17).
type Binding struct {
	Iss     string           `json:"iss"`
	AppName string           `json:"app_name,omitempty"`
	Sub     string           `json:"sub"`
	Tenant  string           `json:"tenant"`
	Thread  string           `json:"thread"`
	Space   string           `json:"space,omitempty"`
	MJTI    string           `json:"mjti"`
	Agent   string           `json:"agent,omitempty"`
	Grant   string           `json:"grant,omitempty"`
	AT      string           `json:"at"`
	Signals appauth.Endpoint `json:"signals"`
	MaxEnd  int64            `json:"max_end,omitempty"`
}

// HasSignals reports whether the thread's snapshot had the signals capability.
func (b *Binding) HasSignals() bool {
	return b != nil && b.Signals.URL != "" && b.Signals.Audience != ""
}

func (b *Binding) appName() telemetry.AppName {
	if b == nil {
		return telemetry.UnknownAppName()
	}
	if app := telemetry.AppNameFromRegistry(b.AppName); !app.IsZero() {
		return app
	}
	return telemetry.UnknownAppName()
}

// TransitionInput is the exclusive handler's input. ApprovalKey names the
// approval record this transition changes; From and To are its states. When
// From is StateNone the record is created pending. Decision and Approver are
// the fields Approve stores; Author makes a replayed transition idempotent.
// Signals are enqueued in order when the record is (or already was) in To.
type TransitionInput struct {
	ApprovalKey  string `json:"approval_key"`
	From         string `json:"from"`
	To           string `json:"to"`
	Author       string `json:"author"`
	Decision     string `json:"decision,omitempty"`
	Approver     string `json:"approver,omitempty"`
	Confirmation string `json:"confirmation,omitempty"`
	Outcome      string `json:"outcome,omitempty"`
	ActionHash   string `json:"action_hash,omitempty"`
	// StopReason is the reason of the run_stopped in Signals, for a move to
	// cancelled that ends the run. It is stored on the approval record in the
	// same CAS, so the run record can take the reason that was emitted.
	StopReason string   `json:"stop_reason,omitempty"`
	Binding    *Binding `json:"binding,omitempty"`
	Signals    []Signal `json:"signals,omitempty"`
}

// TransitionResult reports whether this call won the state change and the
// record as stored afterwards.
type TransitionResult struct {
	Won     bool                 `json:"won"`
	Current approvalstate.Record `json:"current"`
}

// EnqueueInput queues signals that are not an approval transition, such as
// run_stopped. Binding is optional; the first one the object sees is kept.
type EnqueueInput struct {
	Binding *Binding `json:"binding,omitempty"`
	Signals []Signal `json:"signals"`
}

// AckInput answers one attempt: the app's ACCEPTED, DUPLICATE or STALE.
type AckInput struct {
	ChainID  string `json:"chain_id"`
	SignalID string `json:"signal_id"`
	Attempt  int    `json:"attempt"`
	Result   string `json:"result"`
}

// FailInput records one failed or paused attempt.
type FailInput struct {
	ChainID  string `json:"chain_id"`
	SignalID string `json:"signal_id"`
	Attempt  int    `json:"attempt"`
	// Paused marks an attempt that made no call because the signals
	// capability is suspended or the registry could not be read.
	Paused bool `json:"paused,omitempty"`
	// CutoffUnknown marks a paused attempt whose run has no known maximum
	// end, so its cutoff cannot be computed.
	CutoffUnknown bool `json:"cutoff_unknown,omitempty"`
}

// DropInput drops the head and every signal behind it.
type DropInput struct {
	ChainID  string `json:"chain_id"`
	SignalID string `json:"signal_id"`
	Attempt  int    `json:"attempt"`
	Reason   string `json:"reason"`
}

// Queued is one pending signal: its id, kind, seq and sealed body.
type Queued struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Seq    uint64 `json:"seq"`
	Sealed []byte `json:"sealed"`
}

// Head is the shared handler's answer: the in-flight signal, its chain and
// attempt, and the run's binding. It is for the delivery service only; other
// readers use QueueState.
type Head struct {
	Present bool     `json:"present"`
	ChainID string   `json:"chain_id,omitempty"`
	Attempt int      `json:"attempt,omitempty"`
	Signal  Queued   `json:"signal"`
	Binding *Binding `json:"binding,omitempty"`
}

// outbox is the object's state.
type outbox struct {
	Binding *Binding          `json:"binding,omitempty"`
	Counter uint64            `json:"counter"`
	Seen    map[string]uint64 `json:"seen,omitempty"`
	Queue   []Queued          `json:"queue,omitempty"`
	ChainID string            `json:"chain_id,omitempty"`
	Attempt int               `json:"attempt,omitempty"`
	// RunStopped is set once a run_stopped reached the object (queued or
	// not, for instance an app without signals): the run has ended, and no
	// approval may be created for it any more. Absent in older state means
	// false; Seen is checked as well.
	RunStopped bool `json:"run_stopped,omitempty"`
	// hadQueue records whether the queue held anything when the handler
	// loaded the state; it is never stored.
	hadQueue bool
}

// errRunEnded is the terminal 410 a creating Transition answers once the
// run's run_stopped reached its outbox.
var errRunEnded = restate.ToTerminalError(errors.New("run signals: the run already stopped; no approval is created"), restate.WithErrorCode(http.StatusGone))

// AttemptInput is the delivery service's input: the object key's parts and
// the chain the attempt belongs to.
type AttemptInput struct {
	TK      tenancy.Key `json:"tk"`
	Run     string      `json:"run"`
	ChainID string      `json:"chain_id"`
}

// Object is the virtual object registered as "RunSignals".
type Object struct {
	Approvals *approvalstate.Store
	// Sealer seals pending bodies. Without it the object changes approval
	// records but queues no signal.
	Sealer *Sealer
	// Audit sends anomaly records (a drop, a STALE answer, an exhausted seq)
	// to the RunSignalAudit service as one-way messages, so a slow or failing
	// audit stream never holds the object's lock. False writes none (a test
	// that does not register the service).
	Audit bool
	// InitialBackoff and MaxBackoff bound the delay between failed attempts;
	// zero means 1 s and 5 minutes.
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	// Backlog is the signal backlog index the ops scanner reads
	// (agentruntime.signals.backlog, .oldest_age, .stalled). Nil writes none.
	Backlog *BacklogStore
	// Callers verifies the signed caller of the public Transition. Nil
	// refuses every public Transition (fail closed); TransitionInternal and
	// Rearm, which only Restate handlers reach, do not use it.
	Callers *callerauth.Verifier
}

// RunSignals is an alias for the virtual object type.
type RunSignals = Object

// ServiceName pins the registered object name.
func (o *Object) ServiceName() string { return "RunSignals" }

// ObjectKey returns the Restate object key "<tenant key>/<run>".
func ObjectKey(tk tenancy.Key, run string) (string, error) {
	if tk.IsZero() {
		return "", restate.TerminalErrorf("run signals: tenant key is invalid")
	}
	if _, err := tenancy.ParseKey(tk.String()); err != nil {
		return "", restate.TerminalErrorf("run signals: tenant key is invalid")
	}
	if !natsx.ValidID(run) {
		return "", restate.TerminalErrorf("run signals: run id is invalid")
	}
	return tk.String() + "/" + run, nil
}

// TransitionAudience is the aud a caller token for the public Transition
// carries.
var TransitionAudience = callerauth.Audience("RunSignals", "Transition")

// errBindingRefused refuses a caller-supplied Binding on a public non-creation
// transition: only the run supplies its binding, and it does so through
// TransitionInternal.
var errBindingRefused = restate.ToTerminalError(errors.New("run signals: a binding is not accepted on this transition"), restate.WithErrorCode(http.StatusBadRequest))

// Transition is the public exclusive handler, for callers outside Restate that
// reach it through the ingress: the gateway (app decisions and continuations)
// and the runtime's own goroutines (hold sweeper, capability-expiry watcher,
// in-flight stopper). It first requires a signed caller listed for
// RunSignals/Transition (callerauth, verified once in a journaled step) and
// answers every refusal with the same opaque error. A caller-supplied Binding
// on a non-creation transition is refused. Then it does what
// TransitionInternal does.
func (o *Object) Transition(ctx restate.ObjectContext, in TransitionInput) (TransitionResult, error) {
	if err := callerauth.Require(ctx, o.Callers, TransitionAudience); err != nil {
		return TransitionResult{}, err
	}
	if in.Binding != nil && in.From != "" && in.From != StateNone {
		return TransitionResult{}, errBindingRefused
	}
	return o.transition(ctx, in)
}

// TransitionInternal is the ingress-private twin of Transition, for callers
// inside Restate: the run, Run/Abandon and AppControl. Restate refuses it at
// the ingress, so only another handler can call it; it needs no caller token.
func (o *Object) TransitionInternal(ctx restate.ObjectContext, in TransitionInput) (TransitionResult, error) {
	return o.transition(ctx, in)
}

// transition creates the pending record when From is StateNone, or CASes the
// record from From to To, treating a record already in To by the same Author
// as won so a replayed call is idempotent. Then, in the same handler, it
// enqueues in.Signals when the record is in To, whoever put it there: the
// deterministic signal ids make a second enqueue a no-op.
func (o *Object) transition(ctx restate.ObjectContext, in TransitionInput) (TransitionResult, error) {
	if o.Approvals == nil {
		return TransitionResult{}, restate.TerminalErrorf("run signals: approval store is not configured")
	}
	tk, run, err := parseObjectKey(restate.Key(ctx))
	if err != nil {
		return TransitionResult{}, err
	}
	approvalKey, err := approvalKeyForObject(tk, run, in.ApprovalKey)
	if err != nil {
		return TransitionResult{}, err
	}
	if in.Author == "" {
		return TransitionResult{}, restate.TerminalErrorf("run signals: transition author is required")
	}
	if err := checkStopReason(run, in); err != nil {
		return TransitionResult{}, err
	}
	// The signals are sealed before the record changes: a store that cannot
	// seal answers Unavailable and leaves the approval record as it was.
	var st outbox
	withSignals := in.Binding != nil || len(in.Signals) > 0
	if withSignals {
		if st, err = o.load(ctx); err != nil {
			return TransitionResult{}, err
		}
		bind(&st, in.Binding)
		if in.Signals, err = o.prepare(ctx, tk, run, &st, in.Signals); err != nil {
			return TransitionResult{}, err
		}
	}
	var res TransitionResult
	if in.From == "" || in.From == StateNone {
		if in.To != approvalstate.StatePending {
			return TransitionResult{}, restate.TerminalErrorf("run signals: creation must move to pending")
		}
		// The object serializes creation and run_stopped: once the run's
		// run_stopped arrived, no approval (and no approval_requested) is
		// created for it.
		if !withSignals {
			if st, err = o.load(ctx); err != nil {
				return TransitionResult{}, err
			}
		}
		if st.RunStopped || runStoppedSeen(&st, run) {
			return TransitionResult{}, errRunEnded
		}
		res, err = restate.Run(ctx, func(rc restate.RunContext) (TransitionResult, error) {
			created, err := o.Approvals.Create(rc, approvalKey, in.Author, in.ActionHash)
			if err != nil {
				return TransitionResult{}, transportError(err)
			}
			won := created.State == approvalstate.StatePending && created.Author == in.Author
			return TransitionResult{Won: won, Current: created}, nil
		})
	} else {
		if in.To == "" {
			return TransitionResult{}, restate.TerminalErrorf("run signals: transition target state is required")
		}
		from := approvalstate.Record{State: in.From}
		to := approvalstate.Record{
			State:        in.To,
			Decision:     in.Decision,
			Approver:     in.Approver,
			Confirmation: in.Confirmation,
			Author:       in.Author,
			Outcome:      in.Outcome,
			StopReason:   in.StopReason,
		}
		res, err = restate.Run(ctx, func(rc restate.RunContext) (TransitionResult, error) {
			won, current, err := o.Approvals.Transition(rc, approvalKey, from, to)
			if err != nil {
				return TransitionResult{}, transportError(err)
			}
			if afterTransitionKVWriteForTest != nil {
				if err := afterTransitionKVWriteForTest(approvalKey, won); err != nil {
					return TransitionResult{}, err
				}
			}
			if !won && current.State == in.To && current.Author == in.Author {
				// A retried step whose first try wrote the record: already mine.
				if onAlreadyMineForTest != nil {
					onAlreadyMineForTest(approvalKey)
				}
				won = true
			}
			return TransitionResult{Won: won, Current: current}, nil
		})
	}
	if err != nil {
		return TransitionResult{}, err
	}
	if in.StopReason != "" && !res.Won && res.Current.State == in.To {
		// A losing cancel: the record is cancelled, by a transition that
		// may have sent no run_stopped. When this call's run_stopped is the
		// first for the run and no reason is stored, store its reason
		// before queueing it (the run record copies the stored reason). When
		// another reason is stored, queue no run_stopped of this call's.
		if res.Current.StopReason == "" && !runStoppedSeen(&st, run) {
			res, err = restate.Run(ctx, func(rc restate.RunContext) (TransitionResult, error) {
				cur, err := o.Approvals.SetStopReason(rc, approvalKey, in.To, in.StopReason)
				if err != nil {
					return TransitionResult{}, transportError(err)
				}
				return TransitionResult{Won: false, Current: cur}, nil
			})
			if err != nil {
				return TransitionResult{}, err
			}
		}
		if res.Current.StopReason != in.StopReason {
			in.Signals = withoutRunStopped(in.Signals)
		}
	}
	if !withSignals {
		return res, nil
	}
	if res.Current.State == in.To {
		if err := o.enqueue(ctx, tk, run, &st, in.Signals); err != nil {
			return TransitionResult{}, err
		}
	}
	restate.Set(ctx, stateOutbox, st)
	o.noteBacklog(ctx, tk, run, &st)
	return res, nil
}

// RearmInput registers the awakeable a run waits on for its pending approval.
type RearmInput struct {
	ApprovalKey string `json:"approval_key"`
	Awakeable   string `json:"awakeable"`
}

// Rearm is the ingress-private handler the run calls after a wake the record
// did not explain: it stores the run's fresh awakeable on the still-pending
// record (one CAS, through the single writer), so every decider resolves the
// awakeable the run now waits on. It returns the record as stored; a record
// that is no longer pending is returned unchanged and the run acts on it.
func (o *Object) Rearm(ctx restate.ObjectContext, in RearmInput) (approvalstate.Record, error) {
	if o.Approvals == nil {
		return approvalstate.Record{}, restate.TerminalErrorf("run signals: approval store is not configured")
	}
	tk, run, err := parseObjectKey(restate.Key(ctx))
	if err != nil {
		return approvalstate.Record{}, err
	}
	approvalKey, err := approvalKeyForObject(tk, run, in.ApprovalKey)
	if err != nil {
		return approvalstate.Record{}, err
	}
	if !natsx.ValidID(in.Awakeable) {
		return approvalstate.Record{}, restate.TerminalErrorf("run signals: awakeable id is invalid")
	}
	return restate.Run(ctx, func(rc restate.RunContext) (approvalstate.Record, error) {
		rec, err := o.Approvals.SetAwakeable(rc, approvalKey, in.Awakeable)
		if err != nil {
			return approvalstate.Record{}, transportError(err)
		}
		return rec, nil
	})
}

// runStoppedSeen reports whether the run's outbox already took a run_stopped.
func runStoppedSeen(st *outbox, run string) bool {
	_, seen := st.Seen[SignalID(run, KindRunStopped)]
	return seen
}

// withoutRunStopped drops run_stopped from signals.
func withoutRunStopped(signals []Signal) []Signal {
	out := make([]Signal, 0, len(signals))
	for _, sig := range signals {
		if sig.Kind != KindRunStopped {
			out = append(out, sig)
		}
	}
	return out
}

// checkStopReason requires a transition's StopReason to be a closed-list
// reason on a move to cancelled, carried by exactly the run_stopped it sends:
// a stored reason never differs from the emitted one.
func checkStopReason(run string, in TransitionInput) error {
	if in.StopReason == "" {
		// A move to cancelled that sends run_stopped must store its reason.
		if in.To == approvalstate.StateCancelled {
			for _, sig := range in.Signals {
				if sig.Kind == KindRunStopped {
					return restate.TerminalErrorf("run signals: run_stopped without its stop reason")
				}
			}
		}
		return nil
	}
	reason, ok := stopReasons[in.StopReason]
	if !ok || in.To != approvalstate.StateCancelled {
		return restate.TerminalErrorf("run signals: stop reason is invalid for this transition")
	}
	for _, sig := range in.Signals {
		if sig.Kind != KindRunStopped || sig.ID != SignalID(run, KindRunStopped) {
			continue
		}
		if body, isStop := sig.Payload.(*agentsv1.RunStoppedSignal); isStop && body.GetReason() != reason {
			return restate.TerminalErrorf("run signals: stop reason does not match run_stopped")
		}
		return nil
	}
	return restate.TerminalErrorf("run signals: stop reason without run_stopped")
}

// Enqueue queues signals that are not an approval transition. A signal id
// already seen is ignored and keeps its seq.
func (o *Object) Enqueue(ctx restate.ObjectContext, in EnqueueInput) error {
	tk, run, err := parseObjectKey(restate.Key(ctx))
	if err != nil {
		return err
	}
	st, err := o.load(ctx)
	if err != nil {
		return err
	}
	bind(&st, in.Binding)
	signals, err := o.prepare(ctx, tk, run, &st, in.Signals)
	if err != nil {
		return err
	}
	if err := o.enqueue(ctx, tk, run, &st, signals); err != nil {
		return err
	}
	restate.Set(ctx, stateOutbox, st)
	o.noteBacklog(ctx, tk, run, &st)
	return nil
}

// Head is the shared, read-only handler the delivery service reads the
// in-flight signal through.
func (o *Object) Head(ctx restate.ObjectSharedContext) (Head, error) {
	if headFailForTest != nil {
		if err := headFailForTest(restate.Key(ctx)); err != nil {
			return Head{}, err
		}
	}
	st, err := restate.Get[outbox](ctx, stateOutbox)
	if err != nil {
		return Head{}, err
	}
	if len(st.Queue) == 0 || st.ChainID == "" {
		return Head{Binding: st.Binding}, nil
	}
	return Head{Present: true, ChainID: st.ChainID, Attempt: st.Attempt, Signal: st.Queue[0], Binding: st.Binding}, nil
}

// headFailForTest, when set, fails a Head read of the object key it names
// (non-terminally, so Restate retries it). It exists only in the test binary,
// so a test can stage a Head outage under a waiting Attempt.
var headFailForTest func(key string) error

// QueueState is the metadata-only answer of the QueueState handler: whether
// the run's outbox holds a signal, and how many. It carries no binding, id,
// seq or body, so a reader outside the delivery path (the ops scanner) never
// sees a raw tenant, person, thread or run id.
type QueueState struct {
	Present bool `json:"present"`
	Length  int  `json:"length"`
}

// QueueState is a shared, read-only handler: it never waits for or takes the
// object's lock, and answers only the queue's presence and length.
func (o *Object) QueueState(ctx restate.ObjectSharedContext) (QueueState, error) {
	st, err := restate.Get[outbox](ctx, stateOutbox)
	if err != nil {
		return QueueState{}, err
	}
	return QueueState{Present: len(st.Queue) > 0, Length: len(st.Queue)}, nil
}

// Ack ends the head's delivery on the app's answer and sends the next signal
// at once. It applies only when the chain, signal id and attempt match the
// head; anything else is ignored and counted.
func (o *Object) Ack(ctx restate.ObjectContext, in AckInput) error {
	tk, run, err := parseObjectKey(restate.Key(ctx))
	if err != nil {
		return err
	}
	st, err := o.load(ctx)
	if err != nil {
		return err
	}
	app := st.Binding.appName()
	if !matchesHead(st, in.ChainID, in.SignalID, in.Attempt) {
		return countStep(ctx, app, telemetry.SignalIgnored, 1)
	}
	outcome, attempt := telemetry.SignalAccepted, telemetry.SignalAttemptApplied
	switch in.Result {
	case ResultAccepted:
	case ResultDuplicate:
		outcome, attempt = telemetry.SignalDuplicate, telemetry.SignalAttemptDuplicate
	case ResultStale:
		outcome, attempt = telemetry.SignalStale, telemetry.SignalAttemptStale
	default:
		return restate.TerminalErrorf("run signals: unknown acknowledgement")
	}
	head := st.Queue[0]
	st.Queue = st.Queue[1:]
	if err := countAttemptStep(ctx, app, outcome, head.Kind, attempt); err != nil {
		return err
	}
	if outcome == telemetry.SignalStale {
		// With one in flight and signal_id checked first, STALE means a
		// runtime fault: record it as an anomaly.
		o.sendAudit(ctx, tk, run, audit.SignalStale, head.ID, []string{head.Kind})
	}
	advance(ctx, tk, run, &st)
	restate.Set(ctx, stateOutbox, st)
	o.noteBacklog(ctx, tk, run, &st)
	return nil
}

// Fail records a failed (or paused) attempt and schedules the next one as a
// delayed message, 1 s doubling to 5 minutes. It applies only when the chain,
// signal id and attempt match the head, so a late Fail never starts a second
// chain.
func (o *Object) Fail(ctx restate.ObjectContext, in FailInput) error {
	tk, run, err := parseObjectKey(restate.Key(ctx))
	if err != nil {
		return err
	}
	st, err := o.load(ctx)
	if err != nil {
		return err
	}
	app := st.Binding.appName()
	if !matchesHead(st, in.ChainID, in.SignalID, in.Attempt) {
		return countStep(ctx, app, telemetry.SignalIgnored, 1)
	}
	outcome := telemetry.SignalFailed
	switch {
	case in.CutoffUnknown:
		outcome = telemetry.SignalCutoffUnknown
	case in.Paused:
		outcome = telemetry.SignalPaused
	}
	// A paused attempt made no call, so it is no delivery attempt; a failed
	// call is counted with the head's kind in the same journaled step.
	if outcome == telemetry.SignalFailed {
		err = countAttemptStep(ctx, app, outcome, st.Queue[0].Kind, telemetry.SignalAttemptFailed)
	} else {
		err = countStep(ctx, app, outcome, 1)
	}
	if err != nil {
		return err
	}
	delay := o.backoff(st.Attempt)
	st.Attempt++
	restate.ServiceSend(ctx, DeliveryServiceName, "Attempt").
		Send(AttemptInput{TK: tk, Run: run, ChainID: st.ChainID}, restate.WithDelay(delay))
	restate.Set(ctx, stateOutbox, st)
	// The queue is unchanged; the write refreshes the entry's write time, so
	// the scanner sees a live chain and does not count it stalled.
	o.noteBacklog(ctx, tk, run, &st)
	return nil
}

// Drop drops the head and every signal behind it, counts each and writes one
// audit record, and ends the chain. It applies only when the chain, signal id
// and attempt match the head.
func (o *Object) Drop(ctx restate.ObjectContext, in DropInput) error {
	tk, run, err := parseObjectKey(restate.Key(ctx))
	if err != nil {
		return err
	}
	st, err := o.load(ctx)
	if err != nil {
		return err
	}
	app := st.Binding.appName()
	if !matchesHead(st, in.ChainID, in.SignalID, in.Attempt) {
		return countStep(ctx, app, telemetry.SignalIgnored, 1)
	}
	outcome, auditOutcome := telemetry.SignalExpired, audit.SignalExpired
	switch in.Reason {
	case DropExpired:
	case DropCapabilityOff:
		outcome, auditOutcome = telemetry.SignalCapabilityOff, audit.SignalCapabilityOff
	default:
		return restate.TerminalErrorf("run signals: unknown drop reason")
	}
	kinds := make([]string, 0, len(st.Queue))
	for _, q := range st.Queue {
		kinds = append(kinds, q.Kind)
	}
	if err := countStep(ctx, app, outcome, int64(len(st.Queue))); err != nil {
		return err
	}
	o.sendAudit(ctx, tk, run, auditOutcome, st.Queue[0].ID, kinds)
	st.Queue = nil
	st.ChainID = ""
	st.Attempt = 0
	restate.Set(ctx, stateOutbox, st)
	o.noteBacklog(ctx, tk, run, &st)
	return nil
}

// R5: ShredRun/ShredThread drops every pending signal of the run here.

// load reads the object's state, initialising the seen set.
func (o *Object) load(ctx restate.ObjectContext) (outbox, error) {
	st, err := restate.Get[outbox](ctx, stateOutbox)
	if err != nil {
		return outbox{}, err
	}
	if st.Seen == nil {
		st.Seen = make(map[string]uint64)
	}
	st.hadQueue = len(st.Queue) > 0
	return st, nil
}

// bind keeps the first binding the object sees: the run's identity does not
// change, and no later caller may replace it.
func bind(st *outbox, b *Binding) {
	if st.Binding != nil || b == nil {
		return
	}
	copied := *b
	st.Binding = &copied
}

// queueable reports whether a signal would be queued now: new, for an app
// with the signals capability, with a sealer configured.
func (o *Object) queueable(st *outbox, sig Signal) bool {
	if _, seen := st.Seen[sig.ID]; seen {
		return false
	}
	// No signals capability in the thread's snapshot: the app reconciles
	// through GetRunStatus and receives no signal (§17).
	return st.Binding.HasSignals()
}

// prepare checks every signal's id against its run and transition and seals
// the bodies that would be queued and are not sealed yet, in one journaled
// step retried for at most sealRetryDuration. On final failure it answers
// Unavailable (503) before anything changed.
func (o *Object) prepare(ctx restate.ObjectContext, tk tenancy.Key, run string, st *outbox, signals []Signal) ([]Signal, error) {
	out := make([]Signal, 0, len(signals))
	var toSeal []int
	for _, sig := range signals {
		transition, err := transitionOf(sig)
		if err != nil {
			return nil, restate.ToTerminalError(err)
		}
		if sig.ID != SignalID(run, transition) {
			return nil, restate.TerminalErrorf("run signals: signal id does not match its run and body")
		}
		if len(sig.Sealed) == 0 && o.queueable(st, sig) {
			toSeal = append(toSeal, len(out))
		}
		out = append(out, sig)
	}
	if len(toSeal) == 0 {
		return out, nil
	}
	if !o.Sealer.configured() {
		warnUnsealed()
		return out, nil
	}
	at := st.Binding.AT
	sealed, err := restate.Run(ctx, func(rc restate.RunContext) ([][]byte, error) {
		cctx, cancel := context.WithTimeout(rc, sealTimeout)
		defer cancel()
		res := make([][]byte, 0, len(toSeal))
		for _, i := range toSeal {
			b, err := o.Sealer.seal(cctx, tk, at, run, out[i])
			if err != nil {
				return nil, errors.New("run signals: seal the signal body")
			}
			res = append(res, b)
		}
		return res, nil
	}, restate.WithMaxRetryDuration(sealRetryDuration), restate.WithInitialRetryInterval(100*time.Millisecond))
	if err != nil {
		return nil, restate.ToTerminalError(errors.New("run signals: the signal store is unavailable"),
			restate.WithErrorCode(http.StatusServiceUnavailable))
	}
	for j, i := range toSeal {
		out[i].Sealed = sealed[j]
		out[i].Payload = nil
	}
	return out, nil
}

// enqueue queues each new, sealed signal with the next seq and starts a
// delivery chain when none is in flight. Signals arrive sealed from prepare
// (or from the caller, which sealed approval_requested itself).
func (o *Object) enqueue(ctx restate.ObjectContext, tk tenancy.Key, run string, st *outbox, signals []Signal) error {
	for _, sig := range signals {
		if sig.Kind == KindRunStopped {
			st.RunStopped = true
		}
		if !o.queueable(st, sig) {
			continue
		}
		if len(sig.Sealed) == 0 || !o.Sealer.configured() {
			// An object without a sealer is not configured for signals (no
			// delivery service runs beside it): nothing is queued, and
			// plaintext never rests here.
			warnUnsealed()
			continue
		}
		if st.Counter >= appauth.MaxSignalSeq {
			if err := countStep(ctx, st.Binding.appName(), telemetry.SignalSeqExhausted, 1); err != nil {
				return err
			}
			o.sendAudit(ctx, tk, run, audit.SignalSeqExhausted, sig.ID, []string{sig.Kind})
			continue
		}
		st.Counter++
		st.Seen[sig.ID] = st.Counter
		st.Queue = append(st.Queue, Queued{ID: sig.ID, Kind: sig.Kind, Seq: st.Counter, Sealed: sig.Sealed})
	}
	if st.ChainID == "" && len(st.Queue) > 0 {
		st.ChainID = restate.UUID(ctx).String()
		st.Attempt = 1
		restate.ServiceSend(ctx, DeliveryServiceName, "Attempt").
			Send(AttemptInput{TK: tk, Run: run, ChainID: st.ChainID})
	}
	return nil
}

// advance moves to the next signal after an acknowledgement: the same chain
// sends it at once, or the chain ends when the queue is empty.
func advance(ctx restate.ObjectContext, tk tenancy.Key, run string, st *outbox) {
	if len(st.Queue) == 0 {
		st.Queue = nil
		st.ChainID = ""
		st.Attempt = 0
		return
	}
	st.Attempt = 1
	restate.ServiceSend(ctx, DeliveryServiceName, "Attempt").
		Send(AttemptInput{TK: tk, Run: run, ChainID: st.ChainID})
}

// backoff is the delay after the given (1-based) failed attempt.
func (o *Object) backoff(attempt int) time.Duration {
	initial, maxDelay := o.InitialBackoff, o.MaxBackoff
	if initial <= 0 {
		initial = DefaultInitialBackoff
	}
	if maxDelay <= 0 {
		maxDelay = DefaultMaxBackoff
	}
	d := initial
	for i := 1; i < attempt; i++ {
		d *= 2
		if d >= maxDelay {
			return maxDelay
		}
	}
	return min(d, maxDelay)
}

// matchesHead is the final W-1 condition: an answer applies only to the
// current head of the current chain at the current attempt.
func matchesHead(st outbox, chainID, signalID string, attempt int) bool {
	return st.ChainID != "" && len(st.Queue) > 0 &&
		chainID == st.ChainID && signalID == st.Queue[0].ID && attempt == st.Attempt
}

// countStep counts n signals with one outcome inside a journaled step, so a
// replayed handler does not count twice.
func countStep(ctx restate.Context, app telemetry.AppName, outcome telemetry.SignalOutcome, n int64) error {
	_, err := restate.Run(ctx, func(rc restate.RunContext) (struct{}, error) {
		telemetry.Metrics().AppSignals.Add(rc, app, outcome, n)
		return struct{}{}, nil
	})
	return err
}

// countAttemptStep counts one answered or failed delivery attempt: the signal
// outcome on agentruntime.app.signals and the attempt, by the head's kind, on
// agentruntime.signals.attempts. Both are recorded inside the one journaled
// step countStep already made, so the journal keeps its shape and a replayed
// handler counts neither twice.
func countAttemptStep(ctx restate.Context, app telemetry.AppName, outcome telemetry.SignalOutcome, kind string, attempt telemetry.SignalAttemptOutcome) error {
	_, err := restate.Run(ctx, func(rc restate.RunContext) (struct{}, error) {
		m := telemetry.Metrics()
		m.AppSignals.Add(rc, app, outcome, 1)
		m.SignalAttempts.Add(rc, app, telemetry.SignalKind(kind), attempt)
		return struct{}{}, nil
	})
	return err
}

// sendAudit sends one signal audit record to the RunSignalAudit service as a
// one-way message: the object's lock is never held while the audit stream is
// slow or down, and the service retries on its own. The event id is derived
// from the run, the outcome and the head's signal id, so a retried publish is
// deduplicated by the stream.
func (o *Object) sendAudit(ctx restate.ObjectContext, tk tenancy.Key, run, outcome, signalID string, kinds []string) {
	if !o.Audit {
		return
	}
	sum := sha256.Sum256([]byte(run + "\x00" + outcome + "\x00" + signalID))
	restate.ServiceSend(ctx, AuditServiceName, "Publish").Send(audit.SignalRecord{
		TenantKey: tk,
		Run:       run,
		Outcome:   outcome,
		Kinds:     kinds,
		Count:     len(kinds),
		EventID:   "sig-" + hex.EncodeToString(sum[:])[:40],
	})
}

var unsealedOnce sync.Once

// warnUnsealed logs once that signals are not queued because no sealer is
// configured. The line carries no identifier.
func warnUnsealed() {
	unsealedOnce.Do(func() {
		slog.Warn("run signals: no sealer is configured; signals are not queued")
	})
}

// parseObjectKey splits "<tenant key>/<run>" and validates both halves.
func parseObjectKey(key string) (tenancy.Key, string, error) {
	rawKey, run, ok := strings.Cut(key, "/")
	if !ok || strings.Contains(run, "/") {
		return tenancy.Key{}, "", restate.TerminalErrorf("run signals: key must be <tenant key>/<run>")
	}
	tk, err := tenancy.ParseKey(rawKey)
	if err != nil {
		return tenancy.Key{}, "", restate.TerminalErrorf("run signals: tenant key is invalid")
	}
	if !natsx.ValidID(run) {
		return tenancy.Key{}, "", restate.TerminalErrorf("run signals: run id is invalid")
	}
	return tk, run, nil
}

// approvalKeyForObject checks that the approval key belongs to this object's
// tenant key and run.
func approvalKeyForObject(tk tenancy.Key, run, key string) (string, error) {
	if err := approvalstate.ValidateKey(key); err != nil {
		return "", restate.TerminalErrorf("run signals: approval key is invalid")
	}
	prefix := tk.String() + "." + run + "."
	if !strings.HasPrefix(key, prefix) {
		return "", restate.TerminalErrorf("run signals: approval key belongs to another run")
	}
	if !natsx.ValidID(strings.TrimPrefix(key, prefix)) {
		return "", restate.TerminalErrorf("run signals: approval key is invalid")
	}
	return key, nil
}

// transportError turns a store failure into a Restate error without carrying
// identifiers. A missing (or purged) approval record is a permanent conflict,
// not a transient failure, so its ingress status is 4xx and callers such as the
// capability watcher can skip it instead of retrying forever.
func transportError(err error) error {
	if errors.Is(err, approvalstate.ErrNotFound) {
		return restate.ToTerminalError(errors.New("run signals: approval record is not found"), restate.WithErrorCode(http.StatusConflict))
	}
	return restate.ToTerminalError(err)
}
