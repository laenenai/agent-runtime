package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// cancelKVTimeout bounds one KV read or write inside the cancel handler's
// journaled steps.
const cancelKVTimeout = 2 * time.Second

// endThreadListTimeout bounds the run-record scan inside AppControl/EndThread.
const endThreadListTimeout = 10 * time.Second

// afterCancelApplyForTest is invoked after the handler has durably written the
// cancel record and before it changes any approval record or resolves an
// awakeable. It exists only in the test binary so a test can simulate an
// invocation crash between the two and let Restate's retry recover.
var afterCancelApplyForTest func() error

// beforeCancelApplyForTest is invoked after the step-1 lookup and before the
// step-2 CAS. It exists only in the test binary so a test can move a run to a
// new pending approval between the two steps.
var beforeCancelApplyForTest func() error

// beforeCancelApprovalCancelForTest is invoked just before the running-run
// branch changes a pending approval to cancelled. It exists only in the test
// binary so a racing hold or approval can win the CAS deterministically.
var beforeCancelApprovalCancelForTest func(approvalID string) error

// afterEndThreadListForTest is invoked after EndThread's first run listing. It
// exists only in the test binary so a test can start a run between that listing
// and the tombstone in the old order and prove the second listing cancels it.
var afterEndThreadListForTest func()

// beforeEndThreadHeldCancelForTest is invoked just before EndThread moves a
// held run with no pending approval to cancelled. It exists only in the test
// binary so a test can move the run on first and make that transition lose.
var beforeEndThreadHeldCancelForTest func(run string) error

// afterHoldCancelTransitionForTest is invoked after the run's own held ->
// cancelled Transition on its hold path and before its run-record CAS. It
// exists only in the test binary.
var afterHoldCancelTransitionForTest func(approvalID string) error

// beforeCancelHeldRecordCASForTest is invoked just before cancelHeld moves the
// run record to cancelled. It exists only in the test binary so another
// canceller can win that CAS.
var beforeCancelHeldRecordCASForTest func(run string) error

// CancelInput is the durable input of AppControl/Cancel. TK, AT (the internal
// thread id) and MJTI name the target; Command is the verified cancel_run
// control command.
type CancelInput struct {
	TK      tenancy.Key            `json:"tk"`
	AT      string                 `json:"at"`
	MJTI    string                 `json:"mjti"`
	Command appauth.ControlCommand `json:"command"`
}

// EndThreadInput is the durable input of AppControl/EndThread. TK and AT name
// the thread; Command is the verified end_thread control command.
type EndThreadInput struct {
	TK      tenancy.Key            `json:"tk"`
	AT      string                 `json:"at"`
	Command appauth.ControlCommand `json:"command"`
}

// endThreadRun is one running or held run of the ended thread, read in a
// journaled step before cancellation.
type endThreadRun struct {
	Run             string `json:"run"`
	PendingApproval string `json:"pending_approval,omitempty"`
}

// AppControl is the Restate service ("AppControl") whose Cancel handler applies
// one app-signed cancel_run durably: it records the cancel, cancels a pending
// or held approval through RunSignals/Transition, resolves the waiting run's
// awakeable and discards held state.
type AppControl struct {
	Controls *appcontrols.Store
	// Store is an alias for Controls; tests and embeddings may set either.
	Store   *appcontrols.Store
	Records *runrecord.Store
	// Approvals reads approval records when a repeated cancel re-enqueues
	// run_stopped; without it the store is opened from JS.
	Approvals *approvalstate.Store
	Held      *heldstate.Store
	HeldStore *heldstate.Store
	JS        jetstream.JetStream
	Keys      keyring.KeyManager
	// Callers verifies the signed caller of Cancel and EndThread (the
	// gateway, role apigw): both are public, and public means signed. Nil
	// refuses every call (fail closed).
	Callers *callerauth.Verifier
}

// The caller-token audiences of AppControl's public handlers. AppControl is
// unkeyed, so a token's key claim is empty, and the check runs at admission:
// an unkeyed service never waits on a lock.
var (
	appControlCancelAudience    = callerauth.Audience("AppControl", "Cancel")
	appControlEndThreadAudience = callerauth.Audience("AppControl", "EndThread")
)

// ServiceName pins the registered service name.
func (s *AppControl) ServiceName() string { return "AppControl" }

// cancelLookup is the journaled step-1 answer: whether the mjti maps to a run
// record and, if so, that record.
type cancelLookup struct {
	NotStarted      bool
	RunID           string
	State           string
	PendingApproval string
}

// cancelRunState is one journaled read of the run record.
type cancelRunState struct {
	Found           bool
	State           string
	PendingApproval string
}

// cancelTerminal builds a permanent handler error. The HTTP status travels
// through Restate's ingress so the gateway can answer InvalidArgument or
// FailedPrecondition instead of making the app retry forever.
func cancelTerminal(status restate.Code, message string) error {
	return restate.ToTerminalError(errors.New(message), restate.WithErrorCode(status))
}

func cancelRunRecordError(err error) error {
	if errors.Is(err, runrecord.ErrInvalidRecord) || errors.Is(err, natsx.ErrInvalidID) {
		return cancelTerminal(http.StatusConflict, "app control: run record is invalid")
	}
	return err
}

// readCancelRunState re-reads the durable run record in a journaled step.
func (h *heldCanceller) readCancelRunState(ctx restate.Context, tk tenancy.Key, runID string) (cancelRunState, error) {
	return restate.Run(ctx, func(rc restate.RunContext) (cancelRunState, error) {
		cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
		defer cancel()
		rec, err := h.Records.Get(cctx, tk, runID)
		if errors.Is(err, runrecord.ErrNotFound) {
			return cancelRunState{}, nil
		}
		if err != nil {
			return cancelRunState{}, cancelRunRecordError(err)
		}
		return cancelRunState{Found: true, State: rec.State, PendingApproval: rec.PendingApproval}, nil
	})
}

// Cancel applies one verified cancel_run command. Each KV operation runs in a
// journaled step; approval-record changes go through RunSignals/Transition. A
// lower seq is Stale and changes nothing; an equal seq (the same command
// retried after a failure) redoes the steps after the cancel record and answers
// Stale, so a held run whose first cancel ran out of retries still ends.
func (s *AppControl) Cancel(ctx restate.Context, in CancelInput) (appcontrols.Result, error) {
	if err := callerauth.Require(ctx, s.Callers, appControlCancelAudience, ""); err != nil {
		return "", err
	}
	controls := s.controlsStore()
	if controls == nil || s.Records == nil {
		return "", cancelTerminal(http.StatusConflict, "app control: store is not configured")
	}
	if err := validateCancelInput(in); err != nil {
		return "", err
	}

	// Step 1: resolve the mjti index and the run record.
	lookup, err := restate.Run(ctx, func(rc restate.RunContext) (cancelLookup, error) {
		cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
		defer cancel()
		runID, err := s.Records.RunForMJTI(cctx, in.TK, in.AT, in.MJTI)
		if errors.Is(err, runrecord.ErrNotFound) {
			return cancelLookup{NotStarted: true}, nil
		}
		if err != nil {
			return cancelLookup{}, cancelRunRecordError(err)
		}
		rec, err := s.Records.Get(cctx, in.TK, runID)
		if errors.Is(err, runrecord.ErrNotFound) {
			// The index exists but the run never wrote its record: not started.
			return cancelLookup{NotStarted: true, RunID: runID}, nil
		}
		if err != nil {
			return cancelLookup{}, cancelRunRecordError(err)
		}
		return cancelLookup{RunID: runID, State: rec.State, PendingApproval: rec.PendingApproval}, nil
	})
	if err != nil {
		return "", err
	}
	if !lookup.NotStarted {
		switch lookup.State {
		case runrecord.StateFinished:
			return appcontrols.Stale, nil
		case runrecord.StateCancelled:
			// Nothing new is recorded for an ended run. The same command
			// retried (equal seq) still finishes what its first try left:
			// run_stopped, with the reason the run record holds.
			return s.repeatOnCancelled(ctx, in, lookup.RunID)
		case runrecord.StateRunning, runrecord.StateHeld:
		default:
			return "", cancelTerminal(http.StatusConflict, "app control: run state is invalid")
		}
		if beforeCancelApplyForTest != nil {
			if err := beforeCancelApplyForTest(); err != nil {
				return "", err
			}
		}
	}

	// Step 2: CAS the cancel record.
	result, err := restate.Run(ctx, func(rc restate.RunContext) (appcontrols.Result, error) {
		cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
		defer cancel()
		res, err := controls.ApplyCancel(cctx, in.TK, in.AT, in.Command, time.Now().UTC())
		if errors.Is(err, appcontrols.ErrPurged) {
			return "", cancelTerminal(http.StatusConflict, "app control: record cannot be ordered")
		}
		if errors.Is(err, appcontrols.ErrInvalidRecord) || errors.Is(err, natsx.ErrInvalidID) {
			return "", cancelTerminal(http.StatusConflict, "app control: cancel record is invalid")
		}
		return res, err
	})
	if err != nil {
		return "", err
	}
	switch result {
	case appcontrols.Stale:
		// A lower seq: a newer cancel owns this record. Nothing else runs.
		return appcontrols.Stale, nil
	case appcontrols.Applied, appcontrols.Repeat:
	default:
		return "", cancelTerminal(http.StatusConflict, "app control: unexpected apply result")
	}
	if afterCancelApplyForTest != nil {
		if err := afterCancelApplyForTest(); err != nil {
			return "", err
		}
	}
	// An equal seq (Repeat) is the same command again: a first try may have
	// written the record and then failed or been killed (for example after
	// the Transition's retries ran out), so redo the remaining steps. Each is
	// idempotent: the Transition's author carries the seq, signal ids are
	// deterministic, and the run record and held-state steps are CAS or
	// delete-if-present.
	//
	// Contract change P-4 (§10, conformance CAN-10): the answer outward stays
	// Stale, as for any repeated command, but it is returned only here, after
	// finishCancel has done every remaining step (a held run's record and
	// approval cancelled; a running run's pending approval cancelled and its
	// cancel promise resolved; a running run with nothing pending ends at its
	// next cancel check, which reads the cancel record written above). Never
	// return Stale for a Repeat before finishCancel: for an equal seq, stale
	// tells the app the command is in effect and it stops re-signing.
	res, finishErr := s.finishCancel(ctx, in, lookup, result == appcontrols.Repeat)
	if finishErr != nil {
		return "", finishErr
	}
	if result == appcontrols.Repeat && res == appcontrols.Applied {
		return appcontrols.Stale, nil
	}
	return res, nil
}

// finishCancel runs the steps after the cancel record is written: it re-reads
// the run and cancels its held or pending approval. It is safe to repeat;
// repeat also re-enqueues run_stopped for a run already cancelled.
func (s *AppControl) finishCancel(ctx restate.Context, in CancelInput, lookup cancelLookup, repeat bool) (appcontrols.Result, error) {
	if lookup.NotStarted {
		return appcontrols.Applied, nil
	}

	author := fmt.Sprintf("cancel:%s.%s.%s:%d", in.TK.String(), in.AT, in.MJTI, in.Command.Seq)
	objKey, objErr := runsignals.ObjectKey(in.TK, lookup.RunID)
	if objErr != nil {
		return "", cancelTerminal(http.StatusConflict, "app control: run key is invalid")
	}

	// Step 3: re-read the run record after the cancel is written. The run may
	// have moved on to a new pending approval between the lookup and now; that
	// approval must be cancelled too rather than left open until its timeout.
	current, stateErr := s.held().readCancelRunState(ctx, in.TK, lookup.RunID)
	if stateErr != nil {
		return "", stateErr
	}
	if !current.Found {
		return appcontrols.Applied, nil
	}
	switch current.State {
	case runrecord.StateFinished:
		return appcontrols.Stale, nil
	case runrecord.StateCancelled:
		if repeat {
			if err := s.held().reemitRunStopped(ctx, in.TK, lookup.RunID); err != nil {
				return "", err
			}
		}
		return appcontrols.Applied, nil
	case runrecord.StateHeld:
		pending := current.PendingApproval
		if pending == "" {
			pending = lookup.PendingApproval
		}
		return s.held().cancelHeld(ctx, in.TK, in.AT, lookup.RunID, objKey, author, runsignals.ReasonStoppedByApp, pending)
	case runrecord.StateRunning:
		return s.cancelRunning(ctx, in.TK, in.AT, lookup.RunID, objKey, author, current.PendingApproval, lookup.PendingApproval)
	default:
		return "", cancelTerminal(http.StatusConflict, "app control: run state is invalid")
	}
}

// repeatOnCancelled answers a cancel of a run whose record is already
// cancelled. It writes no cancel record. For the same command again (equal
// seq) it re-enqueues run_stopped with the recorded reason; the answer is
// Stale either way.
func (s *AppControl) repeatOnCancelled(ctx restate.Context, in CancelInput, runID string) (appcontrols.Result, error) {
	controls := s.controlsStore()
	peek, err := restate.Run(ctx, func(rc restate.RunContext) (appcontrols.Result, error) {
		cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
		defer cancel()
		res, err := controls.PeekCancel(cctx, in.TK, in.AT, in.Command)
		if errors.Is(err, appcontrols.ErrInvalidRecord) || errors.Is(err, natsx.ErrInvalidID) {
			return "", cancelTerminal(http.StatusConflict, "app control: cancel record is invalid")
		}
		return res, err
	})
	if err != nil {
		return "", err
	}
	if peek == appcontrols.Repeat {
		if err := s.held().reemitRunStopped(ctx, in.TK, runID); err != nil {
			return "", err
		}
	}
	return appcontrols.Stale, nil
}

// reemitRunStopped re-enqueues run_stopped for a cancelled run with the reason
// its record holds, the one its canceller chose; never the caller's own. A
// record without a reason (written before reasons were recorded) and a run
// whose approval is still pending or held get nothing: the reason is never
// guessed, and approval_resolved must come first. The signal id is fixed per
// run, so a run_stopped already queued makes this a no-op.
func (h *heldCanceller) reemitRunStopped(ctx restate.Context, tk tenancy.Key, runID string) error {
	reason, err := restate.Run(ctx, func(rc restate.RunContext) (string, error) {
		cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
		defer cancel()
		rec, err := h.Records.Get(cctx, tk, runID)
		if errors.Is(err, runrecord.ErrNotFound) {
			return "", nil
		}
		if err != nil {
			return "", cancelRunRecordError(err)
		}
		if rec.State != runrecord.StateCancelled || rec.StopReason == "" {
			return "", nil
		}
		if rec.PendingApproval != "" {
			open, err := h.approvalOpen(cctx, tk, runID, rec.PendingApproval)
			if err != nil || open {
				return "", err
			}
		}
		return rec.StopReason, nil
	})
	if err != nil {
		return err
	}
	if reason == "" {
		return nil
	}
	stopped, sigErr := runsignals.RunStopped(runID, reason)
	if sigErr != nil {
		// A reason outside run_stopped's closed list is not re-sent.
		return nil
	}
	objKey, keyErr := runsignals.ObjectKey(tk, runID)
	if keyErr != nil {
		return cancelTerminal(http.StatusConflict, "app control: run key is invalid")
	}
	if _, err := enqueueRetrying(ctx, objKey, runsignals.EnqueueInput{Signals: []runsignals.Signal{stopped}}); err != nil {
		return fmt.Errorf("app control: enqueue run_stopped: %w", err)
	}
	return nil
}

// approvalOpen reports whether a run's approval is still pending or held. With
// no approval store configured it answers open, so nothing is re-sent ahead of
// an unresolved approval. A missing record is not open.
func (h *heldCanceller) approvalOpen(ctx context.Context, tk tenancy.Key, runID, approvalID string) (bool, error) {
	store := h.Approvals
	if store == nil {
		if h.JS == nil {
			return true, nil
		}
		opened, err := approvalstate.Open(ctx, h.JS)
		if err != nil {
			return false, err
		}
		store = opened
	}
	key, err := approvalstate.Key(tk, runID, approvalID)
	if err != nil {
		return false, cancelTerminal(http.StatusConflict, "app control: approval key is invalid")
	}
	rec, err := store.Get(ctx, key)
	if errors.Is(err, approvalstate.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return rec.State == approvalstate.StatePending || rec.State == approvalstate.StateHeld, nil
}

// cancelHeld cancels a held run's approval (held -> cancelled through
// Transition) and discards its sealed state with the owner-free Discard. The
// held run has ended, so the canceller emits its last signals in the same
// Transition, in order: approval_resolved{cancelled}, then run_stopped with
// stopReason (stopped_by_app for cancel_run, thread_ended for end_thread,
// stopped_by_operator for Run/Cancel).
func (h *heldCanceller) cancelHeld(ctx restate.Context, tk tenancy.Key, at, runID, objKey, author, stopReason, approvalID string) (appcontrols.Result, error) {
	if approvalID != "" {
		approvalKey, keyErr := approvalstate.Key(tk, runID, approvalID)
		if keyErr != nil {
			return "", cancelTerminal(http.StatusConflict, "app control: approval key is invalid")
		}
		signals, sigErr := cancelSignals(runID, approvalID, stopReason)
		if sigErr != nil {
			return "", sigErr
		}
		transition, err := transitionRetrying(ctx, objKey, runsignals.TransitionInput{
			ApprovalKey: approvalKey,
			From:        approvalstate.StateHeld,
			To:          approvalstate.StateCancelled,
			Author:      author,
			StopReason:  stopReason,
			Signals:     signals,
		})
		if err != nil {
			return "", err
		}
		if !transition.Won && transition.Current.State != approvalstate.StateCancelled {
			return appcontrols.Stale, nil
		}
		// The run record names the run_stopped actually sent: when another
		// canceller's Transition emitted it first, take its stored reason.
		if transition.Current.State == approvalstate.StateCancelled && transition.Current.StopReason != "" {
			stopReason = transition.Current.StopReason
		}
	}
	if beforeCancelHeldRecordCASForTest != nil {
		if err := beforeCancelHeldRecordCASForTest(runID); err != nil {
			return "", err
		}
	}
	won, err := restate.Run(ctx, func(rc restate.RunContext) (bool, error) {
		cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
		defer cancel()
		return h.Records.SetCancelled(cctx, tk, runID, runrecord.StateHeld, stopReason)
	})
	if err != nil {
		return "", fmt.Errorf("app control: cancel held run record: %w", err)
	}
	if !won && approvalID == "" {
		// No approval Transition decided this cancel, and another canceller
		// moved the run first (or a retried step already wrote it). Its
		// recorded reason is the run's: never send this handler's own. A run
		// that is not cancelled moved on (a continuation claimed it, or it
		// finished): its held state is not ours to discard. With an approval,
		// the won Transition above already ended the run and sent its
		// signals; a record still running (a cancel between the hold's two
		// CASes) is ended by the run itself.
		current, readErr := h.readCancelRunState(ctx, tk, runID)
		if readErr != nil {
			return "", readErr
		}
		if !current.Found || current.State != runrecord.StateCancelled {
			return appcontrols.Stale, nil
		}
		if err := h.discardHeld(ctx, tk, at, runID); err != nil {
			return "", err
		}
		if err := h.reemitRunStopped(ctx, tk, runID); err != nil {
			return "", err
		}
		return appcontrols.Applied, nil
	}
	if err := h.discardHeld(ctx, tk, at, runID); err != nil {
		return "", err
	}
	if approvalID == "" {
		// No approval to resolve: run_stopped goes out on its own.
		stopped, err := runsignals.RunStopped(runID, stopReason)
		if err != nil {
			return "", cancelTerminal(http.StatusConflict, "app control: stop reason is invalid")
		}
		if _, err := enqueueRetrying(ctx, objKey, runsignals.EnqueueInput{Signals: []runsignals.Signal{stopped}}); err != nil {
			return "", fmt.Errorf("app control: enqueue run_stopped: %w", err)
		}
	}
	return appcontrols.Applied, nil
}

// cancelRunning cancels the pending approvals of a running run and wakes it.
// pending lists the re-read current approval first and the step-1 lookup
// approval second, so a new approval started in between is also cancelled.
func (s *AppControl) cancelRunning(ctx restate.Context, tk tenancy.Key, at, runID, objKey, author string, pending ...string) (appcontrols.Result, error) {
	seen := make(map[string]bool, len(pending))
	lost := false
	for _, approvalID := range pending {
		if approvalID == "" || seen[approvalID] {
			continue
		}
		seen[approvalID] = true
		if !natsx.ValidID(approvalID) {
			return "", cancelTerminal(http.StatusConflict, "app control: approval id is invalid")
		}
		approvalKey, keyErr := approvalstate.Key(tk, runID, approvalID)
		if keyErr != nil {
			return "", cancelTerminal(http.StatusConflict, "app control: approval key is invalid")
		}
		if beforeCancelApprovalCancelForTest != nil {
			if err := beforeCancelApprovalCancelForTest(approvalID); err != nil {
				return "", err
			}
		}
		signals, sigErr := cancelSignals(runID, approvalID, "")
		if sigErr != nil {
			return "", sigErr
		}
		transition, err := transitionRetrying(ctx, objKey, runsignals.TransitionInput{
			ApprovalKey: approvalKey,
			From:        approvalstate.StatePending,
			To:          approvalstate.StateCancelled,
			Author:      author,
			Signals:     signals,
		})
		if err != nil {
			return "", err
		}
		switch {
		case transition.Won || transition.Current.State == approvalstate.StateCancelled:
			// Whatever the author, an already-cancelled record counts as done
			// (W4-1). Wake the waiting run so its post-wait cancel check ends
			// it as cancelled, and resolve any awakeable this cancel woke.
			// The payload is advisory; the run re-reads the record.
			restate.ResolveAwakeable(ctx, transition.Current.WakeID(approvalID), approvalDecision{
				Approved: false,
				By:       "app",
			})
		case transition.Current.State == approvalstate.StateHeld:
			// The approval timer moved the approval to held between the
			// lookup and this CAS. Take the held branch so the held state and
			// its claim do not survive an acknowledged cancel.
			return s.held().cancelHeld(ctx, tk, at, runID, objKey, author, runsignals.ReasonStoppedByApp, approvalID)
		default:
			// The approval won (for example Approve moved it to decided). The
			// cancel record is written; the run's post-decision checks end it
			// cancelled and the action never runs. Answer applied unless the
			// run has already finished.
			lost = true
		}
	}
	if lost {
		current, err := s.held().readCancelRunState(ctx, tk, runID)
		if err != nil {
			return "", err
		}
		if current.Found && current.State == runrecord.StateFinished {
			return appcontrols.Stale, nil
		}
	}
	return appcontrols.Applied, nil
}

// EndThread applies one verified end_thread command: it writes the permanent
// tombstone first so new messages and run starts are refused from then on, then
// cancels every running and held run of the thread and lists again to cancel
// any run that started in between (anything that passed its start check before
// the tombstone). It answers only after that second pass: applied on the first
// write, stale for a re-signed or repeated command. A retry after a partial
// failure redoes both cancel passes and stays idempotent. A held run's sealed
// state is removed with heldstate.Discard; a running run's pending approval is
// cancelled through RunSignals/Transition and its awakeable resolved, and the
// run's cancel promise is resolved. Every KV operation runs in a journaled
// step.
func (s *AppControl) EndThread(ctx restate.Context, in EndThreadInput) (appcontrols.Result, error) {
	if err := callerauth.Require(ctx, s.Callers, appControlEndThreadAudience, ""); err != nil {
		return "", err
	}
	controls := s.controlsStore()
	if controls == nil || s.Records == nil {
		return "", cancelTerminal(http.StatusConflict, "app control: store is not configured")
	}
	if err := validateEndThreadInput(in); err != nil {
		return "", err
	}
	issuerKey := tenancy.IssuerKeyFor(in.Command.Iss)
	result, err := restate.Run(ctx, func(rc restate.RunContext) (appcontrols.Result, error) {
		cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
		defer cancel()
		res, err := controls.MarkEnded(cctx, issuerKey, in.AT, time.Now().UTC())
		if errors.Is(err, appcontrols.ErrInvalidRecord) || errors.Is(err, natsx.ErrInvalidID) || errors.Is(err, tenancy.ErrInvalidKey) {
			return "", cancelTerminal(http.StatusConflict, "app control: thread tombstone is invalid")
		}
		return res, err
	})
	if err != nil {
		return "", err
	}

	// Whatever MarkEnded answered (a re-signed copy is stale), both cancel
	// passes below run before the answer is returned (contract change P-4):
	// a first try that failed after the tombstone still has its runs
	// cancelled by the retry.
	author := fmt.Sprintf("end_thread:%s.%s:%d", in.TK.String(), in.AT, in.Command.Seq)
	for pass := 0; pass < 2; pass++ {
		runs, err := s.listEndedThreadRuns(ctx, in, issuerKey)
		if err != nil {
			return "", err
		}
		if pass == 0 && afterEndThreadListForTest != nil {
			afterEndThreadListForTest()
		}
		if err := s.cancelEndedThreadRuns(ctx, in, runs, author); err != nil {
			return "", err
		}
	}
	return result, nil
}

// listEndedThreadRuns reads the thread's running and held runs in a journaled
// step.
func (s *AppControl) listEndedThreadRuns(ctx restate.Context, in EndThreadInput, issuerKey tenancy.IssuerKey) ([]endThreadRun, error) {
	return restate.Run(ctx, func(rc restate.RunContext) ([]endThreadRun, error) {
		cctx, cancel := context.WithTimeout(rc, endThreadListTimeout)
		defer cancel()
		// TODO(runrecord-index): List scans every tenant's run records to find
		// this one thread's runs; index run records by thread instead.
		entries, listErr := s.Records.List(cctx)
		if listErr != nil {
			return nil, listErr
		}
		out := make([]endThreadRun, 0)
		for _, entry := range entries {
			rec := entry.Record
			if rec.TenantKey != in.TK || rec.IssuerKey != issuerKey || rec.AT != in.AT {
				continue
			}
			if rec.State != runrecord.StateRunning && rec.State != runrecord.StateHeld {
				continue
			}
			out = append(out, endThreadRun{
				Run:             entry.Run,
				PendingApproval: rec.PendingApproval,
			})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Run < out[j].Run })
		return out, nil
	})
}

// cancelEndedThreadRuns cancels each listed run in turn.
func (s *AppControl) cancelEndedThreadRuns(ctx restate.Context, in EndThreadInput, runs []endThreadRun, author string) error {
	for _, run := range runs {
		if err := s.cancelEndedThreadRun(ctx, in, run, author); err != nil {
			return err
		}
	}
	return nil
}

// cancelEndedThreadRun cancels one running or held run after re-reading its
// record in a journaled step. A run that already finished is skipped.
func (s *AppControl) cancelEndedThreadRun(ctx restate.Context, in EndThreadInput, run endThreadRun, author string) error {
	current, err := s.held().readCancelRunState(ctx, in.TK, run.Run)
	if err != nil {
		return err
	}
	if !current.Found || (current.State != runrecord.StateRunning && current.State != runrecord.StateHeld) {
		return nil
	}
	objKey, err := runsignals.ObjectKey(in.TK, run.Run)
	if err != nil {
		return cancelTerminal(http.StatusConflict, "app control: run key is invalid")
	}
	pending := current.PendingApproval
	if pending == "" {
		pending = run.PendingApproval
	}
	switch current.State {
	case runrecord.StateHeld:
		if pending == "" {
			if beforeEndThreadHeldCancelForTest != nil {
				if err := beforeEndThreadHeldCancelForTest(run.Run); err != nil {
					return err
				}
			}
			won, err := restate.Run(ctx, func(rc restate.RunContext) (bool, error) {
				cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
				defer cancel()
				return s.Records.SetCancelled(cctx, in.TK, run.Run, runrecord.StateHeld, runsignals.ReasonThreadEnded)
			})
			if err != nil {
				return fmt.Errorf("app control: cancel held run record: %w", err)
			}
			if !won {
				// The run moved on (a continuation claimed it, or it
				// finished) between the re-read and the CAS. Its held state
				// is no longer this cancel's to discard.
				return nil
			}
			if err := s.held().discardHeld(ctx, in.TK, in.AT, run.Run); err != nil {
				return err
			}
			// The held run ended: its run_stopped comes from this handler.
			stopped, sigErr := runsignals.RunStopped(run.Run, runsignals.ReasonThreadEnded)
			if sigErr != nil {
				return restate.ToTerminalError(sigErr)
			}
			if _, err := enqueueRetrying(ctx, objKey, runsignals.EnqueueInput{Signals: []runsignals.Signal{stopped}}); err != nil {
				return fmt.Errorf("app control: enqueue run_stopped: %w", err)
			}
			return nil
		}
		if _, err := s.held().cancelHeld(ctx, in.TK, in.AT, run.Run, objKey, author, runsignals.ReasonThreadEnded, pending); err != nil {
			return err
		}
		return nil
	case runrecord.StateRunning:
		if pending != "" {
			if !natsx.ValidID(pending) {
				return cancelTerminal(http.StatusConflict, "app control: approval id is invalid")
			}
			approvalKey, keyErr := approvalstate.Key(in.TK, run.Run, pending)
			if keyErr != nil {
				return cancelTerminal(http.StatusConflict, "app control: approval key is invalid")
			}
			signals, sigErr := cancelSignals(run.Run, pending, "")
			if sigErr != nil {
				return sigErr
			}
			transition, err := transitionRetrying(ctx, objKey, runsignals.TransitionInput{
				ApprovalKey: approvalKey,
				From:        approvalstate.StatePending,
				To:          approvalstate.StateCancelled,
				Author:      author,
				Signals:     signals,
			})
			if err != nil {
				return err
			}
			switch {
			case transition.Won || transition.Current.State == approvalstate.StateCancelled:
				restate.ResolveAwakeable(ctx, transition.Current.WakeID(pending), approvalDecision{
					Approved: false,
					By:       "app",
				})
			case transition.Current.State == approvalstate.StateHeld:
				if _, err := s.held().cancelHeld(ctx, in.TK, in.AT, run.Run, objKey, author, runsignals.ReasonThreadEnded, pending); err != nil {
					return err
				}
				return nil
			default:
				// The approval was decided or the transition lost: the cancel
				// record written above and the run's cancel promise resolved
				// below are both read by the run's checkCancelled after the
				// decision, so a run that has not started the action stops
				// before it. An action already started completes, and the run
				// stops at its next boundary.
			}
		}
		if _, err := restate.Workflow[restate.Void](ctx, "Run", run.Run, "Cancel").Request(RunCancelInput{TenantKey: in.TK}); err != nil {
			if terr := restate.AsTerminalError(err); terr != nil && terr.Code() == http.StatusConflict {
				// Run/Cancel's run_not_held: the run moved to held and a
				// continuation or its expiry decided it first. Nothing is
				// left for this cancel to stop.
				return nil
			}
			return fmt.Errorf("app control: cancel running run: %w", err)
		}
		return nil
	}
	return nil
}

// validateEndThreadInput checks every id and binding before any store write.
func validateEndThreadInput(in EndThreadInput) error {
	cmd := in.Command
	switch {
	case cmd.Action != "end_thread":
		return cancelTerminal(http.StatusBadRequest, "app control: action is not end_thread")
	case cmd.Target.Kind != "thread" || cmd.Target.ID == "" || cmd.Target.MJTI != "":
		return cancelTerminal(http.StatusBadRequest, "app control: end_thread target is invalid")
	case in.AT == "" || !natsx.ValidID(in.AT):
		return cancelTerminal(http.StatusBadRequest, "app control: thread id is invalid")
	case cmd.Iss == "" || cmd.Tenant == "" || tenancy.KeyFor(cmd.Iss, cmd.Tenant) != in.TK:
		return cancelTerminal(http.StatusBadRequest, "app control: tenant key does not match the command")
	case !appauth.ValidThreadID(cmd.Target.ID):
		return cancelTerminal(http.StatusBadRequest, "app control: thread id is invalid")
	case appauth.InternalThreadID(cmd.Iss, cmd.Target.ID) != in.AT:
		return cancelTerminal(http.StatusBadRequest, "app control: thread id does not match the command")
	case cmd.Seq == 0:
		return cancelTerminal(http.StatusBadRequest, "app control: seq must be positive")
	}
	return nil
}

func (s *AppControl) controlsStore() *appcontrols.Store {
	if s.Controls != nil {
		return s.Controls
	}
	return s.Store
}

func (s *AppControl) heldStateStore() *heldstate.Store {
	if s.Held != nil {
		return s.Held
	}
	return s.HeldStore
}

// heldCanceller is the one implementation of cancelling a held run: its held
// approval through RunSignals/TransitionInternal, its record, its sealed state
// and its run_stopped. AppControl's cancel_run and end_thread use it, and so
// does Run/Cancel (the tenant's CancelRun RPC), so every canceller of a held
// run follows the same record path.
type heldCanceller struct {
	Records *runrecord.Store
	// Approvals reads approval records before run_stopped is re-sent; nil
	// opens the store from JS.
	Approvals *approvalstate.Store
	// Held is the tenant's held-state store; nil opens it from JS and Keys.
	Held *heldstate.Store
	JS   jetstream.JetStream
	Keys keyring.KeyManager
}

// held returns the held-run canceller over this service's stores.
func (s *AppControl) held() *heldCanceller {
	return &heldCanceller{
		Records:   s.Records,
		Approvals: s.Approvals,
		Held:      s.heldStateStore(),
		JS:        s.JS,
		Keys:      s.Keys,
	}
}

// discardHeld removes a held run's sealed state with heldstate.Discard
// (owner-free delete), journaled so a replay after a crash finishes the job.
func (h *heldCanceller) discardHeld(ctx restate.Context, tk tenancy.Key, at, run string) error {
	if h.Held == nil && (h.JS == nil || h.Keys == nil) {
		return nil
	}
	_, err := restate.Run(ctx, func(rc restate.RunContext) (struct{}, error) {
		cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
		defer cancel()
		store := h.Held
		if store == nil {
			keys, err := runkeys.Open(cctx, h.JS, h.Keys, tk)
			if err != nil {
				return struct{}{}, err
			}
			store, err = heldstate.Open(cctx, h.JS, keys, tk)
			if err != nil {
				return struct{}{}, err
			}
		}
		return struct{}{}, store.Discard(cctx, at, run)
	})
	if err != nil {
		return fmt.Errorf("app control: discard held state: %w", err)
	}
	return nil
}

// validateCancelInput checks every id and binding before any store read.
func validateCancelInput(in CancelInput) error {
	cmd := in.Command
	switch {
	case cmd.Action != "cancel_run":
		return cancelTerminal(http.StatusBadRequest, "app control: action is not cancel_run")
	case cmd.Target.Kind != "thread" || cmd.Target.ID == "" || cmd.Target.MJTI == "":
		return cancelTerminal(http.StatusBadRequest, "app control: cancel target is invalid")
	case in.AT == "" || !natsx.ValidID(in.AT):
		return cancelTerminal(http.StatusBadRequest, "app control: thread id is invalid")
	case in.MJTI == "" || !natsx.ValidID(in.MJTI):
		return cancelTerminal(http.StatusBadRequest, "app control: mjti is invalid")
	case cmd.Target.MJTI != in.MJTI:
		return cancelTerminal(http.StatusBadRequest, "app control: mjti does not match the command")
	case cmd.Iss == "" || cmd.Tenant == "" || tenancy.KeyFor(cmd.Iss, cmd.Tenant) != in.TK:
		return cancelTerminal(http.StatusBadRequest, "app control: tenant key does not match the command")
	case !appauth.ValidThreadID(cmd.Target.ID):
		return cancelTerminal(http.StatusBadRequest, "app control: thread id is invalid")
	case appauth.InternalThreadID(cmd.Iss, cmd.Target.ID) != in.AT:
		return cancelTerminal(http.StatusBadRequest, "app control: thread id does not match the command")
	}
	return nil
}

// cancelSignals lists a cancel's signals for one approval: approval_resolved
// {cancelled}, then run_stopped with stopReason when the handler ends a held
// run (empty for a running run, whose own final step emits run_stopped).
func cancelSignals(runID, approvalID, stopReason string) ([]runsignals.Signal, error) {
	resolved, err := runsignals.ApprovalResolved(runID, approvalID, runsignals.OutcomeCancelled)
	if err != nil {
		return nil, cancelTerminal(http.StatusConflict, "app control: approval id is invalid")
	}
	out := []runsignals.Signal{resolved}
	if stopReason != "" {
		stopped, err := runsignals.RunStopped(runID, stopReason)
		if err != nil {
			return nil, cancelTerminal(http.StatusConflict, "app control: stop reason is invalid")
		}
		out = append(out, stopped)
	}
	return out, nil
}

// transitionRetries bounds how often the cancel and end_thread handlers retry
// a Transition the outbox refused as Unavailable (503: it could not seal the
// signals); transitionRetryMax caps the delay between tries.
var (
	transitionRetries  = 20
	transitionRetryMax = 30 * time.Second
)

// transitionRetrying calls RunSignals/TransitionInternal and, while the object answers
// Unavailable, retries it after a durable sleep (1 s doubling to 30 s). Each
// try is a new journaled call, so a replay sees the same sequence. Any other
// error is returned at once.
func transitionRetrying(ctx restate.Context, objKey string, in runsignals.TransitionInput) (runsignals.TransitionResult, error) {
	delay := time.Second
	for attempt := 1; ; attempt++ {
		res, err := restate.Object[runsignals.TransitionResult](ctx, "RunSignals", objKey, "TransitionInternal").Request(in)
		if err == nil {
			return res, nil
		}
		terr := restate.AsTerminalError(err)
		if terr == nil || terr.Code() != http.StatusServiceUnavailable || attempt >= transitionRetries {
			return res, err
		}
		if serr := restate.Sleep(ctx, delay); serr != nil {
			return runsignals.TransitionResult{}, serr
		}
		delay = min(delay*2, transitionRetryMax)
	}
}

// enqueueRetrying calls RunSignals/Enqueue with transitionRetrying's policy.
func enqueueRetrying(ctx restate.Context, objKey string, in runsignals.EnqueueInput) (restate.Void, error) {
	delay := time.Second
	for attempt := 1; ; attempt++ {
		_, err := restate.Object[restate.Void](ctx, "RunSignals", objKey, "Enqueue").Request(in)
		if err == nil {
			return restate.Void{}, nil
		}
		terr := restate.AsTerminalError(err)
		if terr == nil || terr.Code() != http.StatusServiceUnavailable || attempt >= transitionRetries {
			return restate.Void{}, err
		}
		if serr := restate.Sleep(ctx, delay); serr != nil {
			return restate.Void{}, serr
		}
		delay = min(delay*2, transitionRetryMax)
	}
}
