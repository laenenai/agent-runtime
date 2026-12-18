package agent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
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

// afterCancelApplyForTest is invoked after the handler has durably written the
// cancel record and before it changes any approval record or resolves an
// awakeable. It exists only in the test binary so a test can simulate an
// invocation crash between the two and let Restate's retry recover.
var afterCancelApplyForTest func() error

// CancelInput is the durable input of AppControl/Cancel. TK, AT (the internal
// thread id) and MJTI name the target; Command is the verified cancel_run
// control command.
type CancelInput struct {
	TK      tenancy.Key            `json:"tk"`
	AT      string                 `json:"at"`
	MJTI    string                 `json:"mjti"`
	Command appauth.ControlCommand `json:"command"`
}

// AppControl is the Restate service ("AppControl") whose Cancel handler applies
// one Kin-signed cancel_run durably: it records the cancel, cancels a pending
// or held approval through RunSignals/Transition, resolves the waiting run's
// awakeable and discards held state.
type AppControl struct {
	Controls *appcontrols.Store
	// Store is an alias for Controls; tests and embeddings may set either.
	Store     *appcontrols.Store
	Records   *runrecord.Store
	Held      *heldstate.Store
	HeldStore *heldstate.Store
	JS        jetstream.JetStream
	Keys      keyring.KeyManager
}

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

// Cancel applies one verified cancel_run command. Each KV operation runs in a
// journaled step; approval-record changes go through RunSignals/Transition.
func (s *AppControl) Cancel(ctx restate.Context, in CancelInput) (appcontrols.Result, error) {
	controls := s.controlsStore()
	if controls == nil || s.Records == nil {
		return "", restate.TerminalErrorf("app control: store is not configured")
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
			return cancelLookup{}, err
		}
		rec, err := s.Records.Get(cctx, in.TK, runID)
		if errors.Is(err, runrecord.ErrNotFound) {
			// The index exists but the run never wrote its record: not started.
			return cancelLookup{NotStarted: true, RunID: runID}, nil
		}
		if err != nil {
			return cancelLookup{}, err
		}
		return cancelLookup{RunID: runID, State: rec.State, PendingApproval: rec.PendingApproval}, nil
	})
	if err != nil {
		return "", err
	}
	if !lookup.NotStarted {
		switch lookup.State {
		case runrecord.StateFinished, runrecord.StateCancelled:
			return appcontrols.Stale, nil
		case runrecord.StateRunning, runrecord.StateHeld:
		default:
			return "", restate.TerminalErrorf("app control: run state is invalid")
		}
	}

	// Step 2: CAS the cancel record.
	result, err := restate.Run(ctx, func(rc restate.RunContext) (appcontrols.Result, error) {
		cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
		defer cancel()
		res, err := controls.ApplyCancel(cctx, in.TK, in.AT, in.Command, time.Now().UTC())
		if errors.Is(err, appcontrols.ErrPurged) {
			return "", restate.TerminalErrorf("app control: record cannot be ordered")
		}
		return res, err
	})
	if err != nil {
		return "", err
	}
	if result == appcontrols.Stale {
		return appcontrols.Stale, nil
	}
	if result != appcontrols.Applied {
		return "", restate.TerminalErrorf("app control: unexpected apply result")
	}
	if afterCancelApplyForTest != nil {
		if err := afterCancelApplyForTest(); err != nil {
			return "", err
		}
	}
	if lookup.NotStarted {
		return appcontrols.Applied, nil
	}

	author := fmt.Sprintf("cancel:%s.%s.%s:%d", in.TK.String(), in.AT, in.MJTI, in.Command.Seq)
	objKey, objErr := runsignals.ObjectKey(in.TK, lookup.RunID)
	if objErr != nil {
		return "", restate.TerminalErrorf("app control: run key is invalid")
	}

	if lookup.State == runrecord.StateHeld {
		if lookup.PendingApproval != "" {
			approvalKey, keyErr := approvalstate.Key(in.TK, lookup.RunID, lookup.PendingApproval)
			if keyErr != nil {
				return "", restate.TerminalErrorf("app control: approval key is invalid")
			}
			transition, err := restate.Object[runsignals.TransitionResult](ctx, "RunSignals", objKey, "Transition").
				Request(runsignals.TransitionInput{
					ApprovalKey: approvalKey,
					From:        approvalstate.StateHeld,
					To:          approvalstate.StateCancelled,
					Author:      author,
				})
			if err != nil {
				return "", err
			}
			if !transition.Won && transition.Current.State != approvalstate.StateCancelled {
				return appcontrols.Stale, nil
			}
		}
		if err := s.discardHeld(ctx, in.TK, in.AT, lookup.RunID); err != nil {
			return "", err
		}
		return appcontrols.Applied, nil
	}

	// Running run: cancel its pending approval, then wake the waiting run so
	// the cancel check after the wait returns can end it as cancelled.
	if lookup.PendingApproval != "" {
		approvalKey, keyErr := approvalstate.Key(in.TK, lookup.RunID, lookup.PendingApproval)
		if keyErr != nil {
			return "", restate.TerminalErrorf("app control: approval key is invalid")
		}
		transition, err := restate.Object[runsignals.TransitionResult](ctx, "RunSignals", objKey, "Transition").
			Request(runsignals.TransitionInput{
				ApprovalKey: approvalKey,
				From:        approvalstate.StatePending,
				To:          approvalstate.StateCancelled,
				Author:      author,
			})
		if err != nil {
			return "", err
		}
		// Whatever the author, an already-cancelled record counts as done
		// (W4-1); a decided or otherwise different record makes the cancel
		// stale.
		if !transition.Won && transition.Current.State != approvalstate.StateCancelled {
			return appcontrols.Stale, nil
		}
		if !natsx.ValidID(lookup.PendingApproval) {
			return "", restate.TerminalErrorf("app control: approval id is invalid")
		}
		restate.ResolveAwakeable(ctx, lookup.PendingApproval, approvalDecision{
			Approved: false,
			By:       "app",
		})
	}
	return appcontrols.Applied, nil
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

// discardHeld removes a held run's sealed state with heldstate.Discard
// (owner-free delete), journaled so a replay after a crash finishes the job.
func (s *AppControl) discardHeld(ctx restate.Context, tk tenancy.Key, at, run string) error {
	if s.heldStateStore() == nil && (s.JS == nil || s.Keys == nil) {
		return nil
	}
	_, err := restate.Run(ctx, func(rc restate.RunContext) (struct{}, error) {
		cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
		defer cancel()
		store := s.heldStateStore()
		if store == nil {
			keys, err := runkeys.Open(cctx, s.JS, s.Keys, tk)
			if err != nil {
				return struct{}{}, err
			}
			store, err = heldstate.Open(cctx, s.JS, keys, tk)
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
		return restate.TerminalErrorf("app control: action is not cancel_run")
	case cmd.Target.Kind != "thread" || cmd.Target.ID == "" || cmd.Target.MJTI == "":
		return restate.TerminalErrorf("app control: cancel target is invalid")
	case in.AT == "" || !natsx.ValidID(in.AT):
		return restate.TerminalErrorf("app control: thread id is invalid")
	case in.MJTI == "" || !natsx.ValidID(in.MJTI):
		return restate.TerminalErrorf("app control: mjti is invalid")
	case cmd.Target.MJTI != in.MJTI:
		return restate.TerminalErrorf("app control: mjti does not match the command")
	case cmd.Iss == "" || cmd.Tenant == "" || tenancy.KeyFor(cmd.Iss, cmd.Tenant) != in.TK:
		return restate.TerminalErrorf("app control: tenant key does not match the command")
	case !appauth.ValidThreadID(cmd.Target.ID):
		return restate.TerminalErrorf("app control: thread id is invalid")
	case appauth.InternalThreadID(cmd.Iss, cmd.Target.ID) != in.AT:
		return restate.TerminalErrorf("app control: thread id does not match the command")
	}
	return nil
}
