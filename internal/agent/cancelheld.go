package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// beforeCancelHeldRunLookupForTest is invoked in Run/Cancel after the cancel
// promise is resolved and before the run record is read. It exists only in the
// test binary so a test can let a continuation claim the held run first.
var beforeCancelHeldRunLookupForTest func(runID string)

// errRunNotHeldMessage is Run/Cancel's answer when a held run's approval was decided
// before the cancel reached it (a continuation won, or the hold expired): a
// terminal 409, so the gateway tells the caller its cancel lost.
const errRunNotHeldMessage = "run_not_held: a continuation or the hold's expiry decided the approval first"

// heldCancelTarget is Run/Cancel's journaled read of the run's record: whether
// the run is held and, if so, the keys its held cancel needs. Keys travel in
// their wire form: a zero tenancy.Key does not round-trip through the journal,
// and a run that is not held has none.
type heldCancelTarget struct {
	Held            bool   `json:"held"`
	Missing         bool   `json:"missing,omitempty"`
	WrongTenant     bool   `json:"wrong_tenant,omitempty"`
	TK              string `json:"tk,omitempty"`
	IssuerKey       string `json:"issuer_key,omitempty"`
	AT              string `json:"at,omitempty"`
	MJTI            string `json:"mjti,omitempty"`
	PendingApproval string `json:"pending_approval,omitempty"`
}

// heldRunRecord reads the run record Run/Cancel acts on under the tenant key
// from its signed input. A run id by itself never selects another tenant's run.
func (w *RunWorkflow) heldRunRecord(ctx context.Context, tenantKey tenancy.Key, runID string) (runrecord.Record, error) {
	return w.Records.Get(ctx, tenantKey, runID)
}

func (w *RunWorkflow) readHeldCancelTarget(ctx context.Context, tenantKey tenancy.Key, runID string) (heldCancelTarget, error) {
	cctx, cancel := context.WithTimeout(ctx, cancelKVTimeout)
	defer cancel()
	rec, err := w.heldRunRecord(cctx, tenantKey, runID)
	if errors.Is(err, runrecord.ErrNotFound) {
		return heldCancelTarget{Missing: true}, nil
	}
	if errors.Is(err, runrecord.ErrInvalidRecord) || errors.Is(err, natsx.ErrInvalidID) {
		return heldCancelTarget{}, invalidHeldRecord()
	}
	if err != nil {
		return heldCancelTarget{}, err
	}
	if rec.TenantKey != tenantKey {
		return heldCancelTarget{WrongTenant: true}, nil
	}
	if rec.State != runrecord.StateHeld {
		return heldCancelTarget{}, nil
	}
	return heldCancelTarget{
		Held:            true,
		TK:              rec.TenantKey.String(),
		IssuerKey:       rec.IssuerKey.String(),
		AT:              rec.AT,
		MJTI:            rec.MJTI,
		PendingApproval: rec.PendingApproval,
	}, nil
}

// checkCancelRecord validates the keyed record before Run/Cancel may resolve
// its durable promise. A tenant mismatch is always a refusal; a missing record
// is one only when no live workflow state identifies the run. Validation is
// the cancel's linearization point. The held cancellation still re-reads after
// the promise to preserve hold/cancel ordering, but a record that disappeared
// or changed tenant after acceptance makes no held-write and is not a refusal.
func (w *RunWorkflow) checkCancelRecord(ctx restate.WorkflowSharedContext, tenantKey tenancy.Key, runID string, missingIsNotFound bool) error {
	target, err := restate.Run(ctx, func(rc restate.RunContext) (heldCancelTarget, error) {
		return w.readHeldCancelTarget(rc, tenantKey, runID)
	})
	if err != nil {
		return fmt.Errorf("agent: cancel: read run record: %w", err)
	}
	if target.WrongTenant || (missingIsNotFound && target.Missing) {
		return errCancelTenant
	}
	return nil
}

// cancelHeldRun ends a HELD run for Run/Cancel (the tenant's CancelRun RPC):
// the same heldCanceller path the app's cancel_run takes. The stop reason is
// decided the way the run decides it (decideCancelReason: thread_ended for an
// ended thread, stopped_by_app for the app's cancel_run of its mjti, policy
// for an operator's runs switch, otherwise stopped_by_operator, §17 Change
// P-5). The held approval moves held -> cancelled through
// RunSignals/TransitionInternal with approval_resolved{cancelled} then
// run_stopped{reason}, the record moves held -> cancelled with that reason (or
// the reason of a canceller whose Transition won first), and the held state is
// discarded so a later continuation is refused continuation_expired. A run
// that is not held (running, pending, finished, cancelled or unknown) is left
// to the cancel promise, as before, so a second call changes nothing. A held
// approval already decided or expired is left alone and answered with a
// terminal 409 (errRunNotHeldMessage). An invalid record is a terminal 422.
//
// The record is read under the signed tenant key (heldRunRecord), not from the
// workflow's state: a hold outlives the Run invocation by up to seven days,
// longer than Restate keeps a finished workflow's state.
func (w *RunWorkflow) cancelHeldRun(ctx restate.WorkflowSharedContext, tenantKey tenancy.Key, runID string) error {
	if w.Records == nil {
		return nil
	}
	if beforeCancelHeldRunLookupForTest != nil {
		beforeCancelHeldRunLookupForTest(runID)
	}
	target, err := restate.Run(ctx, func(rc restate.RunContext) (heldCancelTarget, error) {
		return w.readHeldCancelTarget(rc, tenantKey, runID)
	})
	if err != nil {
		return fmt.Errorf("agent: cancel: read run record: %w", err)
	}
	// WrongTenant and Missing both have Held false. They can only reach here
	// after a successful pre-promise validation, so the cancel was already
	// accepted; do not mutate the record and do not retroactively refuse it.
	if !target.Held {
		return nil
	}
	tk, keyErr := tenancy.ParseKey(target.TK)
	if keyErr != nil {
		return invalidHeldRecord()
	}
	issuerKey, keyErr := tenancy.ParseIssuerKey(target.IssuerKey)
	if keyErr != nil {
		return invalidHeldRecord()
	}
	if !natsx.ValidID(target.AT) || (target.MJTI != "" && !natsx.ValidID(target.MJTI)) {
		return invalidHeldRecord()
	}
	objKey, keyErr := runsignals.ObjectKey(tk, runID)
	if keyErr != nil {
		return invalidHeldRecord()
	}
	reason, reasonErr := w.decideCancelReason(ctx, cancelReasonScope{
		TK:        tk,
		IssuerKey: issuerKey,
		HasIssuer: true,
		AT:        target.AT,
		MJTI:      target.MJTI,
	})
	if reasonErr != nil {
		return fmt.Errorf("agent: cancel: decide the stop reason: %w", reasonErr)
	}
	held := &heldCanceller{Records: w.Records, JS: w.JS, Keys: w.Keys}
	res, cancelErr := held.cancelHeld(ctx, tk, target.AT, runID, objKey, "cancel_rpc:"+runID, reason, target.PendingApproval)
	if cancelErr != nil {
		if terr := restate.AsTerminalError(cancelErr); terr != nil && terr.Code() == http.StatusConflict {
			// heldCanceller's own 409s name an invalid key or id; 409 is
			// reserved here for errRunNotHeldMessage.
			return invalidHeldRecord()
		}
		return fmt.Errorf("agent: cancel held run: %w", cancelErr)
	}
	if res == appcontrols.Stale {
		return cancelTerminal(http.StatusConflict, errRunNotHeldMessage)
	}
	return nil
}

// invalidHeldRecord is Run/Cancel's terminal 422 for a run record (or a key
// or id in it) that cannot be acted on.
func invalidHeldRecord() error {
	return cancelTerminal(http.StatusUnprocessableEntity, "agent: cancel: run record is invalid")
}
