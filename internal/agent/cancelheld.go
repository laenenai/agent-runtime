package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// beforeCancelHeldRunLookupForTest is invoked in Run/Cancel after the cancel
// promise is resolved and before the run record is read. It exists only in the
// test binary so a test can let a continuation claim the held run first.
var beforeCancelHeldRunLookupForTest func(runID string)

// heldCancelTarget is Run/Cancel's journaled read of the run's record: whether
// the run is held and, if so, the keys its held cancel needs.
type heldCancelTarget struct {
	Held bool `json:"held"`
	// TK is the tenant key's wire form: a zero tenancy.Key does not
	// round-trip through the journal, and a run that is not held has none.
	TK              string `json:"tk,omitempty"`
	AT              string `json:"at"`
	PendingApproval string `json:"pending_approval,omitempty"`
}

// cancelHeldRun ends a HELD run for Run/Cancel (the tenant's CancelRun RPC):
// the same heldCanceller path the app's cancel_run takes, with
// stopped_by_operator (§17, Change P-5). The held approval moves held ->
// cancelled through RunSignals/TransitionInternal with approval_resolved
// {cancelled} then run_stopped{stopped_by_operator}, the record moves held ->
// cancelled with that reason (or the reason of a canceller whose Transition
// won first), and the held state is discarded so a later continuation is
// refused continuation_expired. A run that is not held (running, pending,
// finished, cancelled or unknown) is left to the cancel promise, as before,
// so a second call changes nothing. A held approval already decided (a
// continuation won it) is left alone.
//
// The run's record is found from the run id alone (runrecord.FindRun), not
// from the workflow's state: a hold outlives the Run invocation by up to seven
// days, longer than Restate keeps a finished workflow's state.
func (w *RunWorkflow) cancelHeldRun(ctx restate.WorkflowSharedContext, runID string) error {
	if w.Records == nil {
		return nil
	}
	if beforeCancelHeldRunLookupForTest != nil {
		beforeCancelHeldRunLookupForTest(runID)
	}
	target, err := restate.Run(ctx, func(rc restate.RunContext) (heldCancelTarget, error) {
		cctx, cancel := context.WithTimeout(rc, cancelKVTimeout)
		defer cancel()
		entry, err := w.Records.FindRun(cctx, runID)
		if errors.Is(err, runrecord.ErrNotFound) {
			return heldCancelTarget{}, nil
		}
		if err != nil {
			return heldCancelTarget{}, cancelRunRecordError(err)
		}
		rec := entry.Record
		if rec.State != runrecord.StateHeld {
			return heldCancelTarget{}, nil
		}
		return heldCancelTarget{Held: true, TK: rec.TenantKey.String(), AT: rec.AT, PendingApproval: rec.PendingApproval}, nil
	})
	if err != nil {
		return fmt.Errorf("agent: cancel: read run record: %w", err)
	}
	if !target.Held {
		return nil
	}
	tk, keyErr := tenancy.ParseKey(target.TK)
	if keyErr != nil {
		return cancelTerminal(http.StatusConflict, "agent: cancel: held run's tenant key is invalid")
	}
	if !natsx.ValidID(target.AT) {
		return cancelTerminal(http.StatusConflict, "agent: cancel: held run's thread id is invalid")
	}
	objKey, keyErr := runsignals.ObjectKey(tk, runID)
	if keyErr != nil {
		return cancelTerminal(http.StatusConflict, "agent: cancel: run key is invalid")
	}
	held := &heldCanceller{Records: w.Records, JS: w.JS, Keys: w.Keys}
	if _, err := held.cancelHeld(ctx, tk, target.AT, runID, objKey, "cancel_rpc:"+runID,
		runsignals.ReasonStoppedByOperator, target.PendingApproval); err != nil {
		return fmt.Errorf("agent: cancel held run: %w", err)
	}
	return nil
}
