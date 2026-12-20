package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// stateAbandon is the run's identity for the Abandon shared handler, written
// once after the run record: the tenant key, the thread and the signal binding
// the run's own final step would use. A replaying invocation never needs it.
const stateAbandon = "abandon"

// abandonInfo is what Abandon needs to end a run its own invocation cannot
// end: the record and thread keys, and the binding for run_stopped.
type abandonInfo struct {
	TenantKey tenancy.Key         `json:"tenant_key"`
	ThreadID  string              `json:"thread_id"`
	Binding   *runsignals.Binding `json:"binding,omitempty"`
}

// errAbandoned ends an invocation whose run the stuck-run sweep already ended:
// quietly, with no event, record write or signal of its own.
var errAbandoned = restate.TerminalErrorf("agent: run abandoned by the stuck-run sweep")

// errRunEnded ends a run whose outbox refused to create its approval because
// the run's run_stopped had already reached it (410): someone else ended the
// run and told the app. It ends quietly, like errAbandoned.
var errRunEnded = restate.TerminalErrorf("agent: run already ended elsewhere; no approval was created")

// isGone reports a terminal 410 from a Restate call.
func isGone(err error) bool {
	return restate.IsTerminalError(err) && restate.AsTerminalError(err).Code() == http.StatusGone
}

// Bounds of one stuck-run sweep: at most abandonSweepMax runs and
// abandonSweepBudget of wall time; the rest wait for the next sweep. Variables
// so a test can shrink them.
var (
	abandonSweepMax    = 50
	abandonSweepBudget = 20 * time.Second
)

// readAbandoned reads this run's abandoned mark from its record. A missing
// record is not abandoned.
func (d *durableRun) readAbandoned(ctx context.Context) (bool, error) {
	rec, err := d.w.Records.Get(ctx, d.tenantKey, d.runID)
	if errors.Is(err, runrecord.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return rec.Abandoned, nil
}

// errAbandonedAttempt stops one attempt of a retried external call (a tool
// invoke, an export upload, a sandbox command) once the run is abandoned. It
// is terminal, so the step ends; the run's error path then reads the mark in
// a journaled step and ends quietly.
var errAbandonedAttempt = restate.TerminalErrorf("agent: run abandoned: the call was not made")

// fenceAttempt is the cheap mark read at the start of each attempt of a
// retried external call, inside its restate.Run closure: one KV Get with a
// short timeout. An abandoned run stops the attempt (errAbandonedAttempt); a
// failed read stops it too, non-terminally, so Restate retries it.
func (d *durableRun) fenceAttempt(ctx context.Context) error {
	if d.w.Records == nil || !d.appThread {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, appControlCheckTimeout)
	defer cancel()
	abandoned, err := d.readAbandoned(cctx)
	if err != nil {
		return errors.New("agent: read the run record before the call")
	}
	if abandoned {
		return errAbandonedAttempt
	}
	return nil
}

// checkAbandoned reads the abandoned mark in one journaled step, retried like
// the cancel check. A read that keeps failing fails closed: the step returns
// an error and Restate retries the invocation, so the run never goes on blind.
func (d *durableRun) checkAbandoned() (bool, error) {
	if d.w.Records == nil || !d.appThread {
		return false, nil
	}
	abandoned, err := restate.Run(d.ctx, func(rc restate.RunContext) (bool, error) {
		var lastErr error
		for attempt := 0; attempt < cancelCheckAttempts; attempt++ {
			if attempt > 0 {
				timer := time.NewTimer(cancelCheckRetry)
				select {
				case <-rc.Done():
					timer.Stop()
					return false, rc.Err()
				case <-timer.C:
				}
			}
			cctx, cancel := context.WithTimeout(rc, appControlCheckTimeout)
			abandoned, err := d.readAbandoned(cctx)
			cancel()
			if err == nil {
				return abandoned, nil
			}
			lastErr = err
		}
		return false, fmt.Errorf("agent: read the run record: %w", lastErr)
	})
	if err != nil {
		return false, fmt.Errorf("agent: abandoned check: %w", err)
	}
	return abandoned, nil
}

// adoptRecorded is a lost finish CAS: another writer ended the run and sent
// its run_stopped. An abandoned run ends quietly (errAbandoned); otherwise the
// run goes on with cause and emits nothing of its own.
func (d *durableRun) adoptRecorded(cause error) error {
	abandoned, err := d.checkAbandoned()
	if err != nil {
		return err
	}
	if abandoned {
		return errAbandoned
	}
	return cause
}

// stuckRunGrace is how long after its maximum end (§2.9) a run whose record is
// still running is declared lost and abandoned. A variable so a test can
// shorten it.
var stuckRunGrace = time.Hour

// Fixed log messages of the stuck-run path; none carries an id or the error,
// whose text may name a skill URL, the tenant key or the run id.
const (
	skillReloadFailedLog  = "agent: reload of journaled skills failed; Restate retries the run"
	abandonSweepFailedLog = "agent: abandon stuck runs failed"
	abandonRunFailedLog   = "agent: abandon of stuck runs failed for some runs"
	abandonSweepLog       = "agent: stuck-run sweep abandoned runs"
	abandonSweepCappedLog = "agent: stuck-run sweep reached its bound; the rest wait for the next sweep"
)

// Abandon ends a run whose own invocation cannot: a run still running past its
// maximum end plus stuckRunGrace, typically one whose replay can no longer
// reload its journaled skills (the bundle cache is node-local and signed URLs
// expire). It is a shared handler, so it has a journal of its own and never
// touches the stuck invocation's. It moves the record from running to finished
// with failed (losing the CAS means the run ended some other way, and nothing
// else is done), resolves a pending approval cancelled, releases the thread's
// active-run slot and sends exactly one run_stopped{failed}. The stuck
// invocation, if it ever replays past its skill load, finds the record finished
// and ends without doing work.
func (w *RunWorkflow) Abandon(ctx restate.WorkflowSharedContext) (bool, error) {
	runID := restate.Key(ctx)
	if !natsx.ValidID(runID) {
		return false, restate.TerminalErrorf("run id: %v", natsx.ErrInvalidID)
	}
	info, err := restate.Get[*abandonInfo](ctx, stateAbandon)
	if err != nil {
		return false, fmt.Errorf("agent: abandon: %w", err)
	}
	if info == nil || w.Records == nil {
		return false, nil
	}
	stopReason := runsignals.ReasonFailed
	type finishResult struct {
		Won     bool   `json:"won"`
		Pending string `json:"pending,omitempty"`
	}
	res, err := restate.Run(ctx, func(rc restate.RunContext) (finishResult, error) {
		// The abandon condition is checked inside the record CAS, against a
		// clock read in this journaled step: a call for a run that is not
		// stuck (still within its maximum end plus the grace, or with no
		// maximum end) is refused and changes nothing.
		if runFailForTest != nil {
			// A test fails the step before the write.
			if herr := runFailForTest("abandon-before-cas"); herr != nil {
				return finishResult{}, herr
			}
		}
		won, err := w.Records.SetAbandoned(rc, info.TenantKey, runID, time.Now(), stuckRunGrace)
		if err != nil || !won {
			return finishResult{}, err
		}
		if runFailForTest != nil {
			// A test loses the result after the write applied.
			if herr := runFailForTest("abandon-cas-applied"); herr != nil {
				return finishResult{}, herr
			}
		}
		// Read the pending approval after the mark is set: an approval the
		// run created up to that moment is resolved below.
		rec, err := w.Records.Get(rc, info.TenantKey, runID)
		if err != nil {
			return finishResult{}, err
		}
		return finishResult{Won: true, Pending: rec.PendingApproval}, nil
	})
	if err != nil {
		return false, fmt.Errorf("agent: abandon: record: %w", err)
	}
	if !res.Won {
		return false, nil
	}
	if _, err := restate.Object[restate.Void](ctx, "Thread", ThreadKey(info.TenantKey, info.ThreadID), "Complete").
		Request(CompleteInput{RunID: runID}); err != nil && !isConflict(err) {
		// Only a 409 is accepted: the slot is no longer this run's (the run
		// released it itself before it got stuck). Anything else fails the
		// handler, and Restate retries it.
		return false, fmt.Errorf("agent: abandon: complete thread: %w", err)
	}
	if err := w.abandonSignals(ctx, runID, info, res.Pending, stopReason); err != nil {
		return false, err
	}
	return true, nil
}

// abandonSignals sends the abandoned run's signals in W-1 order: a pending
// approval resolved cancelled, then run_stopped, both sealed under the run's
// keys in journaled steps. A run with no binding (no app, or no signals) or a
// world without a sealer sends none.
func (w *RunWorkflow) abandonSignals(ctx restate.WorkflowSharedContext, runID string, info *abandonInfo, pending, stopReason string) error {
	sealer := &runsignals.Sealer{JS: w.JS, Keys: w.Keys}
	if info.Binding == nil || !sealer.Configured() {
		return nil
	}
	objKey, err := runsignals.ObjectKey(info.TenantKey, runID)
	if err != nil {
		return fmt.Errorf("agent: abandon: run signals key: %w", err)
	}
	seal := func(sig runsignals.Signal) (runsignals.Signal, error) {
		return restate.Run(ctx, func(rc restate.RunContext) (runsignals.Signal, error) {
			cctx, cancel := context.WithTimeout(rc, signalSealTimeout)
			defer cancel()
			out, err := sealer.SealSignal(cctx, info.TenantKey, info.Binding.AT, runID, sig)
			if err != nil {
				return runsignals.Signal{}, errors.New("agent: abandon: seal a signal")
			}
			return out, nil
		})
	}
	plain, err := runsignals.RunStopped(runID, stopReason)
	if err != nil {
		return fmt.Errorf("agent: abandon: run_stopped: %w", err)
	}
	stopped, err := seal(plain)
	if err != nil {
		return err
	}
	if pending != "" && natsx.ValidID(pending) {
		approvalKey, err := approvalstate.Key(info.TenantKey, runID, pending)
		if err != nil {
			return fmt.Errorf("agent: abandon: approval key: %w", err)
		}
		resolvedPlain, err := runsignals.ApprovalResolved(runID, pending, runsignals.OutcomeCancelled)
		if err != nil {
			return fmt.Errorf("agent: abandon: approval signal: %w", err)
		}
		resolved, err := seal(resolvedPlain)
		if err != nil {
			return err
		}
		res, err := restate.Object[runsignals.TransitionResult](ctx, "RunSignals", objKey, "TransitionInternal").Request(runsignals.TransitionInput{
			ApprovalKey: approvalKey,
			From:        approvalstate.StatePending,
			To:          approvalstate.StateCancelled,
			Author:      "abandon:" + runID,
			StopReason:  stopReason,
			Binding:     info.Binding,
			Signals:     []runsignals.Signal{resolved, stopped},
		})
		if err != nil {
			return fmt.Errorf("agent: abandon: approval transition: %w", err)
		}
		if res.Won {
			return nil
		}
	}
	if _, err := restate.Object[restate.Void](ctx, "RunSignals", objKey, "Enqueue").Request(runsignals.EnqueueInput{
		Binding: info.Binding,
		Signals: []runsignals.Signal{stopped},
	}); err != nil {
		return fmt.Errorf("agent: abandon: enqueue run_stopped: %w", err)
	}
	return nil
}

// AbandonStuckRuns asks Abandon of every run still running in the live set
// (runrecord's runs_live) past its maximum end plus stuckRunGrace, at most abandonSweepMax runs and
// abandonSweepBudget of wall time per sweep; the rest wait for the next one.
// It returns how many it abandoned and logs only fixed outcomes and counts,
// never an id. A run without a maximum end (a record written before it was
// recorded) is left alone.
func (w *RunWorkflow) AbandonStuckRuns(ctx context.Context, now time.Time) (int, error) {
	if w.Records == nil || w.Ingress == nil || w.AbandonKeys == nil {
		return 0, nil
	}
	deadline := time.Now().Add(abandonSweepBudget)
	// The live set (running and held runs only), not the whole runs bucket:
	// the sweep's cost follows live work, not the 15-day retention. A run whose
	// live write was lost is re-added by the ops repair pass within minutes.
	sctx, cancel := context.WithDeadline(ctx, deadline)
	entries, err := w.Records.ScanLive(sctx)
	cancel()
	if err != nil {
		return 0, err
	}
	abandoned, asked, failed := 0, 0, 0
	capped := false
	for _, e := range entries {
		// The sweep's margin is stuckRunGrace plus abandonSkewMargin; Abandon
		// itself checks stuckRunGrace, so a replica whose clock runs a little
		// ahead never asks before the handler would agree.
		if e.State != runrecord.StateRunning || !runrecord.AbandonEligible(e.MaxEnd, now, stuckRunGrace+abandonSkewMargin) {
			continue
		}
		if asked >= abandonSweepMax || !time.Now().Before(deadline) {
			capped = true
			break
		}
		// Check the record first: a live entry whose record is gone or no
		// longer running is a phantom left by a lost live-set write. It is
		// removed here and does not use the sweep's bound, so phantoms never
		// keep a real stuck run from being abandoned.
		rctx, rcancel := context.WithTimeout(ctx, abandonRecordTimeout)
		rec, rerr := w.Records.Get(rctx, e.TenantKey, e.Run)
		rcancel()
		if errors.Is(rerr, runrecord.ErrNotFound) || (rerr == nil && rec.State != runrecord.StateRunning) {
			w.resyncLive(ctx, e.TenantKey, e.Run)
			continue
		}
		asked++
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		var won bool
		// One idempotency key per run and hour: sweeps in the same hour, on
		// every replica, attach to one Abandon invocation instead of starting
		// another, and the MAC keeps anyone at the ingress from planting a
		// refusal under the key the sweep will use.
		key, kerr := w.abandonIdempotencyKey(cctx, e.Run, now)
		err := kerr
		if err == nil {
			err = w.Ingress.CallIdempotent(cctx, "Run", e.Run, "Abandon", key, nil, &won)
		}
		cancel()
		switch {
		case err != nil:
			failed++
		case won:
			abandoned++
		default:
			// Abandon did nothing: the run ended some other way, or its
			// abandon state is gone (Abandon then has no tenant key to clear
			// the entry with). Make the live entry agree with the record.
			w.resyncLive(ctx, e.TenantKey, e.Run)
		}
	}
	if abandoned > 0 {
		slog.Info(abandonSweepLog)
	}
	if capped {
		slog.Info(abandonSweepCappedLog)
	}
	if failed > 0 {
		slog.Warn(abandonRunFailedLog)
	}
	return abandoned, nil
}

// abandonSkewMargin is added to stuckRunGrace by the sweep (not by Abandon),
// so clock skew between replicas never makes the sweep ask before Abandon
// agrees the run is stuck.
const abandonSkewMargin = 5 * time.Minute

// AbandonKeyer computes the MAC part of the sweep's Run/Abandon idempotency
// key under a secret every replica shares. modelkeys.Resolver implements it
// (HMAC-SHA256 under the runtime's tenancy-tag secret in OpenBao).
type AbandonKeyer interface {
	AbandonKeyMAC(ctx context.Context, run string, hour int64) (string, error)
}

// abandonIdempotencyKey is "abandon:<run>:<unix hour of now>:<MAC>". At most
// one Abandon invocation per run per hour; a refusal cached under one key
// (clock skew, or a key planted at the ingress) delays the next real try by an
// hour at most, well inside the 24 h signal window, and nobody without the
// secret can compute the key the sweep uses.
func (w *RunWorkflow) abandonIdempotencyKey(ctx context.Context, run string, now time.Time) (string, error) {
	hour := now.Unix() / 3600
	mac, err := w.AbandonKeys.AbandonKeyMAC(ctx, run, hour)
	if err != nil {
		return "", fmt.Errorf("agent: abandon key: %w", err)
	}
	return "abandon:" + run + ":" + strconv.FormatInt(hour, 10) + ":" + mac, nil
}

// abandonRecordTimeout bounds the sweep's read of one candidate's record.
const abandonRecordTimeout = 2 * time.Second

// resyncLive makes a candidate's live entry agree with its record; a failure
// is logged with a fixed message and left to the ops repair and scan.
func (w *RunWorkflow) resyncLive(ctx context.Context, tk tenancy.Key, run string) {
	if err := w.Records.ResyncLive(ctx, tk, run); err != nil {
		slog.Warn(abandonResyncFailedLog)
	}
}

const abandonResyncFailedLog = "agent: abandon sweep could not resync a live entry"

// The Run handler's invocation retry policy: exponential from 1 s, doubling,
// capped at 5 minutes, and killed after runRetryMaxAttempts attempts. The cap
// covers the maximum run life (7 days), the abandon margin (stuckRunGrace, 1
// hour) and about a day more: 9 growing retries (about 8.5 minutes) and then
// one every 5 minutes for 8 days and 1 hour. A run whose invocation can never
// succeed (a skill reload that keeps failing after the run was abandoned) is
// then killed instead of retrying forever. Restate's server default is 500 ms
// doubling to 1 minute, 70 attempts, then pause.
const (
	runRetryInitial     = time.Second
	runRetryFactor      = 2
	runRetryMaxInterval = 5 * time.Minute
	runRetryMaxAttempts = 2340
)

// RunInvocationRetryPolicy is the Run handler's retry policy, for
// ConfigureHandler("Run", ...) where the workflow is bound.
func RunInvocationRetryPolicy() restate.HandlerOption {
	return restate.WithInvocationRetryPolicy(
		restate.WithInitialRetryInterval(runRetryInitial),
		restate.WithRetryIntervalFactor(runRetryFactor),
		restate.WithMaxRetryInterval(runRetryMaxInterval),
		restate.WithMaxRetryAttempts(runRetryMaxAttempts),
		restate.KillOnMaxAttempts(),
	)
}
