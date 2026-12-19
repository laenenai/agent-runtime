# Release notes

## Unreleased

### Run signals: repeated cancels finish what a failed first try left

- A cancelled run record now carries the canceller's `run_stopped` reason
  (`stop_reason`), written in the same compare-and-swap as the state. Records
  written before this change keep no reason; they still read and list, and
  nothing guesses one for them.
- An app `cancel_run` replayed with the same `seq` re-runs the handler's
  remaining steps. On a run that is already cancelled it re-enqueues
  `run_stopped` with the recorded reason (never the replayer's own), and only
  when the run's approval is no longer pending or held. A lower `seq` is still
  `STALE` with no effect.
- **Invariant: a cancelled run record's `stop_reason` always equals the
  reason of the `run_stopped` actually emitted.** Every cancelling approval
  Transition that emits `run_stopped` (the app's and end_thread's held branch,
  and the run's own held -> cancelled on its hold path) stores that reason on
  the approval record (`stop_reason`) in the same write; RunSignals refuses a
  move to cancelled that carries `run_stopped` without it. Every later move of
  the run record to cancelled (the run's own hold and final paths, another
  canceller, a replay) takes the reason from that stored resolution, ignoring
  its own. A *losing* cancelling Transition whose `run_stopped` is the first
  queued for the run (the approval was cancelled by a transition that sent
  none, so no reason is stored) stores its reason before queueing the signal;
  when a reason is already stored it stores nothing and queues no
  `run_stopped` of its own. Approval records without a stored reason (older
  ones, or ones no `run_stopped`-sending Transition reached) keep the previous
  behaviour.

### Deploy: journal determinism (accepted; no runs deployed)

Restate journals change shape in the run workflow, the RunSignals object and
the AppControl service.

**Run workflow (`Run`):**

1. **Hold path, cancel:** a run that notices a cancel right after its hold
   now journals, in this order: the `cancelStopReason` step (skipped when the
   reason is already known), the seal of its `run_stopped`, its own
   held -> cancelled Transition (now carrying `run_stopped` and its
   `StopReason`), then the run-record CAS. It used to move the record first,
   then make a Transition with no `run_stopped`, and read the reason only on
   the final path.
2. **Hold path, record not held (`!heldWon`):** the run's held -> cancelled
   Transition now also seals and carries its `run_stopped` (`failed`, or
   `policy` for an operator's kill switch) and `StopReason`: one extra seal
   step and a changed Transition input.
3. **Final path, reordered:** on a cancelled run's final path,
   `cancelStopReason` is now journaled *before* the run-record CAS (it used to
   run after the record changed and the audit record was published).
4. **Second step dropped:** when the hold path already decided the reason,
   the final path reuses it and journals no second `cancelStopReason` step.

**RunSignals object (`RunSignals/Transition`):**

5. A losing cancelling Transition whose `run_stopped` is the run's first
   journals one extra step (storing the reason on the approval) before it
   queues signals.

**AppControl service (`AppControl/Cancel`, `AppControl/EndThread`):**

6. `cancelHeld` sends `StopReason` in its Transition input.
7. On a lost held -> cancelled record CAS with no approval, `cancelHeld`
   journals a `readCancelRunState` step, then (when the run is cancelled) the
   held-state discard and `reemitRunStopped`'s read and enqueue steps.
8. `Cancel` on a run whose record is already cancelled journals a
   `PeekCancel` step and, on a Repeat, `reemitRunStopped`'s steps.
9. `finishCancel` on a Repeat whose re-read finds the run cancelled journals
   `reemitRunStopped`'s steps.
10. An equal-`seq` Cancel (Repeat) now runs `finishCancel`'s steps where it
    used to return after the cancel-record step.

Workflows and invocations in flight across this deploy may hit a Restate
journal mismatch on replay. **Before deploying, drain in-flight runs and
in-flight `AppControl/Cancel` and `AppControl/EndThread` invocations.**

### Approval continuation (§9a, R3 Task 8)

- `threads.v1.ThreadService/SendMessage` now accepts a `continuation`
  (`prev_run_id`, `app_approval`) of a held run. The gateway checks, before it
  answers: the app still has `signals` and `landing` (else
  `continuation_expired`), the approval command and its bindings, the held
  state (`continuation_expired`), the action hash and approval id
  (`approval_mismatch`), the held label against the current ceiling
  (`label_above_ceiling`), the app's stops for the held tool and skill
  (`tool_not_allowed`), and last moves the approval held -> decided through
  `RunSignals/Transition` (author `continuation:<continuation run id>`). A
  continuation carrying messages, input files or dev files is
  `invalid_argument`; the legacy v1 `SendMessage` refuses a continuation
  (`unimplemented`).
- The continued run claims the held state with its own run id, re-checks
  operator and app stops, the ceiling and its own mjti's cancel record (or the
  thread's end_thread tombstone) right before the held action, runs (or, on
  reject, refuses) the held action with the stored arguments, releases the
  state, moves the held run's record held -> finished and carries on from the
  held transcript. A failed re-check gives the claim back (new
  `heldstate.Store.Unclaim`) and ends the run stopped or cancelled.

**Journal (Run workflow):** no existing step is added or reordered for a run
without a continuation. A continuation run journals, after the run-start
checks and before its first model step: the claim step; the re-check (the
operator stop reads, the app-control check, the settings read and the cancel
read, plus the unclaim step when one fails); the held tool's steps (step id
`h1`); the release step and the held run's record CAS. Nothing deployed
carries a continuation yet.

**Hold sweeper (`ExpireHeldPastUntil`, and the capability-removal expiry,
which share `expireOneHeld`):** a held run whose approval a continuation
already decided, but whose held state no continuation holds (its start failed
and was never retried, or its re-check gave the claim back), is no longer left
held forever. Its held -> expired Transition still loses (nothing is queued);
the sweeper then discards the sealed state and moves the run record
held -> finished, so `GetRunStatus` answers `ended` and later passes stop
listing it. No `approval_resolved{expired}` is published or queued: the app
already got `approval_resolved{decided}`. A held run whose claim a
continuation still holds is left alone; that continuation ends the record, and
its Release and record CAS are no-ops if the sweeper ran first. This is not a
journaled path (the sweeper runs outside Restate handlers).

### Ordering: WatchRun events versus RunSignals

Two paths now enqueue `run_stopped` before the run publishes `RUN_ERROR` and
its audit record:

- a replayed `cancel_run` that re-enqueues `run_stopped` for a cancelled
  *running* run while that run is between its record CAS and its final steps;
- a run that cancels itself on its hold path, whose own held -> cancelled
  Transition now carries `run_stopped`.

Signal order (by per-run `seq`) still holds; the event-before-signal order of
W3-3 does not. **Apps must not depend on the order between WatchRun events and
RunSignals.**

### Known limit

An `end_thread` replay cannot repair a `run_stopped` whose enqueue failed for
good: EndThread's replay lists only running and held runs, so a run its first
try already moved to cancelled is not revisited and its `run_stopped` is not
re-sent. (Pre-existing; not fixed in this release.)
