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
  reason of the `run_stopped` actually emitted.** When a cancelling approval
  Transition (held -> cancelled) emits `run_stopped`, it stores that reason on
  the approval record (`stop_reason`) in the same write. Every later move of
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

The Restate journals change shape in five places (four in the run workflow,
one in the RunSignals object):

1. **Hold path:** a run that notices a cancel right after its hold now runs
   the journaled `cancelStopReason` step before it moves its record to
   cancelled.
2. **Final path, reordered:** on a cancelled run's final path,
   `cancelStopReason` is now journaled *before* the run-record CAS (it used to
   run after the record changed and the audit record was published).
3. **Second step dropped:** when the hold path already read the reason, the
   final path reuses it and no longer journals a second `cancelStopReason`
   step.
4. **Hold path, cancel reordered:** a run that notices a cancel right after
   its hold now makes its held -> cancelled approval Transition *before* the
   `cancelStopReason` step and the run-record CAS (it used to move the record
   first). When that Transition finds the approval already cancelled with a
   stored reason, the `cancelStopReason` step is not journaled at all.
5. **RunSignals/Transition, losing cancel:** a losing cancelling Transition
   whose `run_stopped` is the run's first now journals one extra step (storing
   the reason on the approval) before it queues signals.

Run workflows in flight across this deploy may hit a Restate journal
mismatch on replay. **Drain runs before deploying.**

### Ordering: WatchRun events versus RunSignals

When a replayed `cancel_run` re-enqueues `run_stopped` for a cancelled
*running* run, it can do so while the run is still between its record CAS and
its final steps. `run_stopped` can then be enqueued before `RUN_ERROR` and the
run's audit record are published. Signal order (by per-run `seq`) still holds;
the event-before-signal order of W3-3 does not. **Apps must not depend on the
order between WatchRun events and RunSignals.**
