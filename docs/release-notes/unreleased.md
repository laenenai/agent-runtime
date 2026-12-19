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

### Deploy: journal determinism (accepted; no runs deployed)

The run workflow's Restate journal changes shape in three places:

1. **Hold path:** a run that notices a cancel right after its hold now runs
   the journaled `cancelStopReason` step before it moves its record to
   cancelled.
2. **Final path, reordered:** on a cancelled run's final path,
   `cancelStopReason` is now journaled *before* the run-record CAS (it used to
   run after the record changed and the audit record was published).
3. **Second step dropped:** when the hold path already read the reason, the
   final path reuses it and no longer journals a second `cancelStopReason`
   step.

Run workflows in flight across this deploy may hit a Restate journal
mismatch on replay. **Drain runs before deploying.**

### Ordering: WatchRun events versus RunSignals

When a replayed `cancel_run` re-enqueues `run_stopped` for a cancelled
*running* run, it can do so while the run is still between its record CAS and
its final steps. `run_stopped` can then be enqueued before `RUN_ERROR` and the
run's audit record are published. Signal order (by per-run `seq`) still holds;
the event-before-signal order of W3-3 does not. **Apps must not depend on the
order between WatchRun events and RunSignals.**
