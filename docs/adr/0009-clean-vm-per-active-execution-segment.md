# ADR 0009: Clean VM per active execution segment; the Thread owns files, not a warm VM

- **Status:** Accepted
- **Date:** 2026-12-22
- **Decided by:** the owner, first-hand, 2026-12-22 (clean VM per active execution segment, including destruction at approval holds)
- **Related:** [runtime design](../specs/2026-12-15-agent-runtime-design.md) §14; [Briefs/workflow design](../superpowers/specs/2026-12-21-briefs-and-workflow-execution-design.md) §8 M1/M5; [M1 hardening plan](../superpowers/plans/2026-12-21-sandbox-lifecycle-hardening.md); [ADR 0008](0008-restate-nats-kv-otel.md)

## Context

The durable Thread owns a workspace, while a Run may need a sandbox for tools. The original fleet design said both that a sandbox was warm across Thread runs and that it was destroyed at run end. The M1 code implements the former; M5 named a clean-VM target but left long approval holds and pooling semantics unresolved.

Keeping a VM alive throughout an approval hold could retain resources and node affinity for days. Reusing an assigned VM for another Run would also preserve processes and Python state beyond the execution that created them. The persistence boundary therefore needs to be explicit: **the Thread retains encrypted files; it does not retain a VM, process or Python interpreter.**

## Architecture

```text
                          +-----------------------------+
 Kin / API / schedule --> | Durable Run                 |
                          | Thread T | Run R | image I  |
                          | pinned inputs + Skill hashes |
                          +--------------+--------------+
                                         |
                              first sandbox operation
                              (lazy; no VM otherwise)
                                         |
                                         v
 +--------------------+        +---------+----------+
 | CLEAN IMAGE POOL   |        | ASSIGNED VM        |
 | unassigned VMs     | ------>| Thread T + Run R   |
 | no tenant data/DEK | assign | image I, exclusive |
 +--------------------+        | /workspace + tools |
        ^                       | Python + processes |
        | never returned        +---+------------+---+
        | after assignment          |            |
        |                     restore/archive   export
        |                           v            v
        |                +----------+-----+  +---+----------------+
        |                | THREAD WORKSPACE|  | RUN ARTIFACTS      |
        |                | encrypted files |  | encrypted T/R files|
        |                | no .skills/     |  | independent output |
        |                +-----------------+  +--------------------+
        |
        +---- every assigned VM is destroyed and local disks erased;
              no cross-Thread, cross-tenant, cross-Run or pool reuse
```

The VM is an ordinary plaintext execution environment for its exclusively assigned work. Workspace archives, staged input objects and artifacts are encrypted outside it. `.skills/` is not archived; the selected Skill bytes are restored from the packages pinned to that Run. Pool size and image-warming strategy are capacity choices, not changes to this ownership model.

## Lifecycle

An **active execution segment** is the uninterrupted part of a Run between its start or latest continuation and its next approval hold or terminal ending. It has at most one VM, created lazily on the first operation that needs one. The VM is not necessarily created when `SendMessage` starts a Run.

```text
 UNASSIGNED                 ACTIVE EXECUTION SEGMENT                END
 clean VM in pool     -->   assigned exclusively to (T,R)     -->   destroyed
 (or clean on demand)       start/continuation -> tool calls         local disk erased
                            same image, workspace, Python            never pooled again
                            same VM until segment boundary
                                      |
                                      +--> approval hold: archive/deliver/destroy
                                      |                 continuation = new clean VM
                                      |
                                      +--> success/failure/cancel: archive/deliver/destroy
                                      |
                                      +--> end_thread after active work drains: archive/destroy
```

- All sandbox operations within one segment share `/workspace`, processes and the Python interpreter. There are no per-tool-call microVMs.
- The VM, image and tools stay within the Run's existing policy. Initially one image is effective per Run; multi-image phases are separate later work.
- On entering an approval hold, the runtime archives the workspace, handles already-exported artifacts as applicable, and destroys the VM. Continuation resumes the same durable Run in a new clean VM. Processes and Python variables reset; the model is told this.
- On success, failure or cancellation, the runtime archives the workspace, performs the normal per-file export delivery and destroys the VM. Delivery/archive failures remain explicit outcomes rather than silently discarding work.
- `end_thread` still archives and destroys remaining VM state after active work cancels/drains. Encrypted object retention and retrieval are independent of VM deletion.

A pool contains only clean, never-assigned VMs. Assigned-node pause/RAM snapshots and idle reuse are not the target durability mechanism; assigned resources exist only while a segment needs them, bounded by Run and platform limits.

## Recovery

A dead node or failed VM is replaced by a clean VM with the same Run-pinned image and Skills, restored from the latest completed workspace archive. Unarchived filesystem changes can be lost; all processes and Python variables are lost. The runtime tells the model that files were restored to a checkpoint and process state was reset. Durable journaling prevents completed steps from being unintentionally repeated, but does not provide continuous disk replication or exactly-once external side effects.

## Sequence

```text
 App             Run / SandboxSession       Clean pool      Assigned node + VM     Encrypted stores
  | SendMessage          |                       |                    |                     |
  |--------------------->| start R in Thread T   |                    |                     |
  | run_id               |                       |                    |                     |
  |<---------------------|                       |                    |                     |
  |                      | model/tool work       |                    |                     |
  |                      | first sandbox operation                    |                     |
  |                      |---------------------->| claim clean image I|                     |
  |                      |--------------------------------------------->| prepare exclusive |
  |                      | protected DEK delivery + pinned Skills and input/archive references    |
  |                      |--------------------------------------------->|                     |
  |                      |                       |                    |-------------------->|
  |                      |                       |                    | read sealed archive |
  |                      |                       |                    | and input objects   |
  |                      |                       |                    |<--------------------|
  |                      |--------------------------------------------->| decrypt and restore |
  |                      |=================================== ACTIVE EXECUTION SEGMENT ==========|
  |                      |--------------------------------------------->| exec/read/write/    |
  |                      |                       |                    | python/export ...   |
  |                      |<---------------------------------------------| results             |
  |                      |         same VM, /workspace, processes and Python across tool calls     |
  |                      |=================================== SEGMENT BOUNDARY ===================|
  |                      |                       |                    |                     |
  |                      | [A: approval hold]    | [B: success/failure/cancel] [C: end_thread]    |
  |                      |--------------------------------------------->| archive workspace  |
  |                      |                       |                    |-------------------->|
  |                      |                       |                    | sealed archive and  |
  |                      |                       |                    | artifact objects    |
  |                      | output-grant delivery of recorded exports, as applicable                  |
  |<---------------------|                       |                    |                     |
  |                      |---------------------->| destroy + wipe     |                     |
  |                      |                       X------------------->| destroy VM          |
  |                      |                       |  never re-pool     |                     |
  |                      |                       |                    |                     |
  | [A only]             |                       |                    |                     |
  |<---------------------| approval hold; no VM  |                    |                     |
  | continuation         |                       |                    |                     |
  |--------------------->| same R, new segment   |                    |                     |
  |                      |---------------------->| claim another clean VM                            |
  |                      |                       |   restore latest archive; reset processes/Python  |
  |                      |                       |   return to ACTIVE, then finish through B         |
  | [B/C only]           |                       |                    |                     |
  | final result         | encrypted objects retained independently of VM deletion                   |
  |<---------------------|                       |                    |                     |
  |                      |                       |                    |                     |
  | [node/VM failure during ACTIVE]               |                    X                     |
  |                      | detect and fence old generation           |                     |
  |                      |---------------------->| clean replacement |                     |
  |                      |                       |                    |-------------------->|
  |                      |                       |                    | latest completed    |
  |                      |                       |                    | sealed checkpoint   |
  |                      | model notice: files checkpointed; process/Python state reset              |
  |                      | replay durable steps subject to their side-effect semantics               |
```

## Alternatives considered

- **Keep a Thread-warm VM across Runs:** preserves useful warm performance but also preserves Python/process state, idle timers and local snapshots across durable work. Retained only as the M1 transition.
- **Keep one VM alive throughout a Run, including approval holds:** avoids continuation restore, but a long human wait holds resources and node affinity; rejected.
- **Clean VM per active execution segment:** selected. It bounds tenant VM state while retaining ordinary interpreter/workbench behavior during actual tool execution.
- **MicroVM per tool call:** strongest resetting but discards useful workspace/interpreter continuity and multiplies archive/start cost; rejected.

## Consequences

- Good: explicit ownership and encryption boundaries; no assigned VM or DEK waits through an approval; clean per-segment isolation; independently retained files/artifacts; smaller trusted durable state.
- Cost: every new Run and continuation may pay VM start, restore and Skill staging costs. Empty-image pooling and image snapshots address latency but must not reintroduce assigned-VM reuse.
- Agents cannot rely on Python variables or processes from a previous Run or approval segment. Existing workspace files remain the supported handoff.
- Recovery is checkpoint-based, not continuous. Archive durability, export idempotency and replay-safe tool semantics remain mandatory.
- M1 continues to harden current Thread-warm reuse without claiming this target behavior. M5 implements this ADR; its implementation plan must cover pool isolation, hold cleanup, continuation restore, all terminal endings, crash fencing and DEK/object retention. This ADR does not alter Kin's `SendMessage`/continuation protocol.
