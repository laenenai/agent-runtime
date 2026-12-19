# ADR 0008: Restate for durable execution, NATS KV for watched control state, OpenTelemetry for metrics

- **Status:** Accepted
- **Date:** 2026-12-18
- **Decided by:** the owner, first-hand, 2026-12-18 ("keep NATS KV for control state for now")
- **Related:** [kill-switch design](../specs/2026-12-15-kill-switch-design.md) §4, §5.1, §10; [one-protocol design](../specs/2026-12-17-one-protocol-design.md) §12.2 (registry in KV, fail closed); [R3 plan](../superpowers/plans/2026-12-17-kin-r3-controls-approvals.md) Tasks 4, 5, 6, 11; [observability design](../specs/2026-12-17-observability-design.md); [ADR 0005](0005-observability.md)

## Context

The owner asked why kill switches and similar state are not kept in Restate (for example a virtual object per tool), since Restate already runs the durable work.

## Decision

1. **Restate** is for exactly-once, ordered, durable work: runs, threads, sandbox sessions, and approval transitions (the `RunSignals` object).
2. **NATS KV** is for state many processes must know fast and keep working without a round trip: the issuer registry, kill switches, app controls, the model catalog, watch leases and tool providers. Readers watch it and keep a local snapshot.
3. **Metrics** go through OpenTelemetry to OpenObserve (ADR 0005).

**Reader behaviour when KV is unreachable, as recorded today** (the brief for this ADR said "last-known state for at most 5 minutes, then fail closed", which differs from the record): the operator kill switch keeps enforcing the last known snapshot **with no time limit** and refuses runs before the first snapshot (kill-switch design §5.1, decision 6, decided with the user); the issuer registry **fails closed at once** (`registry_unavailable`, one-protocol design §12.2). A uniform 5-minute rule would be a change to those decisions and needs its own record.

## Alternatives considered

- **A Restate virtual object per tool or target, read on every step:** rejected for reads. It cannot be watched, so every step would need one call per scope (tenant, space, thread, run, skill, tool) with no consistent snapshot across them, and caching would need pub/sub, which Restate lacks.
- **The kill switch depending on the system it stops:** rejected; a kill switch must work when the durable-execution layer is the thing misbehaving.
- **Restate access for every reader:** rejected; `sandboxd` and toolgw would need Restate access instead of a read-only NATS identity.
- **Kept open, a hybrid:** a virtual object per target as the single writer that publishes to NATS KV, if write-side ordering ever outgrows the KV compare-and-set (today: a `seq` per target with history protection, R3 Task 5).

## Consequences

- Good: control state is readable by every process in milliseconds and survives a Restate outage; least-privilege readers.
- Bad: two stores to operate. The KV history setting matters (the `controls` bucket keeps **History 10**). A purge removes a key's history, which matters for ordering protection (the purge caveat, an R3 Task 6 follow-up).
