# ADR 0001: One app protocol with capability flags; neutral `app-*` names, no `kin` aliases

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decided by:** the owner, first-hand, 2026-12-17 (final, after the Kin lead's review rounds 1–2 and R2-6); agreed by the Kin lead
- **Related:** [one-protocol design](../specs/2026-12-17-one-protocol-design.md); [migration plan](../superpowers/plans/2026-12-17-one-protocol-migration.md); contract [app-runtime-v1](../contracts/app-runtime-v1/README.md) §2.2 (capabilities), §16 (neutral names); supersedes the "profiles" part of [multi-app design](../specs/2026-12-17-multi-app-design.md)

## Context

The runtime was written for Kin as its only caller (contract `kin-skills-v1`). The multi-app design first proposed separate profiles (a full Kin profile and a "lite" one). More apps were coming, and each profile would have doubled the protocol surface and its tests.

## Decision

1. **One app-agnostic protocol, `app-runtime-v1`,** for every app. What differs per app is a set of optional **capabilities** in its issuer entry: `context`, `skills`, `memory`, `landing`, `signals`, `connections`, `jobs`, `files`, `restore`. Each defaults to off, with a defined built-in behaviour when off.
2. **Effective capabilities** are the thread's snapshot ∩ the current issuer entry; the registry lives in NATS KV and fails closed when unreadable.
3. **Neutral names, no aliases:** `app-thread-settings+jwt`, `app-message+jwt`, `app-approval+jwt`, `app-control+jwt`, `app-watch+jwt`, and so on. A former `kin-…` type is refused like an unknown one (CUT-1).
4. Erasure (shred, `erase_subject`, disconnect, `offboard_tenant`) is core and works whatever the capabilities.

## Alternatives considered

- **Profiles (Kin profile plus a lite profile):** superseded; two protocols to specify, test and keep apart.
- **Neutral names with `kin-…` aliases for a transition:** rejected; the design records "no aliases" as a decision, removing the per-issuer alias rules and NAM-1. A longer reason is not recorded beyond the simplification.

## Consequences

- Good: one contract, one set of conformance cases, any app onboarded by an issuer entry; capability gaps are explicit (`hold_unavailable`, `approval_unavailable`).
- Good: per-issuer separation is a runtime invariant (§16).
- Bad: a hard cut-over for Kin (no aliases), and the contract had to be renamed (`kin-skills-v1` → `app-runtime-v1`, now a redirect).
