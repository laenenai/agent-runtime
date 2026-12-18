# ADR 0005: Observability: OTel with correlation and causation ids, no tenant ids, the app label, per-app model keys, our own OpenObserve

- **Status:** Accepted
- **Date:** 2026-12-17 (design); 2026-12-18 (app label, model keys, tenancy tag, separate local OpenObserve)
- **Decided by:** the owner, first-hand, 2026-12-17 (observability design; the Kin boundary addendum agreed by the Kin lead) and 2026-12-18 (contract change T-1; separate local observability); the T-1 details reviewed by the Kin lead
- **Related:** [observability design](../specs/2026-12-17-observability-design.md); contract [§2.2 change T-1, §15](../contracts/app-runtime-v1/README.md); [R3 plan](../superpowers/plans/2026-12-17-kin-r3-controls-approvals.md) Task 14a/14b

## Context

Nothing linked a caller's request, the gateway, Restate steps, model calls, tool calls and the sandbox. Telemetry must not become a store of tenant or person data, and several apps now share one runtime.

## Decision

1. **OpenTelemetry** traces, metrics and logs; `correlation_id` (the run's `mjti`) and `causation_id` on every run event and audit record; `traceparent` across boundaries as a link.
2. **No tenant, person, thread or run-owner id in telemetry,** and **no tenant pseudonym** either (owner decision 2026-12-17: per-tenant lookup goes through the access-controlled audit log; usage per tenant belongs to metering).
3. **The issuer's registry `name` is the `app` label** (T-1); never the `iss` URL or an id.
4. **Per-app LiteLLM keys** (`litellm_key_ref`, exactly `model-keys/<name>`), failing closed with no fallback.
5. **Model-call metadata** carries a **keyed, versioned tenancy tag** `tm<v>_…` (HMAC under a runtime-only secret), never the `tn_` tenancy key; LiteLLM is inside the trust boundary.
6. **Our own local OpenObserve** in the dev stack; forwarding to Kin's local OpenObserve is opt-in (`OBSERVE_FORWARD_KIN=1`, through a collector).

## Alternatives considered

- **Correlation ids without tracing:** rejected in the design (answers "which records belong together", not "where did the time go").
- **A pseudonymous tenant dimension:** left out by the owner (design §7); revisit if support needs it.
- **The `tn_` key as LiteLLM metadata:** rejected in review: unkeyed, confirmable against a dictionary, and an address of runtime stores.
- **Exporting only to Kin's OpenObserve locally:** replaced by the owner's decision to keep local observability separate; the reason beyond that decision is not recorded.

## Consequences

- Good: one trace per request across components; dashboards per app; no tenant data in telemetry.
- Bad: per-tenant questions need the audit log, not dashboards; a secret to manage and rotate for the tenancy tag.
