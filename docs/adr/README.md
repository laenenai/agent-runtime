# Architecture decision records

Short, immutable records of decisions that shape agent-runtime. A later ADR can supersede an earlier one; we never rewrite an accepted decision.

| # | Title | Status |
|---|---|---|
| [0001](0001-one-app-protocol.md) | One app protocol with capability flags; neutral `app-*` names, no `kin` aliases | Accepted |
| [0002](0002-own-tool-gateway.md) | Our own tool gateway (toolgw) instead of agentgateway | Accepted (decision to build); detailed design pending |
| [0003](0003-native-sdks.md) | Native SDKs per language with shared contract vectors; Go and Rust first; MIT licence | Accepted |
| [0004](0004-three-binaries.md) | Three binaries with Cobra; envd, sandboxd and devissuer kept separate as security boundaries | Accepted |
| [0005](0005-observability.md) | Observability: OTel with correlation and causation ids, no tenant ids, the app label, per-app model keys, our own OpenObserve | Accepted |
| [0006](0006-app-tools.md) | App tools: apps host their own tools, reached through toolgw; agents suggest, people accept | Proposed |
| [0007](0007-web-session-connections.md) | Web-session connections as a later feature | Accepted (later direction) |
| [0008](0008-restate-nats-kv-otel.md) | Restate for durable execution, NATS KV for watched control state, OpenTelemetry for metrics | Accepted |
| [0009](0009-clean-vm-per-active-execution-segment.md) | Clean VM per active execution segment; archive and destroy at terminal endings and approval holds | Accepted |
| [0010](0010-apphost-app-side-binary.md) | `apphost`: a separate binary on the app side of the trust boundary for apps without their own backend; public packages only; one virtual host per app | Proposed |

## The rule

**Every owner decision of architectural weight gets an ADR when it is made**, in the same change that records it in a spec or plan. An accepted ADR is not edited for substance: a changed decision gets a new ADR that says **Superseded by NNNN** on the old one (the only edit allowed to an accepted ADR, besides fixing a broken link).

## How to add one

1. Take the next number; name the file `NNNN-kebab-title.md`.
2. Use the format below; keep it short (one screen if possible). Facts only: dates, deciders and reasons from the record. If a reason was not recorded, say so.
3. Add a row to the table above.
4. Link the spec, plan and contract sections that carry the detail.

```
# ADR NNNN: Title

- **Status:** Proposed | Accepted | Superseded by NNNN
- **Date:** YYYY-MM-DD
- **Decided by:** the owner, first-hand, YYYY-MM-DD (reviewed by the Kin lead, where true)
- **Related:** spec, plan and contract sections; other ADRs

## Context
## Decision
## Alternatives considered
## Consequences
```
