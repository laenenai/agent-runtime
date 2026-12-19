# ADR 0002: Our own tool gateway (toolgw) instead of agentgateway

- **Status:** Accepted for the **decision to build our own gateway.** The detailed design and its contract changes TG-1..TG-3 await the owner's approval and the Kin lead's review.
- **Date:** 2026-12-18
- **Decided by:** the owner, first-hand, 2026-12-18 ("build our own tool gateway instead of agentgateway, for more control")
- **Related:** spike report `docs/spikes/2026-12-toolgw.md` on branch `spike/toolgw` (`df23122`); design `docs/specs/2026-12-18-toolgw-design.md` and plan `docs/superpowers/plans/2026-12-18-toolgw.md` on branch `docs/toolgw` (`be5da7d`); [binaries plan](../superpowers/plans/2026-12-18-binaries.md) (`serve toolgw`); [kill-switch design](../specs/2026-12-15-kill-switch-design.md) §5.3; contract [§12c, §12d, §12e](../contracts/app-runtime-v1/README.md)

## Context

Apps such as Kin will host their own MCP tools with per-app catalogues that change. Under agentgateway every new app or catalogue change means re-rendering and reloading its config; its kill switch takes up to 10 s, cannot be tenant-exact and does not enforce app stops; and the credential broker would be an ext_authz service re-parsing JSON-RPC. The spike built a small Go gateway (about 1.4k production lines) and tested per-app views, live configuration, tenant-exact stops, upstream guards and telemetry.

## Decision

Build **toolgw**, our own MCP tool gateway, run as `agent-runtime serve toolgw` (its own process in production), on these conditions from the spike:

1. **The `app` claim goes into the tool token first** (the spike's main finding: `aud` cannot both pick the app and stay the upstream's audience).
2. **A security review and fuzzing** before production.
3. **The credential broker** runs in-process in toolgw, which is **its own process with its own OpenBao role**; the runtime keeps the signing key, toolgw the credentials.
4. **One release with both gateways,** then agentgateway and the gateway controller are removed.

## Alternatives considered

- **Keep agentgateway:** mature, with full MCP session semantics, more transports and global rate limits. Not chosen: per-app routing is not native, the kill switch is slower and coarser, and we would still write the broker and the config renderer. The spike names it the better choice if server-to-client MCP semantics, non-HTTP transports or global rate limits at scale are needed within two quarters.

## Consequences

- Good: per-app catalogues and grants, tenant-exact and app stops, operator risk classes, telemetry with our labels, one process instead of three.
- Bad: we own an authorisation boundary and MCP protocol churn (contained by a narrow scope, the official go-sdk only, fuzzing and review).
- Contract changes for the Kin lead: the `tools` capability (TG-1), the tool token as a contract object with the `app` claim and `typ` (TG-2), provider-qualified tool names (TG-3).
