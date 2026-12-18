# ADR 0006: App tools: apps host their own tools, reached through toolgw; agents suggest, people accept

- **Status:** Proposed, pending the app-tools design with Kin
- **Date:** 2026-12-18
- **Decided by:** not yet decided; recorded as the proposed direction, pending the app-tools design with Kin
- **Related:** [ADR 0002](0002-own-tool-gateway.md) (toolgw); toolgw design `docs/specs/2026-12-18-toolgw-design.md` on branch `docs/toolgw` (F4, §4.1, §4.5, TG-1); toolsd's proto-first tools ([alpha1 plan, Task 7](../superpowers/plans/2026-12-15-alpha1-files-web-mcp.md)); contract [§9 approvals](../contracts/app-runtime-v1/README.md)

## Context

Apps such as Kin want agents to use the app's own tools (for example Kin's FlowDoc tools). The runtime's own tools (toolsd) are already proto-first and served as both Connect and MCP.

## Decision (proposed)

1. **Apps host their own tools,** declared through a `tools` capability in the issuer entry, and reached by the runtime **through toolgw** (never directly).
2. **Proto-first:** an app defines its tools as protobuf service methods and generates the MCP surface from them, as toolsd does.
3. **Risk classes** per tool (read, write, destructive) set by the operator, deciding approval; an app's own annotations never decide it.
4. **Agents suggest, people accept:** an agent's change to app content is a suggestion a person accepts; a **direct edit needs a signed approval** (§9).

## Alternatives considered

Not yet recorded; the app-tools design will set them out.

## Consequences

To be stated when the design is accepted. Expected: per-app catalogues and grants in toolgw; Kin's tool servers verify the runtime's tool token (TG-2).
