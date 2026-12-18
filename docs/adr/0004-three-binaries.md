# ADR 0004: Three binaries with Cobra; envd, sandboxd and devissuer kept separate as security boundaries

- **Status:** Accepted
- **Date:** 2026-12-18
- **Decided by:** the owner, first-hand, 2026-12-18 (consolidate the commands into the shape below)
- **Related:** [binaries plan](../superpowers/plans/2026-12-18-binaries.md); [ADR 0002](0002-own-tool-gateway.md) (`serve toolgw`)

## Context

`cmd/` had ten commands: `apigw`, `runtime`, `bridge`, `toolsd`, `sandboxd`, `envd`, `artctl`, `gatewayctl`, `skillbundle` and `devissuer`. Each server had its own flag and environment handling, and dev, images and CI built several server binaries.

## Decision

1. **`agent-runtime`, the server:** `serve` with components `apigw`, `runtime`, `bridge`, `toolsd` (later `toolgw` and `console`); `serve all`, a chosen set, or one component per Kubernetes deployment, from **one image**. Each component keeps its own listener, health endpoint and telemetry `service.name`.
2. **`artctl`, the operator CLI,** absorbs `gatewayctl` (`artctl gateway …`) and `skillbundle` (`artctl skill bundle …`).
3. **Kept separate on purpose:** `envd` (inside every sandbox next to untrusted code; must not link gateway or key-handling packages), `sandboxd` (privileged on sandbox nodes; must not link the internet-facing gateway), `devissuer` (a fake signer, dev-only, never in a release build). Import-boundary tests enforce these.
4. **Cobra,** with every flag also read from its existing environment variable (same name).
5. A component failure **fails the whole process**, so the orchestrator restarts it (the plan's recommendation).

## Alternatives considered

- **Keep ten commands:** more images, duplicated configuration handling.
- **One binary for everything, including envd and sandboxd:** rejected; they are security boundaries and must link as little as possible.
- **`devissuer` as `artctl dev issuer`:** not chosen in the plan; it would need a build tag to stay out of release builds, and the repository uses none.
- **Restarting a failed component in-process:** not chosen; a half-alive process would look healthy to the orchestrator.

## Consequences

- Good: one server image; one settings model with `--help` listing every variable; boundaries tested.
- Bad: `envd` links key-handling code today through `internal/sandbox/proto`; the plan must split that package first.
