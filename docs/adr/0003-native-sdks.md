# ADR 0003: Native SDKs per language with shared contract vectors; Go and Rust first; MIT licence

- **Status:** Accepted
- **Date:** 2026-12-18
- **Decided by:** the owner, first-hand, 2026-12-18 (SDKs in this repo; start now, Go and Rust first, alongside R3; native SDKs with shared vectors; MIT for the whole repository). Kin's conditions for adopting the Rust signing core came from the Kin lead.
- **Related:** [SDK plan](../superpowers/plans/2026-12-18-sdk-go-rust.md); [roadmap](../superpowers/plans/2026-12-16-kin-runtime-roadmap.md) "SDK"; contract vectors in [conformance/](../contracts/app-runtime-v1/conformance/) and [fixtures/](../contracts/app-runtime-v1/fixtures/); [LICENSE](../../LICENSE)

## Context

App teams need ready-made clients: signing the settings document, message tokens with their digests, approvals, controls and watch tokens, and verifying the runtime's call tokens. The owner chose to ship clients from this repository instead of publishing the protos to the Buf registry. Kin will consider adopting the Rust signing core.

## Decision

1. **A native SDK per language** under `sdk/<lang>`, each with a pure signing core (no I/O) separate from generated clients and callback servers. **Go and Rust first;** TypeScript and Python later.
2. **Shared contract vectors** (JCS, messages and output-grant digests, keys, action hash) run in every SDK's CI; each SDK names the contract commit it was tested against.
3. The Go core is also the runtime's **single implementation** of JCS and the digests.
4. **MIT licence** for the whole repository (root `LICENSE`, copied into `sdk/go` and `sdk/rust`).
5. SDK versions follow the contract; distribution by git tags while private.

## Alternatives considered

- **One shared Rust core used through FFI by every language:** rejected; the reasons were given to the owner and accepted before the SDK plan was approved (2026-12-18):
  - the runtime itself verifies every signed request with this code, so cgo would make the gateway non-self-contained: harder cross-compiles and container builds, and a foreign-code boundary to secure and debug; the console inherits that;
  - Python and TypeScript would need prebuilt native binaries per platform and architecture;
  - app teams would debug signature mismatches across a language boundary;
  - the shared part is small (JCS about 200 lines) and fully pinned by the contract vectors, and each language's standard crypto covers ES256 and SHA-256.
  - **Kept open:** a binding to the Rust core, as an exception, for a language without good ES256 or JCS support.
- **Publishing the protos to the Buf registry and letting teams generate:** not chosen by the owner (roadmap "SDK"); teams would still need the signing rules.

## Consequences

- Good: idiomatic SDKs, no FFI build or packaging; correctness pinned by the same vectors everywhere.
- Bad: the canonical rules are implemented more than once (Go and Rust), held together only by the vectors.
- Each Kin adoption still goes through Kin's own review and gate.
