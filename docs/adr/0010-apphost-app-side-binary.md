# ADR 0010: `apphost`, a separate binary on the app side of the trust boundary, for apps without their own backend

- **Status:** Accepted (agent-runtime lead, 2026-12-26) on the owner's decisions of 2026-12-26
- **Date:** 2026-12-26
- **Decided by:** the owner, first-hand, 2026-12-26:
  - to the hdm lead: build the registry now as a separate service, supporting both modes;
  - to the agent-runtime lead: `apphost` may serve apps other than Kin.
  - The agent-runtime lead set the conditions below. Kin reviewed the contract wording (C-1).
- **Related:**
  - [contract C-1](../contracts/app-runtime-v1/README.md) §8.1 and §8.3 (commit 32a7096);
  - the hdm proposal `docs/proposals/2026-12-26-agent-runtime-skill-registry.md` in the hdm repository, §3–§7;
  - [ADR 0004](0004-three-binaries.md);
  - content-service design, open decision 4.

## Context

The contract assumes every app has a server. That server is the app's issuer: it serves a JWKS and the capability endpoints on its own origin, pins one mTLS client certificate, and knows every message token it signed (`mjti`, §2.9).

A desktop app, such as hdm, cannot do any of that:
- It cannot serve a JWKS or capability endpoints.
- It cannot receive callbacks reliably.
- A per-issuer client certificate cannot be copied onto every desktop.

Before C-1, §8.3 also limited the skill registry to Kin. C-1 now allows other apps, one issuer each, with data separated per issuer.

The draft Architecture and API v1 decided one component per process and one binary (O-1). A new server therefore needs a reason to be its own binary.

## Decision

1. **A new binary, `apphost`,** in this repository: `cmd/apphost`, with its own release target and SBOM. `deploy/release/targets.txt` and `TestReleaseBuildExcludesDevTools` are updated with it.
   - **Optional:** the runtime never needs `apphost` to start or to serve Kin.
   - **Release:** it is built, signed and SBOM'd the same way as the other release binaries.
   - **Why it is an exception to O-1:** `apphost` is not a runtime component. It sits on the **app** side of the trust boundary and plays the role Kin plays for Kin.
   - In one process with the runtime, a runtime compromise would also be a registry compromise. That would merge the contract's two independent kill switches (§10) into one.
2. **Public packages only.**
   - `apphost` imports only:
     - the standard library;
     - its own `cmd/apphost/...` and `apphost/...` packages;
     - `sdk/go/...`, including `sdk/go/core/skillhash`, which moves there from `internal/skillhash` in this change;
     - the generated contract code from `sdk/go/gen` only, never the root `gen/go`. Linking both panics at init; `TestNoProtoRegisteredTwice` walks every package, and R1 adds an assertion that `cmd/apphost` is among the packages it checks;
     - named third-party modules.
   - It imports no `internal/...` package.
   - The runtime imports no `apphost` package.
   - An import-boundary test enforces both directions. `apphost` is a reference app on the public SDK, like `artctl`.
3. **Two modes.**
   - **Mode 1 (standalone app host):** for apps without a backend. `apphost` is the app's issuer and serves its registry.
   - **Mode 2 (registry catalog for an app with its own server):** for Kin. Adoption and the boundary are Kin's decision. Kin keeps every visibility decision.
4. **No Kin credentials.** `apphost` never holds, signs with or proxies Kin's keys or tokens. In mode 2 it is a catalog behind Kin's door and holds no Kin credential. A compromise of `apphost` is limited to the apps it hosts (C-1, §8.3).
5. **One virtual host per hosted app.** Each has its own origin, its own pinned mTLS client certificate, its own audiences and its own JWKS. None of these is shared across apps.
   - This meets the same-origin rule and the duplicate-origin and duplicate-audience refusals (`internal/appauth/registry.go` around L707–724) with no further contract change.
   - A conformance test runs two hosted apps. It shows that app A's credentials and call tokens are refused on app B's host.
6. **Signing keys** (R3) stay in OpenBao transit: ES256, one key per hosted app, never exported. A test shows that `apphost` cannot sign for app A with app B's key.
7. **Storage: Postgres**, following CONVENTIONS.md (sqlc and goose).
   - The database belongs to `apphost` alone: no schema is shared with the runtime or anything else.
   - Bundles are stored in object storage, in one SeaweedFS bucket per deployment.
   - Bundles reach the runtime only through `apphost`'s `SkillDelivery` bundle GET. `apphost` serves a bundle only after recomputing its skill hash v1 and matching it to the approved version. There are no presigned URLs to the runtime.
   - Every registry key includes the issuer. Skills are keyed by (issuer, qualified name) and versions by (issuer, qualified name, skill hash v1).
   - `spc_`/`idn_` ids are unique only per issuer (C-1, ISS-1).
   - Revoking an issuer affects only that app (ISS-2).
8. **Admin API authentication** (R1).
   - Publish, approve and stop live on a separate admin listener. It is never on the per-app public vhosts.
   - Each admin authenticates with a pinned client certificate, the same pattern as the operator API (ops.v1, S-2).
   - Admin rights are keyed by issuer: an approver for app A cannot approve or stop for app B. A test proves the refusal.
   - Publishing requires a bundle signature by an enrolled publisher key of that issuer. Unsigned bundles, unknown keys and another issuer's keys are refused.
9. **No NATS, no Restate.** `apphost` talks to the runtime only over the contract. It has its own OpenBao policy and its own database.
10. **Phases.**
   - **R1:** this ADR, the skeleton (settings, health, Postgres), and the registry: publish, approve and stop, the full `SkillDelivery` server and bundle GET. Conformance-tested against the contract and the skill hash v1 fixtures.
   - **R2:** the runtime's per-issuer `SkillDelivery` client. The agent-runtime lead builds it.
   - **R3:** issuer identity, device enrolment and the relay. It gets its own design review first, covering enrolment, streaming `WatchRun`, `mjti` bookkeeping and per-device rate limits.
   - **R4:** the mode-2 catalog API. This is Kin's call.
11. **Logging.** Bundle names, publisher keys, search queries, tokens, URLs and user content are content: they are never logged, never put in errors and never put in telemetry attributes.
12. **Who builds.** The hdm lead's workers build R1 and R3 on a branch in this repository. The agent-runtime lead reviews them and gates the merge with a fresh-reviewer pass, mutation checks and `mise run check`.

## R1 operations

- Configure SeaweedFS with `--s3-endpoint`, `--s3-bucket`, `--s3-region` and `--s3-credentials-file`. The bucket policy for those credentials must grant `s3:ListBucket` in addition to object reads and writes: without it, S3 answers `StatObject` for a missing key with 403, which `s3blob` reports as `ErrUnavailable`, so every first publish fails.

### PN55 apphost lab

- `apphost` runs in its own `apphost-lab` namespace with `serve --dev-lab`, `APPHOST_PRODUCTION=false` and `APPHOST_S3_INSECURE=false`. Homelab Flux owns that namespace and the `apphost-lab-pg`, `apphost-lab-s3`, `openobserve-otlp` and `apphost-hdm-tls` Secrets; this repository's manifests and deploy script reference them but never create or modify them. The deploy script owns and preserves `apphost-lab-page-key` and `apphost-lab-admin-tls`.
- Postgres uses `PGSSLROOTCERT=/etc/apphost/postgres/ca.crt` with the CA mounted from `apphost-lab-pg`. S3 uses the host-only TLS endpoint `s3.home.laenen.ai`, bucket `apphost-lab`, region `us-east-1` and Minio's path-style lookup. Egress permits cluster DNS, Postgres at `192.168.10.244:5432`, and TCP/443 to `0.0.0.0/0` for the host-named S3, OTLP and JWKS services.
- The admin listener is ClusterIP-only, reached through a bounded `kubectl port-forward` by `scripts/lab-apphost-smoke.sh`. Its lab CA, server certificate and pinned `lab-lead` client certificate are generated once. Client and CA private keys stay local under `build/lab/apphost/` with mode 0600; only the pinned client certificate grants `hdm` publish, approve, stop and key administration.
- The publicly trusted `apphost-hdm-tls` leaf is loaded at process start; file hot reload is not implemented. After homelab refreshes that Secret (approximately every 60 days), run `mise run lab:apphost:restart` to perform a bounded `kubectl rollout restart` and pick up the new leaf.
- The LoadBalancer Service claims `192.168.10.254` only through `lbipam.cilium.io/ips`; `hdm.apphost.home.laenen.ai` resolves there.
- The configured runtime JWKS URL is intentionally not published yet. Constructing the verifier performs no fetch, so startup and readiness do not depend on it; delivery calls fail closed until runtime↔apphost token integration arrives.

## Alternatives considered

- **A `serve apphost` component in the runtime binary.** Rejected: it would join the app side and the runtime side of the trust boundary in one process (see 1).
- **A shared registry URL named as several apps' `skills` endpoint.** Rejected: the same-origin rule refuses it, and it would blur the per-issuer separation that C-1 requires.
- **Making the desktop its own issuer.** Rejected: there is no stable origin, no way to receive callbacks, and the client certificate would have to be on every device.
- **Per-issuer `skills_dir`.** Not available: it is parsed but unused at run time. It is also not a registry, with no approval, stop or audit.
- **A separate repository.** Not chosen: the generated contract code, the SDK and the skill hash fixtures live here, and contract-first changes stay in one review.

## Consequences

- **Good:**
  - Apps without a backend can use the runtime through the contract alone.
  - The two kill switches stay independent.
  - The public SDK gets a second real consumer, and skill hash v1 becomes public in `sdk/go/core/skillhash`.
- **Bad:**
  - The release has one more binary, image and SBOM.
  - The chart gains a Postgres dependency for `apphost`. `pgx` is already in `go.mod`, so there is no new module.
  - The relay (R3) is a new internet-facing surface and needs its own review.
- **Follow-ups:**
  - Expect a mechanical rename when API v1 moves the contract to `contract/` (O-3).
  - The runtime must key skills by (issuer, qualified name). R2 confirms this or adds it.
