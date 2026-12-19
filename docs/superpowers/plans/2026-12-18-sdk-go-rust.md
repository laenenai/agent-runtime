# SDKs — Implementation Plan (Go, Rust and Python)

> **Approved by the owner on 2026-12-18** (native SDKs per language, shared contract vectors; licence MIT).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** ready-made Go and Rust SDKs for app teams under `sdk/`, each with a pure signing core, generated clients and callback stubs, the shared contract vectors, two tested examples and a README; plus the outline of console phase C1, which builds on the Go SDK.

**Owner decision (2026-12-18, first-hand):** start the SDKs now, Go and Rust first, **alongside R3**; the operator console uses the Go SDK. TypeScript and Python follow later (roadmap "SDK" section).

**Owner decision (2026-12-18, first-hand, later the same day):** build the **Python SDK too**, with a client side and a server (callback) side like Go and Rust: tasks P1–P4 below. The file keeps its name (`2026-12-18-sdk-go-rust.md`) so existing links stay valid.

**Architecture:** each SDK, Go mirroring the Rust crate, splits into a **signing core** (pure functions: JCS, digests, key derivations, compact JWS sign/verify, claim structs; no I/O, no network, no async) and **transport** (generated protobuf types, Connect clients, callback servers). The Go core is also the runtime's single implementation of JCS and the digests. The examples run against an in-process test runtime started by a runtime-side harness binary.

**Tech stack:** Go (connect-go, protobuf-go, buf with local plugins), Rust (prost 0.14, ring 0.17, serde_json, reqwest with rustls behind a feature), mise for every toolchain.

**Inputs:** contract `docs/contracts/app-runtime-v1/` on main (README §2.2–§2.10, §9, §9.1, §11.1, §12d.2, §17; conformance vectors); roadmap "SDK" section (`2026-12-16-kin-runtime-roadmap.md`); `internal/appfake`, `internal/cli/chat`, `internal/jcs`, `internal/appauth` (digests, action hash), `internal/tenancy`.

## Global Constraints

**Both SDKs**
- **The SDK never imports runtime internals.** `sdk/go` is its own module (`github.com/laenenai/agent-runtime/sdk/go`, own `go.mod`); nothing under `sdk/` imports `github.com/laenenai/agent-runtime/internal/...` or the root `gen/`. A test enforces it (`TestSDKImportsNoRuntimeInternals`).
- **One implementation of the canonical rules.** JCS (contract §9.1), the `messages`, `inputs` and `outputs` digests, the action hash and the `ak`/`tk`/`pk` derivations live in **`sdk/go/core`**; the runtime imports them from there (root `go.mod`: `require github.com/laenenai/agent-runtime/sdk/go` with `replace => ./sdk/go`). `internal/jcs` is deleted, and `internal/appauth`/`internal/tenancy` call the core. A shared package in the root module was rejected: the SDK would then pull the runtime's dependencies. The runtime imports **only** `sdk/go/core` (never the SDK's generated packages: the same `.proto` files registered twice would collide at init); a test enforces it.
- **Every contract vector runs in each SDK's CI:** `fixtures/jcs-vectors.json` (canonical forms, refusals, action hash), `conformance/messages-vectors.json` (messages and `output_grant_vectors`), `conformance/key-vectors.json`, and the §11.1 inputs vector. The tests read the files from `docs/contracts/app-runtime-v1/` (no copies). Each SDK exposes the contract commit it was tested against (`core.ContractCommit` in Go, `agent_runtime_sdk::CONTRACT_COMMIT` in Rust), written by `sdk-generate` from `git log -1 --format=%H -- docs/contracts/app-runtime-v1`; `sdk-check` fails if it is stale.
- **No secret leaves the core in a printable form:** signing keys are opaque types whose `String()`/`Debug` print only the key id; errors name the failed rule (`typ`, `aud`, `exp`, `messages digest`), never a claim value, token, key or URL. Canary tests in both SDKs.
- **Header and claim rules exactly as the contract** (§2.3, §2.7): ES256 for app-signed objects, EdDSA for runtime call tokens; `jku`, `x5u`, `x5c` and `jwk` ignored; unknown members refused; no `nbf` on commands; the lifetimes and the 2 KiB message-token cap.
- **Versioning:** SDK versions follow the contract: `vX.Y.Z` where `X.Y` is the contract's version line and `Z` counts SDK releases on it. Git tags `sdk/go/vX.Y.Z` (a Go submodule tag) and `sdk/rust/vX.Y.Z`; Rust is consumed as a Cargo git dependency pinned by commit (or tag). No public registry while private.
- **Licence:** **MIT** for the whole repository (root `LICENSE`; `sdk/go` and `sdk/rust` carry a copy). Kin's condition for adoption; **confirmed by the owner on 2026-12-18** (the repository itself has no licence file).
- Toolchains only through mise; nothing installed globally.

**Rust crate (Kin's conditions for adopting the signing core; each Kin adoption still goes through Kin's own review and gate)**
- Licence MIT (above; Kin accepts MIT). **MSRV 1.100**; the crate's toolchain is pinned in mise to **1.100.1** (Kin's pin), `rust-version = "1.100"` in `Cargo.toml`, and CI builds with exactly that toolchain.
- **Types-agnostic core:** pure functions over `serde_json::Value` or bytes, plus small owned structs; **no prost in the core API**. Generated prost types, the Connect client and the callback server sit behind optional features (`client`, `server`), so Kin keeps its own types (prost 0.14 via kin-build).
- **No async runtime and no I/O** in the signing and verifying helpers (`core` depends on no tokio, hyper, reqwest or std::net).
- **Crypto on ring 0.17**, behind the default feature `ring`; no second ECDSA stack, no OpenSSL. **Decision:** ring directly for ES256 and Ed25519 compact JWS rather than jsonwebtoken, because the contract's header rules (exact `typ`, ignored `jku`/`x5u`/`x5c`/`jwk`, unknown members refused, `crit` refused) need the raw header, which jsonwebtoken's `Validation` does not expose; sha2 0.10 and hmac 0.12 as Kin uses (ring's digest is also acceptable; pick one per function and keep it).
- `#![forbid(unsafe_code)]`; secrets wrapped in `zeroize::Zeroizing`/`ZeroizeOnDrop` with an opaque `Debug`; errors carry no claim values.
- **JCS refuses unsafe numbers** (magnitude above 2^53 − 1, or a non-integer whose written form is above it) exactly as `reference/jcs.py` does, with the refusal codes of `jcs-vectors.json` (`duplicate_key`, `lone_surrogate`, `invalid_json`, `unsafe_number`), tested by every `refused` vector.
- **cargo-deny and cargo-audit** pass (licences on an allow-list, no yanked or advised crates, no duplicate major versions in `core`); both run in `sdk-check`. Few dependencies: `core` = serde, serde_json, ring, sha2, hmac, base64, zeroize, thiserror.
- `no_std` is not needed.
- **Optional `client` feature:** a Connect client over **HTTP/1.1 with reqwest (rustls, no default features)** and prost 0.14 types; unary calls and the `WatchRun` server stream (Connect streaming envelope). Chosen over raw hyper: fewer lines for TLS, timeouts and streaming bodies; reqwest with `rustls-tls` and no `default-tls` pulls no OpenSSL. **Optional `server` feature:** callback traits and a small hyper 1 server for the examples; Kin keeps `kin_runtime::connect`.

**Python package (`sdk/python`, distribution `agent-runtime-sdk`, import `agent_runtime_sdk`)**
- Licence MIT (above); self-contained in `sdk/python` so an app team can vendor the directory.
- **Minimum Python 3.11.** On the decision date (2026-12-18) 3.10 has left upstream security support (October 2026), and 3.11 is the oldest CPython still receiving security fixes (until October 2027); it also gives `typing.Self`, exception groups and `tomllib`. CI tests 3.11 and the pinned development version.
- **Python and uv pinned in mise** (`python` to an exact 3.13 patch, `uv` exact); the lockfile `sdk/python/uv.lock` is committed; nothing installed globally.
- **Few dependencies:** the core depends only on **`cryptography`** (ES256 and Ed25519); JCS, the digests and the key derivations are plain Python. The `client` and `server` extras add `connectrpc` and `protobuf` (P2, P3); nothing else without a reason in the plan.
- **No I/O in the core** (`agent_runtime_sdk.core` imports no `socket`, `http`, `asyncio` or network library; a test walks its imports).
- **Type hints throughout,** checked with **`mypy --strict`** in `sdk-check` (generated code included through its `.pyi` stubs).
- **No secret in `repr` or errors:** key objects' `__repr__`/`__str__` print only the key id; errors name the failed rule, never a claim value, token, key or URL; canary tests (`test_no_secret_in_repr_or_errors`).
- **Vectors:** the contract vector files are **byte-identical copies** under `sdk/python/tests/vectors/` (for vendoring), guarded by a repository test `TestPythonVectorsMatchContract` in `internal/conformance`, like `TestRustVectorsMatchContract`.

## Review Focus

1. **Two implementations drifting.** After S1a the runtime and the Go SDK share one JCS and one digest implementation; `TestOneJCSImplementation` (no file outside `sdk/go/core` defines a JCS canonicaliser) and the vector suites in both modules pin it. The Rust core is a second implementation by necessity: it is held to the same vector files, nothing else.
2. **Generated code registered twice.** The runtime must not import `sdk/go/gen/...`; `TestRuntimeImportsOnlySDKCore`.
3. **Header rules in hand-written JWS.** `jku`/`x5u`/`x5c`/`jwk` ignored, `alg` exact, unknown members and `crit` refused, `typ` exact per object; table tests in both SDKs with the same cases (`TestVerifyHeaderRules`, `verify_header_rules`).
4. **Secrets in output.** Keys, tokens and presigned URLs in `Debug`/`String`/errors; canary tests (`TestNoSecretInErrors`, `no_secret_in_debug_or_errors`).
5. **Rust core purity.** `cargo tree -e normal -p agent-runtime-sdk --no-default-features --features ring` shows no tokio, hyper, reqwest, prost or openssl; checked in `sdk-check`.
6. **Python header rules and the core's purity.** The same `verify_header_rules` table as Go and Rust (`test_verify_header_rules`); the import walk of `agent_runtime_sdk.core` (`test_core_has_no_io`).

---

### Task S1a: The Go signing core: JCS, digests and keys move into `sdk/go/core`

**Files:**
- Create: `sdk/go/go.mod` (module `github.com/laenenai/agent-runtime/sdk/go`, Go version as the root), `sdk/go/core/jcs.go` (moved from `internal/jcs`, unchanged behaviour), `sdk/go/core/digest.go` (`MessagesDigest`, `InputsDigest`, `OutputsDigest`, `ActionHash`, moved from `internal/appauth`), `sdk/go/core/keys.go` (`AppKey`, `TenancyKey`, `PersonKey`; the `ap_`/`tn_`/`ps_` derivations of §12d.2), `sdk/go/core/vectors_test.go`, `sdk/go/core/contract.go` (`ContractCommit`, generated), `sdk/go/LICENSE` (MIT)
- Modify: root `go.mod` (`require` + `replace => ./sdk/go`), `internal/appauth/{actionhash,message,inputs}.go` and `internal/tenancy/tenancy.go` (call the core; keep their exported names as thin wrappers so call sites don't move), delete `internal/jcs/`
- Create: `internal/conformance/sdk_boundary_test.go`

**Interfaces (produced):**
- `func Canonicalize(raw []byte) ([]byte, error)` with typed refusals `ErrDuplicateKey`, `ErrLoneSurrogate`, `ErrInvalidJSON`, `ErrUnsafeNumber`
- `type DigestMessage struct{ ID, Role, Content string; ToolCalls []ToolCall; ToolCallID, Label string }`; `func MessagesDigest([]DigestMessage) (string, error)`
- `func InputsDigest([]InputEntry) (string, error)`; `func OutputsDigest(OutputGrant) (string, error)`; `func ActionHash(tool string, args json.RawMessage) (string, error)`
- `func AppKey(iss string) string`; `func TenancyKey(iss, tenant string) string`; `func PersonKey(tk, sub string) string`

- [ ] **Step 1: Failing tests:** `TestJCSVectors` (every `canonical`, `refused` and `action_hash` vector of `fixtures/jcs-vectors.json`); `TestMessagesVectors` (6 + `output_grant_vectors`); `TestInputsVector` (§11.1); `TestKeyVectors` (`key-vectors.json`); `TestSDKImportsNoRuntimeInternals` (`go list -deps ./...` in `sdk/go` has no `agent-runtime/internal` or root `gen`); `TestRuntimeImportsOnlySDKCore` (root module packages import `sdk/go/core` only); `TestOneJCSImplementation`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Move the code;** the root module's existing tests (`internal/appauth`, `internal/tenancy`, `internal/conformance`) must pass unchanged.
- [ ] **Step 4: Mutations:** (a) sort `fields` in `OutputsDigest` → `TestMessagesVectors`; (b) accept 2^53 + 1 → `TestJCSVectors`; (c) import `internal/telemetry` from the core → `TestSDKImportsNoRuntimeInternals`.
- [ ] **Step 5: Run** `mise run check` and `cd sdk/go && go test ./...`.
- [ ] **Step 6: Commit** `feat(sdk/go): signing core with the runtime's single JCS, digests and key derivations`

### Task S1b: Go core: compact JWS and the signed objects

**Files:**
- Create: `sdk/go/core/jws.go` (ES256 sign, ES256/EdDSA verify with the §2.3/§2.7 rules; a `Signer` holding an opaque `*ecdsa.PrivateKey` and its `kid`), `sdk/go/core/objects.go` (claim structs and builders: `Settings`, `MessageToken` with `Messages`/`Inputs`/`Outputs`, `Approval`, `Control`, `WatchToken`, `CallTokenClaims`), `sdk/go/core/verify.go` (`VerifyCallToken(raw string, keys JWKSet, want CallExpect, now time.Time)`: a pure function over an already-fetched key set), `sdk/go/core/jws_test.go`, `objects_test.go`
- Grown from: `internal/appfake/appfake.go` (`SignSettings`, `SignMessage`, `SignControl`, `SignApproval`, `verifyCall`, `callClaimsOK`), `internal/cli/chat`.
- Modify later (not in this task): `internal/appfake` switches to the core in S1c.

**Interfaces:** `func (s *Signer) Sign(typ string, claims any) (string, error)`; `func NewMessageToken(...) MessageToken` setting `jti`, `iat`, `exp` (≤ 15 min) and the digests from the request's messages, inputs and grant; `func VerifyCallToken(...) (CallTokenClaims, error)`.

- [ ] **Step 1: Failing tests:** `TestSignedObjectsVerifyInRuntime` (a test in the **root** module: every object the core signs is accepted by `internal/appauth`'s verifiers: settings, message, approval, control, watch); `TestVerifyHeaderRules` (`alg` none/HS256 refused, `jku`/`x5u`/`x5c`/`jwk` ignored, `crit` refused, wrong `typ` refused, unknown member refused); `TestMessageTokenWithin2KiB`; `TestCommandsCarryNoNbf`; `TestVerifyCallTokenRules` (aud, iss = deployment id, scope, act, 60 s lifetime, leeway); `TestNoSecretInErrors` (a canary key and token never in an error or `%v`/`%#v` of any core value).
- [ ] **Step 2–3:** FAIL, implement.
- [ ] **Step 4: Mutations:** (a) honour `jku` → `TestVerifyHeaderRules`; (b) omit `outputs` when a grant is present → `TestSignedObjectsVerifyInRuntime`; (c) print the key in `Signer.String()` → `TestNoSecretInErrors`.
- [ ] **Step 5: Commit** `feat(sdk/go): compact JWS and the app-signed objects`

### Task S1c: Go generated code, client and callbacks

**Files:**
- Create: `buf.gen.sdk-go.yaml` (local `protoc-gen-go` and `protoc-gen-connect-go`, out `sdk/go/gen`, `M` options mapping every contract proto to `github.com/laenenai/agent-runtime/sdk/go/gen/...`; input `docs/contracts/app-runtime-v1`), `sdk/go/gen/...` (committed, generated), `sdk/go/client/client.go` (typed wrapper: `CreateThread`, `UpdateThreadSettings`, `SendMessage`, `Approve`, `ApplyAppControl`, `WatchRun`, `GetRunStatus`, each taking already-signed objects or a `core.Signer`; mTLS client certificate option), `sdk/go/callbacks/` (one `http.Handler` constructor per capability, wrapping the generated Connect handler with call-token verification; the JWKS fetch and cache, the only I/O, live here), tests
- Modify: `internal/appfake` uses `sdk/go/core` for signing (keeps its test-only HTTP server).

- [ ] **Step 1: Failing tests:** `TestGeneratedMatchesContract` (`buf generate` output equals the committed `sdk/go/gen`); `TestCallbackRefusesBadCallToken` (each capability handler answers `unauthenticated` without calling the app's implementation); `TestCallbackJWKSRefetchOnUnknownKid` (bounded: once per minute); `TestClientSendMessageSignsDigests` (against an `httptest` Connect server: the request's messages and the token's digest match).
- [ ] **Step 2–3:** FAIL, implement.
- [ ] **Step 4: Mutations:** (a) skip verification in one capability handler → `TestCallbackRefusesBadCallToken`; (b) unbounded JWKS refetch → `TestCallbackJWKSRefetchOnUnknownKid`.
- [ ] **Step 5: Commit** `feat(sdk/go): generated clients, callback handlers with call-token verification`

### Task S2: Go examples, the test runtime, README and godoc

**Where the examples run: an in-process test runtime**, not `dev.sh`. `dev.sh` needs LiteLLM, agentgateway and the shared dev services, which CI does not have and which a model makes nondeterministic. The harness reuses what `internal/apigw/two_apps_integration_test.go` starts (in-process NATS, Restate through testcontainers, the API gateway and the agent worker) with a scripted model.

**Files:**
- Create (runtime module): `cmd/sdk-testruntime/main.go` (test-only binary, loopback only, refuses `RUNTIME_ENV=production`): starts the in-process runtime on `127.0.0.1:0`, a scripted OpenAI-compatible fake model (`internal/llmfake`: fixed answer; for `signals`, one tool call that needs approval, then an answer), prints one JSON line `{api_url, deployment_id, admin_url}` and exposes a loopback-only test admin endpoint `POST /test/issuers` that applies an issuer entry (dev, with `name`, `jwks_url`, capabilities) through the KV registry, so an example registers its own entry. `internal/llmfake/llmfake.go`.
- Create: `sdk/go/examples/minimal/main.go` (~50 lines: no capabilities; create thread with signed settings, send with the `messages` digest, watch with a watch token, print the answer), `sdk/go/examples/signals/main.go` (capability `signals` only: the approval is answered in-run, within `approval_wait_seconds`, so no hold and no `landing` are needed; serves `RunSignals.ReportRunSignal`, answers `approval_requested` with a signed `Approve`), `sdk/go/examples/examples_test.go` (runs both against the harness; skipped under `-short`), `sdk/go/README.md` (the six sections: install from the git tag; 5-minute quickstart; keys and the issuer entry; one section per capability with its handler; errors and retries; compatibility with the contract version), `sdk/go/example_test.go` (godoc `Example…` functions, compiled and run), `sdk/go/doc.go`.
- Note: the watch token needs R3 Task 11b; until it lands, `minimal` polls `GetRunStatus` and the test is marked to switch (`TODO(R3-11b)` with a failing-when-11b-lands check).

- [ ] **Step 1: Failing tests:** `TestExampleMinimal` (prints the scripted answer; the runtime saw one `messages` digest over exactly one message); `TestExampleSignals` (the approval arrives as a signal, the signed approval is accepted, the tool runs, the run ends `final`); `TestReadmeSnippets` (each Go block in the README is an `Example` that compiles and runs); `TestTestRuntimeRefusesProduction`.
- [ ] **Step 2–3:** FAIL, implement.
- [ ] **Step 4: Mutations:** (a) sign the digest over two messages in `minimal` → `TestExampleMinimal`; (b) answer with an unsigned approval → `TestExampleSignals`.
- [ ] **Step 5: Commit** `feat(sdk/go): examples minimal and signals against an in-process test runtime; README and godoc`

### Task S3a: Rust crate `agent-runtime-sdk`: the core

**Files:**
- Create: `sdk/rust/Cargo.toml` (package `agent-runtime-sdk`, edition 2024, `rust-version = "1.100"`, licence `MIT`, features `default = ["ring"]`, `ring`, `client`, `server`), `sdk/rust/rust-toolchain.toml` is **not** used (mise pins), `sdk/rust/src/lib.rs` (`#![forbid(unsafe_code)]`, `pub const CONTRACT_COMMIT: &str` generated), `src/jcs.rs`, `src/digest.rs` (messages, inputs, outputs, action hash over `serde_json::Value`/bytes), `src/keys.rs` (`app_key`, `tenancy_key`, `person_key`), `src/jws.rs` (ES256 sign, ES256/EdDSA verify on ring; header rules), `src/objects.rs` (owned claim structs with serde; builders), `src/verify.rs` (`verify_call_token(raw, &JwkSet, &CallExpect, now)`), `src/secret.rs` (`SigningKey` with `ZeroizeOnDrop`, opaque `Debug`), `tests/vectors.rs`, `deny.toml`, `LICENSE` (MIT)

- [ ] **Step 1: Failing tests:** `jcs_vectors` (every canonical, refused and action-hash vector; `unsafe_number` refusal identical to `reference/jcs.py`); `messages_vectors` (6 + output grant); `key_vectors`; `inputs_vector`; `verify_header_rules` (the same table as Go); `signed_objects_verify_in_runtime` (a fixture file of tokens the Rust core signed, checked by a Go test in the root module: `TestRustSignedObjectsVerify`); `no_secret_in_debug_or_errors`; `core_has_no_io` (a `cargo tree` check in `sdk-check`).
- [ ] **Step 2–3:** FAIL, implement.
- [ ] **Step 4: Mutations:** (a) accept `2^53` + 2 → `jcs_vectors`; (b) derive `Debug` on `SigningKey` → `no_secret_in_debug_or_errors`; (c) honour `jwk` → `verify_header_rules`.
- [ ] **Step 5: Run** `cargo +1.100.1 test --no-default-features --features ring`, `cargo deny check`, `cargo audit`.
- [ ] **Step 6: Commit** `feat(sdk/rust): signing core (JCS, digests, keys, ES256/EdDSA JWS) on ring`

### Task S3b: Rust features `client` and `server`

**Files:**
- Create: `sdk/rust/build.rs` (only with `client`/`server`: prost-build 0.14 over the contract protos into `OUT_DIR`; no protoc download, protoc from mise), `src/client.rs` (Connect over HTTP/1.1 with reqwest + rustls: unary proto calls and the `WatchRun` server stream; mTLS identity option), `src/server.rs` (one trait per callback service, e.g. `RunSignals`, `AgentContext`; a hyper 1 service that verifies the call token through the core before dispatch), tests with a local Connect server (the Go test runtime or a small in-test server).

- [ ] **Step 1: Failing tests:** `client_send_message_signs_digests`; `client_watch_run_streams_events`; `server_refuses_bad_call_token`; `features_off_pulls_no_prost` (`cargo tree` check).
- [ ] **Step 2–3:** FAIL, implement.
- [ ] **Step 4: Mutations:** (a) skip call-token verification in `server` → `server_refuses_bad_call_token`; (b) enable `reqwest/default-tls` → `cargo deny` (OpenSSL banned).
- [ ] **Step 5: Commit** `feat(sdk/rust): optional Connect client (reqwest, rustls) and callback server traits`

### Task S4: Rust examples, README and rustdoc

**Files:**
- Create: `sdk/rust/examples/minimal.rs`, `examples/signals.rs` (same behaviour as the Go examples), `sdk/rust/tests/examples.rs` (runs both against `cmd/sdk-testruntime`; ignored unless `AR_SDK_TESTRUNTIME` is set, which `sdk-examples` sets), `sdk/rust/README.md` (the same six sections; a "For Kin" note: the `core` API without features, the vector files, and that adoption goes through Kin's own review and gate), crate-level rustdoc with doc tests for each README snippet.

- [ ] **Step 1: Failing tests:** `example_minimal`, `example_signals`, doc tests.
- [ ] **Step 2–3:** FAIL, implement.
- [ ] **Step 4: Mutation:** sign the approval with the wrong `action_hash` → `example_signals`.
- [ ] **Step 5: Commit** `feat(sdk/rust): examples minimal and signals; README and rustdoc`

### Task S5: mise, the gate and CI

**Files:**
- Modify: `mise.toml` — pin `rust = "1.100.1"`, `"cargo:cargo-deny"`, `"cargo:cargo-audit"`, `protoc` (for prost-build); tasks:
  - `sdk-generate`: `buf generate --template buf.gen.sdk-go.yaml`, write both `ContractCommit` constants;
  - `sdk-test`: `cd sdk/go && go test ./...` (vectors, core, client, callbacks, README examples); `cd sdk/rust && cargo test` with and without features;
  - `sdk-examples`: build `cmd/sdk-testruntime`, start it, run both examples in both languages against it, stop it;
  - `sdk-docs`: `go doc` check (every exported identifier documented, a test) and `cargo doc --no-deps -D warnings`;
  - `sdk-check`: `sdk-generate` diff-free, `sdk-test`, `sdk-examples`, `sdk-docs`, `cargo deny check`, `cargo audit`, the `cargo tree` purity checks; joins `check`'s `depends`.
- Modify: `.github/workflows/ci.yml` — one job per language (`sdk-go`, `sdk-rust`), cached toolchains, Docker for Restate.

**CI time budget:** `sdk-go` ≤ 6 min, `sdk-rust` ≤ 10 min cold / 4 min cached, `sdk-examples` ≤ 5 min (one test runtime start per language); the whole CI stays inside the workflow's 45-minute limit. A job over budget fails a soft check that reports it.

- [ ] **Step 1: Failing checks:** `mise run sdk-check` on a branch with a deliberately stale `ContractCommit` fails; a contract vector edit without the SDK change fails.
- [ ] **Step 2–3:** FAIL, implement.
- [ ] **Step 4: Commit** `build(sdk): mise toolchains and tasks; sdk-check in the gate; CI jobs`

**Order:** S1a → S1b → S1c → S2; S3a may start after S1a (it needs only the vectors) and runs in parallel with S1b–S2; S3b after S3a; S4 after S3b and S2 (it reuses the test runtime); S5 last, though its toolchain pins land with S3a. S1a touches `internal/appauth`, `internal/tenancy` and `internal/jcs`, which R3 tasks also touch: merge S1a when no R3 task in flight edits `internal/appauth/{actionhash,message,inputs}.go`, or rebase it after them.

---

### Task P1: Python core (`agent_runtime_sdk.core`)

**Files:**
- Create: `sdk/python/pyproject.toml` (name `agent-runtime-sdk`, `requires-python = ">=3.11"`, licence MIT, dependency `cryptography`, extras `client` and `server`), `sdk/python/uv.lock`, `sdk/python/LICENSE`, `sdk/python/src/agent_runtime_sdk/__init__.py` (`CONTRACT_COMMIT`, written by `sdk-generate`), `core/jcs.py` (the §9.1 profile, refusal codes `duplicate_key`, `lone_surrogate`, `invalid_json`, `unsafe_number` exactly as `reference/jcs.py`), `core/digest.py` (messages, inputs, outputs, action hash v1), `core/keys.py` (`app_key`, `tenancy_key`, `person_key`), `core/jws.py` (ES256 sign, ES256/EdDSA verify on `cryptography`; header rules of §2.3 and §2.7), `core/objects.py` (settings, message token with its digests, approval, control, watch token; dataclasses with builders), `core/verify.py` (`verify_call_token(raw, jwks, expect, now)` for §2.5; `verify_tool_token(...)` and `verify_list_token(...)` for §12f, **pending until §12f is merged on main**: present behind a clearly marked `NotImplementedError` stub with its tests skipped and a failing-when-merged check), `core/secret.py` (`SigningKey` with an opaque `repr`), `sdk/python/tests/vectors/` (byte-identical copies of `fixtures/jcs-vectors.json`, `conformance/messages-vectors.json`, `conformance/key-vectors.json`), tests.
- Create (runtime module): `internal/conformance/python_sdk_test.go` — `TestPythonVectorsMatchContract`; `TestPythonSignedObjectsVerify` (a fixture of objects the Python core signed, checked by `internal/appauth`'s verifiers).

- [ ] **Step 1: Failing tests:** `test_jcs_vectors` (every canonical, refused and action-hash vector; `unsafe_number` as `reference/jcs.py`); `test_messages_vectors` (6 + output grant); `test_key_vectors`; `test_inputs_vector` (§11.1); `test_verify_header_rules` (same table as Go and Rust); `test_verify_call_token_rules` (§2.5: aud, iss, scope, act, 60 s, leeway); `test_message_token_within_2kib`; `test_commands_carry_no_nbf`; `test_no_secret_in_repr_or_errors`; `test_core_has_no_io`; and the two Go tests above.
- [ ] **Step 2–3:** FAIL, implement; `mypy --strict` clean.
- [ ] **Step 4: Mutations:** (a) accept 2^53 + 2 → `test_jcs_vectors`; (b) sort the output-grant fields → `test_messages_vectors`; (c) honour `jku` → `test_verify_header_rules`; (d) put the key in `SigningKey.__repr__` → `test_no_secret_in_repr_or_errors`; (e) edit a copied vector file → `TestPythonVectorsMatchContract`.
- [ ] **Step 5: Commit** `feat(sdk/python): signing core on cryptography (JCS, digests, keys, ES256/EdDSA JWS, signed objects)`

### Task P2: Python client (extra `client`)

**Connect library: `connectrpc`** (PyPI), the Connect organisation's own `connect-python` project: server and client runtime, sync and async clients, the Connect protocol over HTTP/1.1 and HTTP/2, ASGI and WSGI servers. Chosen over `connecpy` and the older `connect-python` forks because it is the upstream project. It is pre-1.0: pin the exact version (and its code generator) in mise and `uv.lock`, keep it behind `agent_runtime_sdk.client` so a version change touches one module, and record the pinned version and the check date in the README. If at P2 start it cannot do the `WatchRun` server stream or misses a release for more than a quarter, fall back to a small hand-written Connect client on `httpx` (unary plus server stream), and say so in the plan.

**Files:** `buf.gen.sdk-python.yaml` (local `protoc-gen-python`, `protoc-gen-pyi` and the `connectrpc` generator, out `sdk/python/src/agent_runtime_sdk/gen`), the generated code (committed), `sdk/python/src/agent_runtime_sdk/client.py` (typed async and sync wrappers: `create_thread`, `send_message` (signs the `messages`, `inputs` and `outputs` digests through the core), `watch_run` (async iterator over the server stream, opened with a watch token), `get_run_status`, `list_models`; mTLS client certificate option), tests against an in-process Connect server.

- [ ] **Step 1: Failing tests:** `test_generated_matches_contract` (`buf generate` output equals the committed code); `test_send_message_signs_digests`; `test_watch_run_streams_events`; `test_client_mtls_option`; `test_list_models`.
- [ ] **Step 2–3:** FAIL, implement.
- [ ] **Step 4: Mutation:** sign the digest over the wrong message list → `test_send_message_signs_digests`.
- [ ] **Step 5: Commit** `feat(sdk/python): generated types and a Connect client`

### Task P3: Python server side (extra `server`)

**Files:** `sdk/python/src/agent_runtime_sdk/server/` — one ASGI handler per capability callback, each a thin wrapper over the generated `connectrpc` service that verifies the runtime call token **before** calling the app's implementation:
- `ThreadSettingsDelivery.GetThreadSettings`; `AgentContext.GetRunContext`; `SkillDelivery` (and the bundle GET); `MemoryTools`, `DataTools`; `RunLanding` (`LandRun`, `GetTranscriptGrant`); `RunSignals.ReportRunSignal`; `FileAccess` (`GetFileLink`, `GetOutputGrant`); `ConnectReports`; `JobReports`; `CommandLog` (`ListCommandsSince`);
- verification: signature against the runtime JWKS pinned per deployment id (fetched and cached in the server module, the only I/O; one refetch on an unknown `kid`), `aud`, `scope`, `act`, lifetime with leeway, replay through a pluggable `ReplayStore` protocol (an in-memory default for one process; an app supplies a shared one);
- the tool endpoint for the `tools` capability with §12f verification (method bound to token kind, `jti`, `args` hash recomputed) — **pending until toolgw's §12f is merged and T1 lands**;
- `mount(app, ...)` helpers for Starlette and FastAPI; plain ASGI apps for any ASGI server.

- [ ] **Step 1: Failing tests:** `test_each_callback_refuses_bad_call_token` (no implementation call on refusal); `test_replay_store_refuses_reused_jti`; `test_unknown_kid_refetch_bounded`; `test_mount_starlette_and_fastapi`; `test_tool_endpoint_checks_args` (skipped until §12f).
- [ ] **Step 2–3:** FAIL, implement.
- [ ] **Step 4: Mutations:** (a) skip verification in one handler → `test_each_callback_refuses_bad_call_token`; (b) ignore the replay store → `test_replay_store_refuses_reused_jti`.
- [ ] **Step 5: Commit** `feat(sdk/python): ASGI callback handlers with call-token verification`

### Task P4: Python examples, README and pdoc

**Files:** `sdk/python/examples/minimal.py`, `examples/signals.py` (same behaviour as Go and Rust), `sdk/python/tests/test_examples.py` (runs both against `cmd/sdk-testruntime` from S2; skipped unless `AR_SDK_TESTRUNTIME` is set, which `sdk-examples` sets), `sdk/python/README.md` (the six sections), docstrings for pdoc, doctests for the README snippets.

- [ ] **Step 1: Failing tests:** `test_example_minimal`, `test_example_signals`, the README doctests.
- [ ] **Step 2–3:** FAIL, implement.
- [ ] **Step 4: Mutation:** sign the approval with the wrong `action_hash` → `test_example_signals`.
- [ ] **Step 5: Commit** `feat(sdk/python): examples minimal and signals; README and pdoc`

**Python order:** P1 can start now (it needs only the vectors and the contract; independent of S1c); P2 and P3 after P1 (in parallel); P4 after S2's test runtime. The S5 additions below join `sdk-check`.

**S5 additions for Python:** `mise.toml` pins `python` and `uv` exactly and the Python generators; `sdk-generate` also runs `buf.gen.sdk-python.yaml` and writes `CONTRACT_COMMIT`; `sdk-test` runs `uv run pytest` (3.11 and the pinned version) and `uv run mypy --strict`; `sdk-examples` runs the Python examples; `sdk-docs` runs pdoc; `sdk-check` adds a dependency audit (`uv run pip-audit` against `uv.lock`); CI gains an `sdk-python` job (budget ≤ 5 min).

## Console phase C1 (outline; detailed later)

Waits for **S1 (S1a–S1c)** and **R3 Task 11b** (the watch token). Roadmap "OC Operator console".

- **C1.1 Operator listener:** a separate `apigw` listener (own port outside Kin's list, loopback by default), never mounted on the app listener; health and readiness only until C1.2.
- **C1.2 Login and session:** operator login, an `HttpOnly`, `Secure`, `SameSite=Strict` session cookie, a CSRF token on every mutating call; every action audited (who, when, target ids), never content.
- **C1.3 SPA skeleton:** React + TypeScript + Vite, built to static assets embedded with `go:embed` and served on the operator listener like `/docs` serves Scalar; strict CSP (`default-src 'self'`, no inline scripts, no `eval`); Node and pnpm through mise, pinned lockfile, dependency audit in the gate.
- **C1.4 The console's issuer entry:** `name: console`, its own signing key in OpenBao and client certificate, capabilities none (or `files` to test that path); chat off by default in production and limited to `test_tenants`.
- **C1.5 Test chat and file upload on the Go SDK:** a Connect operator API (backend-for-frontend; the browser holds no key or token); `CreateThread`, `SendMessage` with the `messages` digest and `WatchRun` with a watch token through `sdk/go`; uploads to the console's test bucket as signed input links, results through a signed output grant; a "what was signed" view (decoded claims and digests, never keys); one Playwright test: log in, chat, upload, see the answer.
