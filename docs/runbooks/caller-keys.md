# Caller keys: signed internal callers

Every public Restate handler is a gate that requires a signed caller, reads
included (R3 Task 16g): `RunSignalsGate/Transition` and `QueueState`,
`AppControl/Cancel` and `AppControl/EndThread`, the `ThreadGate` handlers
(`Send`, `End`, `CreateThread`, `PutSettings`, `Claim`, and the reads
`Capabilities`, `Settings`, `Owner`), `RunGate/Cancel` and `RunGate/Abandon`,
`ApprovalDeliveryGate/Deliver`, and `SandboxGate/DeliverResult`,
`GetAssignment` and `StopCommand`. The gateway, the bridge and the runtime's
own goroutines call them through the Restate ingress. The private network is
not a security boundary, so each accepts a call only when it carries a
short-lived signature from a caller listed for it. Public means signed, with
no exceptions (`cmd/runtime` `TestNoUnsignedPublicHandlers`). The code is
`internal/callerauth`.

## Roles

Each role has its own Ed25519 key. These keys sign nothing an app receives
and are never the tool signing key (`TOOL_SIGNING_*`).

| Role | Held by | Signs | Listed for |
|---|---|---|---|
| `apigw` | `cmd/apigw` only | app decisions (`Approve`) and their delivery, continuations, `cancel_run`, `end_thread`, `CancelRun`, every message, thread creation, settings update, thread-id claim, legacy end, and the thread reads | `RunSignalsGate/Transition`, `AppControl/Cancel`, `AppControl/EndThread`, `ThreadGate/Send`, `ThreadGate/End`, `ThreadGate/CreateThread`, `ThreadGate/PutSettings`, `ThreadGate/Claim`, `RunGate/Cancel`, and its alone: `ThreadGate/Capabilities`, `ThreadGate/Settings`, `ThreadGate/Owner`, `ApprovalDeliveryGate/Deliver` |
| `runtime-internal` | `cmd/runtime` (every replica) | its own goroutines: hold sweeper, capability-expiry watcher, in-flight stopper, abandon sweep, ops scanner | `RunSignalsGate/Transition`, `RunGate/Cancel`, and its alone: `SandboxGate/StopCommand`, `RunGate/Abandon`, `RunSignalsGate/QueueState` |
| `bridge` | `cmd/bridge` only | each sandbox node result it delivers and each relay read | `SandboxGate/DeliverResult`, `SandboxGate/GetAssignment` (its alone) |

A leaked `apigw` key cannot sign as `runtime-internal` (a kid belongs to one
caller, and a public key may appear under one caller only), and a caller can
call only the handlers its entry lists.

Callers inside Restate (the run, `Run/Abandon`, `AppControl`) do not sign:
they call the ingress-private `RunSignals/TransitionInternal`, which the
ingress refuses ([restate-handlers.md](restate-handlers.md#signed-callers)
says why). Callers outside Restate reach it only through the unkeyed
`RunSignalsGate/Transition`, which verifies at admission, so a genuine token
never expires while the call waits on the RunSignals object's lock. The
Thread and ThreadIndex writes follow the same pattern: they are
ingress-private, and the gateway reaches them only through the unkeyed
`ThreadGate`. No Restate handler calls them, and nothing outside Restate but
the gateway does, so `runtime-internal` and `bridge` are not listed for the
gate. The same holds for `Run/Cancel` and `Run/Abandon` (behind `RunGate`),
the Thread and ThreadIndex reads (behind `ThreadGate`),
`RunSignals/QueueState` (behind `RunSignalsGate`) and
`ApprovalDelivery/Deliver` (behind `ApprovalDeliveryGate`): all are
ingress-private. `RunGate/Cancel`'s body also names the tenant key the
caller holds the run under; the body hash (`bh`) binds it, so a token for
(tenant A, run) cannot be replayed for (tenant B, run), and `Run/Cancel`
refuses a run that recorded another tenant.

## The token

Header `X-Internal-Caller`, an Ed25519 compact JWS:

- header: `alg` `EdDSA`, `typ` `internal-caller+jwt`, `kid`;
- claims: `iss` (the role), `aud` (`Service/Handler`), `key` (the Restate
  object or workflow key the call targets; empty for an unkeyed service; for
  a gate, the object key it forwards to: the RunSignals object for
  `RunSignalsGate`, the Thread object or, for `Claim` and `Owner`, the
  ThreadIndex object for `ThreadGate`, the Run workflow (run id) for
  `RunGate`, the SandboxSession object for `SandboxGate`; empty for
  `ApprovalDeliveryGate`, whose target is unkeyed), `bh` (base64url
  SHA-256 of the raw request body), `iat`, `exp` (at most `iat` + 60 s),
  `jti` (128 random bits, base64url).

The handler verifies it once, in a journaled step at its top, so a replay or
a Restate retry of the same invocation reuses the outcome. It refuses a wrong
`typ`, any `alg` but `EdDSA`, an unknown kid or one that belongs to another
caller, an `aud` other than the handler, a body-hash mismatch, an expired
token, a `key` other than the call's, an `iat` more than 60 s ahead, a
lifetime over 60 s, a caller not
listed for the handler, and a `jti` already used by another invocation
(NATS KV bucket `caller_jti`, keys `<caller>.<Service>.<Handler>.<jti>`,
TTL 3 minutes; written with Create). Every refusal answers the same opaque
`403 caller refused`; the reason is only in
`agentruntime.callerauth.verify{outcome=ok|missing|invalid|expired|replay|forbidden}`.
Tokens are never logged.

## Registry format

The runtime loads the registry at start, from `CALLER_REGISTRY_FILE` (a JSON
file) or `CALLER_REGISTRY_BAO` (an OpenBao KV v2 path whose data has one
field, `registry`, holding the same JSON as a string):

```json
{"callers": {
  "apigw": {
    "keys": {"apigw-2026-12": "<base64url of the 32-byte Ed25519 public key>"},
    "allow": ["RunSignalsGate/Transition", "AppControl/Cancel", "AppControl/EndThread",
              "ThreadGate/Send", "ThreadGate/End", "ThreadGate/CreateThread",
              "ThreadGate/PutSettings", "ThreadGate/Claim",
              "ThreadGate/Capabilities", "ThreadGate/Settings", "ThreadGate/Owner",
              "RunGate/Cancel", "ApprovalDeliveryGate/Deliver"]
  },
  "runtime-internal": {
    "keys": {"runtime-2026-12": "<...>"},
    "allow": ["RunSignalsGate/Transition", "SandboxGate/StopCommand",
              "RunGate/Cancel", "RunGate/Abandon", "RunSignalsGate/QueueState"]
  },
  "bridge": {
    "keys": {"bridge-2026-12": "<...>"},
    "allow": ["SandboxGate/DeliverResult", "SandboxGate/GetAssignment"]
  }
}}
```

The runtime also refuses, in production and in development, a registry that
lists any (caller, handler) pair outside that caller's permitted set
(`permittedCallers` in `cmd/runtime/callers.go`): `apigw` may be listed for
`RunSignalsGate/Transition`, `AppControl/Cancel`, `AppControl/EndThread`, the
eight `ThreadGate` handlers, `RunGate/Cancel` and
`ApprovalDeliveryGate/Deliver`; `runtime-internal` for
`RunSignalsGate/Transition`, `RunSignalsGate/QueueState`,
`SandboxGate/StopCommand`, `RunGate/Cancel` and `RunGate/Abandon`; and
`bridge` for `SandboxGate/DeliverResult` and `SandboxGate/GetAssignment`. An
unknown handler is refused the same way.

Rules, checked at load (a bad registry stops the runtime): only the three
roles; one or two keys per caller; kids match `[A-Za-z0-9._-]{1,64}` and are
unique across callers; no public key under two callers; every `allow` entry
is `Service/Handler`; unknown fields are refused.

Under `RUNTIME_ENV=production` the runtime refuses to start with no
registry, an empty one, or without its own key, and with a registry that
does not list every pair `requiredCallers` names (each role for every
handler its process calls, as in the example above), or that lists another
caller for a handler that is one role's alone (`exclusiveCallers`: the three
`SandboxGate` handlers, `RunGate/Abandon`, `RunSignalsGate/QueueState`,
`ApprovalDeliveryGate/Deliver` and the three `ThreadGate` reads). The
bridge, under `RUNTIME_ENV=production`, refuses to start without its key; a
development bridge without one runs unsigned and every result it delivers is
refused. A development runtime with
no registry makes an ephemeral `runtime-internal` key and trusts only it (it
logs a warning; the gateway's calls are then refused).

## Provisioning

1. Generate one key per role, on a machine that will not keep it:

   ```sh
   openssl genpkey -algorithm ed25519 -out caller-apigw.pem
   # the registry value:
   openssl pkey -in caller-apigw.pem -pubout -outform DER | tail -c 32 |
     base64 | tr '+/' '-_' | tr -d '='
   ```

2. Store each private key where only its process reads it: OpenBao KV v2
   with data `{"key": "<PKCS#8 PEM>", "kid": "<kid>"}` and set
   `CALLER_SIGNING_KEY_BAO` to its path (or, with a mounted secret, a 0600
   file in `CALLER_SIGNING_KEY_FILE` plus `CALLER_SIGNING_KID`). The gateway's
   policy reads the `apigw` key only, the runtime's the `runtime-internal`
   key only, the bridge's the `bridge` key only.
3. Write the registry (public keys only) and point `CALLER_REGISTRY_FILE` or
   `CALLER_REGISTRY_BAO` at it on every runtime replica.
4. Deploy the runtime, register it with Restate, then the gateway and the
   bridge.

Development: `scripts/dev-certs.sh` (run by `mise run dev`) writes
`build/dev/certs/caller-{apigw,runtime,bridge}.pem` and
`caller-registry.json` once (kids `dev-apigw-1`, `dev-runtime-1`,
`dev-bridge-1`), and `scripts/dev.sh` passes them to the runtime, the gateway
and the bridge. Delete them to rotate.

## Rotation

A registry entry holds up to two keys so a key can be replaced without a
refused call:

1. **Add the new kid.** Generate the new key and add its public key under the
   same caller, next to the old one.
2. **Deploy the verifiers.** Roll the new registry out to every runtime
   replica. Both kids now verify.
3. **Switch the signer.** Give the caller process the new key and kid and
   roll it out. Tokens live at most 60 s, so a minute after the last old
   process stopped no old-kid token is in flight.
4. **Remove the old kid.** Drop it from the registry and roll the runtime
   out again. Destroy the old private key.

A suspected leak follows the same steps at once; between step 2 and step 4
the leaked key still verifies, so do them back to back.
