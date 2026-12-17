# Runtime reference for Kin (deliverable a)

The runtime side of the `app-runtime-v1` contract: what it signs, what it
verifies, and the exact JSON of the exchanges in the development stack. The
values are examples, not live credentials; every signature is elided as `…`.

## Runtime keys and token types

The runtime publishes its signing keys at:

```
{RUNTIME}/.well-known/jwks.json
```

Development: `http://127.0.0.1:9080/.well-known/jwks.json`.

The key is Ed25519 (`alg: EdDSA`), the same signer the runtime uses for tool
tokens; the `typ` header tells them apart. In R1 the runtime signs one shape:

| `typ` | Used for |
|---|---|
| `runtime-call+jwt` | a call into Kin: `GetThreadSettings`, skills, memory and files calls (§2.5) |

The run-less `runtime-job-call+jwt`, connect and sync tokens arrive in later
phases and are not accepted in R1.

The development deployment id is:

```
agent-runtime:dev
```

## One decoded call token

The runtime mints this for `GetThreadSettings` (`threads.settings`, audience
`kin-skills`); Kin verifies it against the runtime's pinned JWKS.

Protected header:

```json
{"alg":"EdDSA","kid":"<runtime kid>","typ":"runtime-call+jwt"}
```

Payload:

```json
{
  "iss": "agent-runtime:dev",
  "aud": "kin-skills",
  "sub": "u-1",
  "tenant": "t1",
  "space": "s1",
  "thread": "kin-thread-1",
  "mjti": "9d2f0c0b8f5e4a6c9b3d1e7a2c4f6b8d",
  "act": {"kind": "runtime", "name": "agent-runtime", "hash": ""},
  "scope": "threads.settings",
  "jti": "2f6b8d1e7a2c4f6b9d2f0c0b8f5e4a6c",
  "iat": 1790000000,
  "exp": 1790000060
}
```

`exp − iat` is exactly 60 seconds; `agent` and `grant` are present only when
the run's message token carried them.

## A `CreateThread` exchange

Kin signs the settings document, then calls the runtime over Connect JSON:

```http
POST /laenenai.agentruntime.threads.v1.ThreadService/CreateThread
Content-Type: application/json

{"settings":"eyJhbGciOiJFUzI1NiIsImtpZCI6Imtpbi1rZXkiLCJ0eXAiOiJraW4tdGhyZWFkLXNldHRpbmdzK2p3dCJ9.…"}
```

The settings document decodes to:

```json
{
  "iss": "http://127.0.0.1:18095",
  "aud": "agent-runtime:dev",
  "iat": 1790000000,
  "thread": "kin-thread-1",
  "tenant": "t1",
  "space": "s1",
  "owner": "u-1",
  "settings_version": 1,
  "ceiling": {"level": "internal", "compartments": []},
  "limits": {
    "model_calls": 200,
    "seconds": 1800,
    "max_approvals_per_run": 10,
    "max_run_seconds": 14400
  },
  "approval_wait_seconds": 600,
  "approval_hold_seconds": 86400,
  "model_policy": {
    "allowed_classes": ["MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"],
    "allowed_models": []
  }
}
```

The compact JWS header carries `alg: ES256`, a Kin `kid`, and
`typ: app-thread-settings+jwt`. The runtime answers:

```json
{"threadId":"kin-thread-1","settingsVersion":1}
```

## A `SendMessage` with a message token

```http
POST /laenenai.agentruntime.v1.ThreadService/SendMessage
Authorization: Bearer eyJhbGciOiJFUzI1NiIsImtpZCI6Imtpbi1rZXkiLCJ0eXAiOiJraW4tbWVzc2FnZStqd3QifQ.…
Content-Type: application/json

{
  "threadId": "kin-thread-1",
  "messages": [{"id": "m-1", "role": "user", "content": "hello"}]
}
```

The message token decodes to (header `typ: app-message+jwt`):

```json
{
  "iss": "http://127.0.0.1:18095",
  "aud": "agent-runtime:dev",
  "sub": "u-1",
  "tenant": "t1",
  "thread": "kin-thread-1",
  "settings_version": 1,
  "jti": "1c4f6b8d9d2f0c0b8f5e4a6c9b3d1e7a",
  "iat": 1790000000,
  "exp": 1790000900
}
```

`inputs` is present exactly when the message carries input or dev files and is
the `sha256:<64 hex>` digest of the canonical input manifest (§11.1). `agent`
and `grant` are optional and appear together, with `grant` only alongside
`agent`. The runtime records `jti` and answers a replay with `unauthenticated`:

```json
{"runId":"r-1"}
```

## Registry entry for Kin's dev issuer

The runtime's `KIN_ISSUERS_FILE` (`deploy/dev/kin-issuers.yaml`) carries Kin's
dev issuer. The development gateway loads exactly this entry:

```yaml
deployment_id: agent-runtime:dev
issuers:
  - iss: http://127.0.0.1:18095
    jwks_url: http://127.0.0.1:18095/.well-known/jwks.json
    typs:
      - app-thread-settings+jwt
      - app-message+jwt
      - app-approval+jwt
      - app-control+jwt
    dev: true
```

`dev: true` is refused when the runtime runs with `RUNTIME_ENV=production`, and
a production entry must also pin the certificate Kin presents with
`client_cert_sha256`. Plain `http` JWKS URLs are accepted only for a loopback
host, so the development issuer cannot be reached across a network.
