agent-runtime runs AI agents for other products. An app (Kin is one; any
platform can be another) creates threads, sends one message at a time, and
gets back a durable, observable run. This page explains how to integrate an
app; the operations below it are generated from the protos. The normative text
is the contract **app-runtime-v1** (`docs/contracts/app-runtime-v1/README.md`,
cited as §n); where this guide and the contract differ, the contract wins.

**Phase markers.** *(R3)* marks behaviour that arrives in runtime phase R3
(signed approvals and controls, watch tokens, run status, run signals, holds);
*(R4)* and later mark capabilities built after that. Unmarked behaviour is on
main.

## Overview

![An app calls apigw, which drives the runtime; the runtime calls LiteLLM, agentgateway and sandboxd, and calls back the app only for the capabilities it declares](/docs/img/overview.svg)

| Part | Role |
|---|---|
| **Your app** | Owns people, access and the conversation. Signs every object it sends: thread settings, message tokens, approvals, controls, watch tokens. |
| **apigw** | The public Connect API (this page). Checks your client certificate and verifies each signed object against your issuer entry. |
| **runtime** | Threads and runs as Restate workflows: approvals, controls, holds, the run-signal outbox. Run state is sealed under keys per tenant, thread and run. |
| **LiteLLM** | Every model call. |
| **agentgateway** | Connected MCP tools, filtered by the kill switch. |
| **sandboxd** | Code the model writes runs in Firecracker / Kata sandboxes. |
| **Your callback endpoints** | Optional: one per capability you declare. The runtime calls them with a short `runtime-call+jwt`. An app with no capabilities receives no calls at all. |

The runtime is app-agnostic: there is no "Kin mode". Every app speaks the same
protocol and switches optional services on in its issuer entry.

## Integrating with agent-runtime

### The modes: one protocol, capability flags

Every app uses the same core: signed threads, messages, approvals, controls,
watch and erasure. On top of that, nine **capabilities** each move one service
from the runtime's built-in default to your app. Each is declared in your
issuer entry with an `endpoint` and an `audience`; all are **off** by default,
and any subset is allowed.

![Minimal integration: the app only calls the runtime. Full integration: the runtime also calls the app's endpoints, one per capability](/docs/img/modes.svg)

- **Minimal (no capabilities).** The runtime uses its own skills directory and
  the issuer's `default_tools`. Your app sends the whole history in
  `SendMessage`, bound by the message token's **`messages` digest**, and
  exports leave through the **output grant** you send with it (bound by the
  `outputs` claim). The runtime makes **no**
  calls to you. Approvals happen **in-run only**, a missed one is refused, and
  runs are never held. You learn state from `WatchRun` and `GetRunStatus` *(R3)*.
- **Full (Kin-like, all nine).** Your app serves context, skills, memory,
  files and jobs, receives landings and pushed run signals, brokers per-person
  tool connections and answers the restore sweep. `SendMessage` then carries
  only the new message, and the `messages` digest covers that one message.

Every app signs a `messages` digest: what changes with `context` is only which
messages the request carries (see **Sending a message** below).

| Capability | When declared, your app implements | Built-in default when absent | Phase |
|---|---|---|---|
| `context` | `app.agents.v1.AgentContext/GetRunContext` (history, focus, pinned, `allowed_tools`) and `app.threads.v1.ThreadSettingsDelivery/GetThreadSettings`; scopes `run.context`, `threads.settings` | The full history comes in `SendMessage.messages`, bound by the message token's `messages` digest and counted at the thread's ceiling label. `allowed_tools` = the issuer's `default_tools` (empty by default). No settings fetch: push `UpdateThreadSettings` before sending a message with a newer `settings_version`, or the message is refused | R4 (`GetThreadSettings`: on main) |
| `skills` | `app.skills.v1.SkillDelivery` (`GetSuggestedSkills`, `GetStatus`, `SearchSkills`) and the bundle GET; scopes `skills.*` | The runtime's per-app `skills_dir`, hash-pinned (skill hash v1); every tenant of the app sees every skill in it | R2 |
| `memory` | `app.memory.v1.MemoryTools` and `DataTools`; scopes `memory.*`, `data.*` | No memory or data tools | R4 |
| `landing` | `app.agents.v1.RunLanding/LandRun` and `GetTranscriptGrant`; scopes `run.land`, `run.transcript_grant` | Results stay in run events (`WatchRun`, 8 days) and output grants; no transcript upload | R4 |
| `signals` | `app.agents.v1.RunSignals/ReportRunSignal`; scope `run.signal` | Nothing pushed; you learn state through `WatchRun` and `GetRunStatus` | R3 |
| `connections` | Connection descriptors, connect intents (`app-connect+jwt`), `ReportConnectCompleted`, `ReportSecretOutdated`; you call `PutConnection` and `ConfirmConnect`. You write each connection's secret (write-only) to the vault mount for your app, `conn/<ak>/data/<tk>/<connection_id>`, before sending its descriptor (§12d.2) | No outside tool credentials; outside tools either need none or are not offered | R7 |
| `jobs` | Job documents (`app-job+jwt`) and `ReportJobResult`; you call `RunJob` | No jobs | R6 |
| `files` | `app.files.v1` `GetFileLink` and `GetOutputGrant`; scopes `files.read`, `files.write` | Input links (`inputFiles`) and an output grant (`outputGrant`, bound by the `outputs` claim) in `SendMessage` only; nothing is fetched or granted mid-run. With `files` declared, an `outputGrant` in `SendMessage` is refused | R6 (the `SendMessage` output grant: on main) |
| `restore` | `app.threads.v1` `ListCommandsSince`; scope `commands.sync` | The runtime replays your applied commands from its own command journal (signed envelopes only, sealed per tenant, kept 31 days) | R8 |

These rules follow from the capabilities:

- **Holds need both `signals` and `landing`.** If either is missing, a
  settings document with `approval_hold_seconds > 0` is refused
  (`failed_precondition`, `hold_unavailable`).
- **Objects follow capabilities.** You can sign `app-connect+jwt` only with
  `connections` and `app-job+jwt` only with `jobs`. Otherwise the object is
  refused exactly like an unknown `typ`.
- **Each thread has a snapshot.** `CreateThreadResponse.capabilities` is the
  thread's snapshot. The **effective** capabilities are the snapshot ∩ the
  current entry, checked at every step, every outbound call and every
  verification. A changed `endpoint` or `audience` **suspends** the capability
  for live threads: no calls are made and nothing is destroyed. Only a
  **removal** confirmed by the operator is destructive: held runs expire,
  pending signals are dropped and audited, and stored credentials are
  destroyed for `connections`. Turning a capability **on** reaches new threads
  only.
- **Erasure is core.** `shred`, `erase_subject`, `disconnect` and
  `offboard_tenant` are accepted whatever the capabilities.

### What every app must implement

**1. An issuer entry** in the runtime's registry. The operator applies
`ISSUERS_FILE` with `artctl issuers apply`, and a change reaches every node
within 5 s:

```yaml
deployment_id: agent-runtime:prod-eu-1        # your objects' aud
issuers:
  - iss: https://app.example.com               # your issuer id
    name: example-app                          # the `app` label in metrics (R3)
    litellm_key_ref: model-keys/example-app    # optional: your own model key (R3)
    jwks_url: https://app.example.com/.well-known/jwks.json
    client_cert_sha256: "<hex>"                # required in production
    dev: false                                 # production refuses dev: true
    quotas: {runs_per_minute: 120, concurrent_runs: 50}
    skills_dir: ""                             # only without `skills`
    default_tools: []                          # only without `context`; empty = no tools
    capabilities:                              # all off by default
      signals: {endpoint: https://app.example.com/svc, audience: app-agents}
      landing: {endpoint: https://app.example.com/svc, audience: app-agents}
```

- `name` *(R3, change T-1)* is required: `^[a-z][a-z0-9-]{1,30}$`, unique
  across entries, and not shaped like an id (no `con_`, `run_`, `tn_`, `ap_`,
  … prefix, no ULID, no long hex run). Choose it with the operator, and never
  derive it from a tenant, person or organisation. It is the `app` label on
  the runtime's metrics and an attribute on its spans and logs: the only app
  identity in telemetry. Changing it in `artctl issuers apply` needs
  `--confirm`.
- `litellm_key_ref` *(R3, change T-1)* is optional and must be exactly
  `model-keys/<name>`, with the entry's own `name`; the key itself lives in
  the runtime's OpenBao, never in this file. When set, your app's model calls
  use that key; otherwise they use the deployment key. A configured key that
  cannot be read refuses the model call (`model_key_unavailable`), with no
  fallback. Every model call carries LiteLLM metadata `{app: <name>, tenancy:
  <keyed tag>}` and nothing else.
- Every capability needs an `endpoint` and an `audience`, and the endpoint's
  origin must equal the origin of your `iss`. You choose your audiences, with
  two limits: they must be unique across entries, and one audience may not
  serve both a runtime-acting capability (`context`, `landing`, `signals`,
  `skills`) and a skill- or tool-acting one (`memory`, `connections`).
- `name` is required: `^[a-z][a-z0-9-]{1,30}$`, unique across entries and
  never id-shaped (no `con_`, `at_`, `run_`, `tn_`, `ap_`, `pw_`, `th_` or
  `tm<digits>_` prefix, no ULID, no run of 32+ hex digits). It is the only app
  identity on the runtime's metrics, spans and logs (`app`), so it must never
  be derived from a tenant, person or organisation. `artctl issuers apply`
  shows a change in its diff and needs `--confirm` to write it, because it
  breaks the label's continuity on dashboards.
- `litellm_key_ref`, when set, is exactly `model-keys/<name>`, the entry's own
  name under the fixed prefix; anything else is refused. The runtime reads the
  key from its OpenBao (KV v2 mount `model-keys`, field `key`) and makes this
  app's model calls with it; without it, with the deployment key. A configured
  key that cannot be read refuses the model call (`model_key_unavailable`); the
  key itself never goes into this file or the registry.
- Production refuses a dev entry, an entry without `client_cert_sha256`, and
  plain `http` that is not loopback. The dev stack's entry is
  `deploy/dev/issuers.yaml`: the dev issuer, with no capabilities.

**2. Signing.** Sign with ES256 keys from your JWKS. The runtime refuses every
other `alg`, `none` included, and ignores `jku`/`x5u`/`x5c`/`jwk` headers.

| Object (`typ`) | Sent with | Key claims | Max `exp − iat` |
|---|---|---|---|
| `app-thread-settings+jwt` | `CreateThread`, `UpdateThreadSettings` (`settings`) | `iss`, `aud`, `iat`, `thread`, `tenant`, `owner`, optional `space`, `settings_version`, `ceiling`, `limits`, `approval_wait_seconds`, `approval_hold_seconds`, `model_policy`, optional `ctx` | No `exp`. At most 8 KiB; ordered by `settings_version` |
| `app-message+jwt` | `threads.v1.ThreadService/SendMessage` (`Authorization: Bearer`) | `iss`, `aud`, `sub`, `tenant`, `thread`, `settings_version`, `jti` (becomes the run's `mjti`), `messages` (**required for every app**), `inputs` exactly when input files are sent, `outputs` exactly when an output grant is sent, optional `agent`, `grant`, `ctx`. A `history` member is refused as unknown | 900 s |
| `app-approval+jwt` *(R3)* | `RunService/Approve` (`app_approval`) | `iss`, `aud`, `tenant`, `thread`, `mjti`, `run`, `approval`, `action_hash`, `approver`, `decision`, `confirmation`, `jti` | 300 s |
| `app-control+jwt` *(R3)* | `ControlService/ApplyAppControl` (`command`); `ShredThread`/`ShredRun` | `iss`, `aud`, `tenant`, `action`, `target`, `reason`, `seq`, `decided`, `duration_seconds`, `jti` | 300 s |
| `app-watch+jwt` *(R3)* | `RunService/WatchRun` (`Authorization: Bearer`) | `iss`, `aud`, `tenant`, `run`, `jti` | 60 s |

Rules for all of them (§2.7):

- `aud` is the runtime's **deployment id**, so an object signed for one
  deployment never works at another.
- `iat` and `exp` are integer seconds. The leeway is ±60 s, and the lifetime
  is checked from `iat`. Approvals and controls carry **no `nbf`**; a command
  that has one is refused.
- Every token is at most 2 KiB encoded. Unknown members are refused, not
  ignored.
- `jti` is 128 random bits, unique across **all** your object types. The
  runtime's shared replay store keys it as `app:<iss>:<jti>`, so each `jti` is
  accepted once on any node, whatever the object type.
- Each endpoint accepts one object type; a wrong `typ` is refused like an
  unknown one.
- Tokens hold opaque ids only: no names, emails, roles, skills or limits.

**3. Tenant separation.** Every runtime key that holds tenant data includes
your issuer: the tenant key is `(issuer, tenant)`. The same tenant id from two
apps never shares a thread, run, sandbox, workspace, key, event, approval,
control or replay entry. A run that belongs to another issuer or tenant
answers `not_found`, exactly like a run that does not exist.

**4. Transport.** Use TLS with your pinned client certificate on every call.
Production requires it; dev may run unpinned on loopback. The signature is the
authority, and the certificate is defence in depth. Send a W3C `traceparent`
on each call: the runtime records it as a span link, never as a parent, and
drops `tracestate`. Keep tenant, person and thread ids out of your telemetry
labels (§15).

**Checklist**

- [ ] An issuer entry with the JWKS URL, deployment id, client-certificate
      pin, a `name` (and, if you bring your own model key,
      `litellm_key_ref: model-keys/<name>`) and the capabilities you serve,
      each with `endpoint` and `audience`.
- [ ] An ES256 signer for settings, message, approval, control and watch
      objects, with one `jti` space per issuer and `aud` = the deployment id.
- [ ] A settings outbox that retries `UpdateThreadSettings` until it is
      acknowledged.
- [ ] Runs started with `laenenai.agentruntime.threads.v1.ThreadService/SendMessage`,
      not the legacy v1 call.
- [ ] A `messages` digest in every message token, built in the pinned form
      (snake_case, all six members, defaults written out; not protojson):
      over the one new message with `context`, the full history without it,
      the empty list for a continuation (vectors in
      `conformance/messages-vectors.json`).
- [ ] `inputs` exactly when the request has input files, `outputs` exactly
      when it has an output grant (without `files` only), each a full digest.
- [ ] Input links and output grants on hosts the operator has put on
      `INPUT_URL_HOSTS` / `OUTPUT_URL_HOSTS`, over https, answering without
      redirects.
- [ ] Approvals: show `tool` and the arguments, recompute `action_hash`
      (§9.1), sign the decision, and re-sign it on retry.
- [ ] Controls: a `seq` per `(tenant, target)` from a database counter,
      `decided`, and an outbox that re-signs until the answer is `applied` or
      `stale`.
- [ ] Reconciliation through `GetRunStatus` polling *(R3)* or `signals`.
- [ ] For each capability: its RPCs and a `runtime-call+jwt` verifier (EdDSA,
      the runtime's JWKS pinned per deployment id, `typ`, `aud`, `scope`,
      `act`, run binding by `mjti`), POST only.

### Calling the API

apigw speaks the Connect protocol: every operation is an HTTP `POST` to
`/<package>.<Service>/<Method>`.

```bash
curl -s -X POST https://runtime.example.com/laenenai.agentruntime.threads.v1.ThreadService/SendMessage \
  --cert app.crt --key app.key \
  -H 'Content-Type: application/json' -H 'Connect-Protocol-Version: 1' \
  -H "Authorization: Bearer $MESSAGE_TOKEN" \
  -d '{"threadId":"thr_01J...","messages":[{"id":"m1","role":"user","content":"Summarise the brief."}]}'
```

- **Unary calls** use `Content-Type: application/json`, with the message as
  the body.
- **Server-streaming calls** (`WatchRun`) use `application/connect+json`. Each
  message is enveloped: 1 flags byte, a big-endian uint32 length, then the
  JSON. The stream ends with flags `0x02` and `{}` or `{"error": {...}}`. Any
  Connect client does this for you.
- JSON follows the protobuf mapping: lowerCamelCase names (proto names are
  accepted), 64-bit integers as strings, `bytes` as base64.
- Thread calls are in `laenenai.agentruntime.threads.v1.ThreadService`:
  `CreateThread`, `UpdateThreadSettings`, `SendMessage`, `ListModels`,
  `ShredThread` and `ShredRun`. Run calls are in `laenenai.agentruntime.v1`:
  `RunService/WatchRun`, `RunService/Approve`, `RunService/GetRunStatus`
  *(R3)* and `ControlService/ApplyAppControl`. The v1
  `ThreadService/SendMessage` and `ThreadService/ListModels` are legacy (see
  the end of this page): apps do not use them.

### Lifecycle of a message

![Sequence: CreateThread, SendMessage, optional GetRunContext, the run with optional run signals, WatchRun or GetRunStatus, and optional LandRun](/docs/img/message-flow.svg)

1. **CreateThread** with the signed settings. The runtime verifies them,
   derives its internal thread key from `(iss, thread)`, and answers with
   `thread_id`, `settings_version` and the **capability snapshot**. To change
   a setting, send a new version with `UpdateThreadSettings`. A tightening
   applies from the next step, a loosening from the next run.
2. **SendMessage** (`laenenai.agentruntime.threads.v1.ThreadService/SendMessage`)
   with a fresh message token as Bearer. The request has `threadId`,
   `messages`, `inputFiles`, `outputGrant` and `continuation`; there is no
   model field, because the model comes from the signed thread settings.
   - Without `context`, `messages` is the whole conversation, oldest first and
     ending with a user message. Each message's `label` is included, and the
     ceiling is the floor.
   - With `context`, send exactly one new user message.
   - Either way, the token's `messages` claim is the digest of exactly the
     messages sent (see **Sending a message** below).
   - Files go in `inputFiles` (presigned `GET` links, bound by the `inputs`
     digest). Without `files`, exports leave through `outputGrant` (a
     presigned `POST` plus your `age` recipient, bound by the `outputs`
     digest; exports are encrypted to it).

   The answer is the `run_id`; record it against the token's `jti` (`mjti`).
3. **The run.** With `context`, the runtime first calls `GetRunContext`
   *(R4)*. The run then makes model calls (LiteLLM), tool calls (agentgateway)
   and sandbox calls (sandboxd) within the thread's `limits`. With `signals`,
   it pushes run signals *(R3)*.
4. **Watch or poll.** `WatchRun` with a fresh watch token *(R3)* streams the
   run's events from `afterSeq`. A stream opened in time may stay open after
   the token's `exp`. `GetRunStatus` *(R3)* answers `{state, held_until}` with
   no content.
5. **Result.** `RUN_FINISHED` carries the answer and the `new_messages` to
   append to your history. With `landing`, the runtime also lands the run with
   `LandRun` *(R4)*: answers, artifacts, the transcript and the final label.

Each `RunEvent` carries `seq`, `type`, `stepId`, `attempt`, `ts` and
`payloadJson`. A retried step publishes again under a new `attempt`; discard
the partial output of the earlier attempt. Ignore types and names you do not
know.

| `type` | Payload | Meaning |
|---|---|---|
| `RUN_STARTED` | `label`, … | The run's starting label. |
| `STEP_STARTED` / `STEP_FINISHED` | none | One model step. |
| `TEXT_MESSAGE_START` / `_CONTENT` / `_END` | `delta` | Stream an assistant message. |
| `TOOL_CALL_ARGS` / `_START` / `_END` / `_RESULT` | `tool_call_id`, `name`, `delta`, `content`, `is_error` | A tool call and its result. |
| `STATE_SNAPSHOT` | `plan` | Replace your view of the agent's plan. |
| `CUSTOM` | `name`, … | `approval.requested`, `approval.resolved`, `artifact.exported`, `control.applied`, `context.compacted`, `sandbox.output`, `workspace.not_saved`. |
| `RUN_FINISHED` | `final`, `artifacts`, `unexported`, `new_messages` | The run ended. |
| `RUN_ERROR` | `message` | The run failed. |

Events are kept for 8 days. An `afterSeq` older than that answers
`out_of_range` with `events_expired`.

### Sending a message

**The request shape (every app, HIS-9).** A `SendMessage` carries messages or
a `continuation`, never both and never neither. A continuation carries no
`inputFiles`, but it may carry an `outputGrant` (a grant sent with the first
message has often expired by the time a held run resumes). The token does not
say whether a request is a continuation, so the runtime enforces these rules
itself; a request that breaks them is `invalid_argument`.

| App | `messages` in the request | The token's `messages` digest covers |
|---|---|---|
| With `context` | Exactly one new user message | That one message |
| Without `context` | The full history, oldest first, ending with a user message | The full history |
| Continuation (any app) | None | The empty list: `{"messages":[],"v":1}` |

**The `messages` digest (§2.4).** `"sha256:"` + lowercase hex of SHA-256 over
the JCS form (§9.1) of `{"v":1,"messages":[…]}`, in request order. Each
message is a JSON object with **all six members**, snake_case names and
defaults written out:

```
{"id": string, "role": string, "content": string,
 "tool_calls": [{"id": string, "name": string, "arguments_json": string}],
 "tool_call_id": string, "label": string}
```

An unset string is `""`, no tool calls is `[]`, and `arguments_json` stays a
string. This is **not protojson**: camelCase names or omitted defaults give a
different digest, which is refused. Check your encoder against
`conformance/messages-vectors.json` (including `single-new-message` and
`empty-continuation`); `reference/check_messages.py` reproduces the vectors.
The token holds only the digest, so the 2 KiB cap holds whatever the history
length.

**`inputs` and `outputs`.** Each is either absent or a full `sha256:` digest;
the runtime recomputes it and refuses (`unauthenticated`) a mismatch, a claim
without its request field, or a field without its claim.

- `inputs` is the input manifest digest (§11.1) over `inputFiles`. Each input
  file has a `sha256` and a label (`level`, `compartments`).
- `outputs` is `"sha256:"` + hex(SHA-256(JCS(`{"v":1,"url":…,"fields":[{"name":…,"value":…},…],"max_bytes":…,"expires_unix":…,"recipient":…}`)))
  over the request's `outputGrant`: every member present, `fields` in request
  order, `expires` in whole seconds, an empty `recipient` as `""` (vector
  `output_grant_vectors` in `conformance/messages-vectors.json`). The `grant`
  claim is unrelated: it names an agent's standing grant.

**The output grant (HIS-10).** It is only for apps **without** `files`; an app
with `files` gets upload grants from `GetOutputGrant`, and an `outputGrant` in
its `SendMessage` is refused (`invalid_argument`), never ignored. The grant is
an S3 presigned `POST`: `url`, `fields` (an ordered list, with a `key` field
containing `${filename}`), `maxBytes` (> 0, at most 5 GiB), `expires` (whole
seconds, in the future) and `recipient` (an `age` X25519 key; empty only for a
tenant that opted out of output encryption).

**URL safety, inputs and outputs alike.** The runtime fetches input links and
posts exports under one destination policy:

- the host must be on the operator's allowlist: `INPUT_URL_HOSTS` for input
  links, `OUTPUT_URL_HOSTS` for output grants (exact host, optionally with a
  port; an empty list refuses everything);
- `https` only, no userinfo; plain `http` only on a development deployment
  (`INPUT_ALLOW_PRIVATE` / `OUTPUT_ALLOW_PRIVATE`);
- every address the host resolves to is checked after DNS, and the
  connection goes to the checked address: loopback, link-local (including the
  `169.254.169.254` metadata address and `fe80::/10`), unspecified,
  `0.0.0.0/8` and multicast addresses, and their IPv4-mapped forms, are
  refused. Private RFC 1918 and ULA addresses are reachable only because the
  host is allowlisted (on-premises object storage);
- **no redirects**: a 3xx answer is a failed fetch or upload, never followed.

### Models

`laenenai.agentruntime.threads.v1.ThreadService/ListModels` returns the
deployment's model catalog: up to 64 `models`, each with `name`, `class`
(`MODEL_CLASS_LOCAL` or `MODEL_CLASS_PUBLIC`), `contextWindow` (tokens; 0 when
unknown) and `available`, plus `defaultModel` and `catalogStale`.

- **Client certificate only.** Call it with your pinned client certificate and
  no signed object. It carries no tenant data, so neither your capabilities
  nor a thread's `model_policy` narrows the list.
- **Freshness.** The runtime refreshes the catalog from LiteLLM every 60 s. If
  it is missing or older than 5 minutes, the answer is the last known catalog
  with every model `available: false` and `catalogStale: true`. If the store
  cannot be read at all, the call answers `unavailable`.
- Use it to fill a thread's `model_policy`. The run's model comes from the
  signed settings, never from `SendMessage`.

### Approvals and holds

![In-run approval for every app, next to a held approval for apps with signals and landing](/docs/img/approvals.svg)

A tool that needs a person's consent pauses the run. Your app decides who may
approve, at the moment of the decision; the runtime only checks your
signature. *(R3: the signed path; the role-based path is removed.)*

**In-run (every app).**

1. The run emits `CUSTOM approval.requested` with the approval id, the
   qualified tool name, the arguments, `action_hash` and, for a destructive
   tool, a confirmation phrase. `GetRunStatus` answers `awaiting_approval`.
2. Recompute `action_hash` = `"sha256:" + hex(sha256(JCS({"v":1,"tool":…,
   "arguments":…})))` (§9.1; vectors in `fixtures/jcs-vectors.json`). If it
   does not match, do not show the card.
3. Sign an `app-approval+jwt` (`decision` `approve` or `reject`, plus the
   typed `confirmation` for a destructive tool). Call `Approve` with `runId`,
   `approvalId`, `approved` and `appApproval` within the thread's
   `approval_wait_seconds`.
4. If no answer arrives in time, the action is **refused**, never run. With
   `approval_wait_seconds: 0`, such a tool is refused at once, and its result
   is `approval_unavailable`.

A re-signed copy of the same decision (new `jti`) answers the original success,
and the action runs once. A different decision, or an approval that is no
longer pending, answers `failed_precondition approval_not_pending`. A run may
ask for at most `max_approvals_per_run` approvals.

**Held (only with `signals` and `landing`)** *(R3; the landing itself is R4)*.

| Step | What happens |
|---|---|
| Request | `approval_requested` is pushed to `ReportRunSignal`, with the run's current label and `expires_at`. |
| Wait passes | The run ends `awaiting_approval`. Its state (conversation, the pending action with its exact arguments, the label) is sealed under the run key until `held_until` = landing time + `approval_hold_seconds` (≤ 604,800 s, 7 days). The signal is `approval_resolved{held}`, and `LandRun` has outcome `AWAITING_APPROVAL` and `pending`. |
| Continue | `SendMessage` with a fresh message token whose `messages` digest is over the empty list, **no** messages and no `inputFiles`, and `continuation: {prevRunId, appApproval}`; optionally a fresh `outputGrant` (with its `outputs` claim). |
| Checks | Held state gone or past `held_until`, cancelled, or already continued: `continuation_expired`. Another `action_hash`: `approval_mismatch`. Label no longer under the ceiling: `label_above_ceiling`. Tool no longer allowed: `tool_not_allowed`. |
| Resume | Once only. `approve` runs the held action exactly as hashed, then the model carries on; `reject` tells the model. `max_approvals_per_run` counts across the whole chain. |

Set `approval_hold_seconds` at least as long as you keep the approval card
open.

### Controls

Controls are signed `app-control+jwt` commands, sent to
`ControlService/ApplyAppControl`; shredding goes to `ShredThread` and
`ShredRun`. Each command answers `applied` or `stale`. Your stops are separate
from the operator's (`artctl`): the most restrictive wins, and a `resume` from
one side never lifts the other side's stop.

| `action` | `target` | Effect | Phase |
|---|---|---|---|
| `stop` / `resume` | `thread`, `run`, `space` by `id`; `skill` by `name` (+ `hash`); `tool` by `name`; `tenant` | Applies from the next step of every affected run. `reason` is required for `stop` (≤ 200 chars) and is shown to the person. `duration_seconds` runs from 0 (until resumed) to 30 days, counted from `decided`. A `resume` lifts exactly the target it names. | R3 |
| `cancel_run` | `{kind: thread, id, mjti}` | Stops the run at the next step and cancels a pending approval. The run ends `cancelled` and never lands. Before start, the run never starts; on a held run, the hold is cancelled. | R3 |
| `end_thread` | `thread` | Cancels running and held runs and leaves a permanent tombstone. `CreateThread`, `UpdateThreadSettings` and `SendMessage` then answer `thread_ended`. The thread is never revived; this does not shred. | R3 |
| `shred` | `thread` or `run` | Destroys the thread or run key, so nothing the runtime held stays readable. Irreversible. | R5 |
| `erase_subject` | `person` | Revokes and deletes a person's tool credentials and destroys their key. | R7 |
| `disconnect` | `person` + `connection_id` | Deletes one connection's credential and revokes it at the provider. | R7 |
| `offboard_tenant` | `tenant` | Destroys the tenant key, so every thread, run and person key of the tenant becomes unreadable. | R7 |

**Ordering.** `seq` strictly increases per `(tenant, target)`. The runtime
applies a command only when its `seq` is greater than the last one applied to
that exact target; any other command is `stale`, including the same `seq` with
a new `jti`. Re-sign with the same `seq` and `decided` (new `jti`, `iat`,
`exp`) until the command is acknowledged. So a late, old stop can never undo a
newer resume. A `skill` or `tool` target with a `space` applies only to
threads in that space.

### Run signals (W-1)

For apps with `signals` only *(R3)*. The runtime **pushes** state changes to
`app.agents.v1.RunSignals/ReportRunSignal` with a `runtime-call+jwt` (your
`signals` audience, `act = runtime`, scope `run.signal`), so you never need to
keep a stream open or poll. An app without `signals` gets no signals, even if
its endpoint is reachable.

| Signal | Body |
|---|---|
| `approval_requested` | Approval id, qualified tool, arguments, `action_hash` (over exactly that tool and those arguments), the run's label, confirmation phrase, `expires_at` |
| `approval_resolved` | Approval id; outcome `decided`, `held`, `cancelled` or `expired` |
| `run_stopped` | The outcome and one reason: `stopped_by_app`, `thread_ended`, `stopped_by_operator`, `limit_steps`, `limit_time`, `policy`, `controls_unavailable`, `decision_delivery_failed`, `failed` |

- **Ordering.** Each request carries `signal_id`, the run id, `mjti` and
  `seq`. `seq` strictly increases per run (with gaps) and follows the order of
  state changes. At most one signal per run is in flight, and a pending
  approval is always resolved before `run_stopped`.
- **At least once.** `signal_id` = `"sg_"` + the first 32 hex characters of
  `sha256(run_id ‖ 0x00 ‖ transition)`, stable across retries. Check
  `signal_id` **before** `seq`: a known one answers `DUPLICATE`, a `seq` not
  above the last applied answers `STALE`, and anything else `ACCEPTED`. Keep
  `signal_id`s for the delivery window. Key signals by the call token's
  `mjti`, because a signal may arrive before your `SendMessage` returns.
- **Retries** back off from 1 s to 5 minutes until the signal is acknowledged
  or `max(the run's maximum life, held_until) + 24 h` has passed. After that,
  the signal is dropped and audited.
- **Suspension.** A change of the capability's `endpoint` or `audience`
  pauses delivery: nothing is dropped and no approval changes state. Only a
  removal drops pending signals and expires held approvals.
- **Safety net.** Keep a per-run deadline at the run's maximum end plus a
  margin. If it passes with no landing, call `GetRunStatus` once.

Without `signals`, `GetRunStatus` is how you reconcile: poll each run you
started, at most once per 10 s, until it is `ended`.

### Conformance

- `docs/contracts/app-runtime-v1/conformance/tests.yaml` lists every assertion
  with an id, the contract section, the `side` that runs it (`app`, `runtime`
  or `both`) and the phase. An app implements the `app` and `both` entries for
  the capabilities it declares.
- `internal/appfake` is a reference fake app in Go. It signs settings,
  message, approval and control objects with an ES256 key, publishes its
  JWKS, verifies the runtime's call tokens and serves `GetThreadSettings`.
- `internal/apigw/two_apps_integration_test.go` runs two apps on one
  deployment with the same raw tenant id, one with no capabilities and one
  with all nine.

## Errors

Errors are Connect errors: a non-200 status with `{"code", "message"}` (for
streams, in the end-of-stream envelope). Messages never contain tokens, URLs
or content. Where the contract declares a reason code, the message starts with
it, as in `hold_unavailable: …`.

| Code | Typical reason | What to do |
|---|---|---|
| `unauthenticated` | A signed object was refused (signature, `typ`, `aud`, lifetime, replayed `jti`, unknown member such as `history`), a `messages`, `inputs` or `outputs` digest does not match the request (or a claim and its request field are not both present or both absent), or the client certificate is missing or wrong. One generic message. | Fix the signer and mint a fresh object. |
| `permission_denied` | A refused route, such as a legacy token that names an app thread. | Use the signed path. |
| `invalid_argument` | A field failed validation: messages, ids, an input file, an output grant (including a URL off the allowlist or to a refused address); a request with neither messages nor a continuation, or a continuation with messages or input files; an output grant from an app with `files`; with `context`, more than the one new message. | Fix the request. |
| `not_found` | The run or thread is unknown or belongs to another issuer or tenant; both answer the same. | Check the ids and the token's tenant. |
| `already_exists` | `CreateThread` for a thread that already exists. | Use `UpdateThreadSettings`. |
| `failed_precondition` | `hold_unavailable`, `label_above_ceiling`, `thread_ended`, `approval_not_pending`, `continuation_expired`, `approval_mismatch`, `tool_not_allowed`; a run already active in the thread; a settings version not newer than the stored one; without `context`, a message naming a `settings_version` you have not pushed. | Act on the reason code. |
| `out_of_range` | `events_expired`: `afterSeq` is older than the 8-day retention. | Reconcile with `GetRunStatus`. |
| `resource_exhausted` | A quota or size limit. | Back off or send less. |
| `unavailable` | The issuer registry, replay store, controls store, model catalog store or another dependency cannot be reached; the runtime fails closed. | Retry with backoff and a **new** object. |
| `unimplemented` | A call or action from a later phase. | See the phase markers. |
| `internal` | A gateway fault. | Report it. |

Tool-level refusals, such as `approval_unavailable` or a stopped tool, arrive
as the tool call's result in the run, not as an RPC error.

## Legacy (removed in R3)

The operations tagged **Legacy (removed in R3)** use the old run token
(`APP_ISSUER`, `APP_JWKS_URL`, the role-based `Approve`, the unsigned
`CancelRun`, `EndThread` and `GetArtifact`, and the v1 `ListModels` with its
flat name list). They are removed in R3; use signed approvals, `cancel_run`,
`end_thread`, output grants and `threads.v1.ThreadService/ListModels`
instead. Do not build new integrations on them.

`laenenai.agentruntime.v1.ThreadService/SendMessage` is not an app path
either: apps start runs with `laenenai.agentruntime.threads.v1.ThreadService/SendMessage`,
and R3 Task 12 refuses the v1 call for apps.
