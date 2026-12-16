The runtime's public API: start a run for one user turn, watch its events,
answer its approvals, fetch what it exported. Every call needs a run token your
app signs. This guide is the `info.description` of the OpenAPI document; the
operations below it are generated from `proto/laenenai/agentruntime/v1/runtime.proto`.

## Calling the API

The gateway (`cmd/apigw`) listens on `LISTEN` (default `:8088`; the dev stack
uses `http://127.0.0.1:8088`). It speaks the Connect protocol, so every
operation is a plain HTTP `POST` to `/<package>.<Service>/<Method>`:

```bash
curl -s -X POST http://127.0.0.1:8088/laenenai.agentruntime.v1.ThreadService/ListModels \
  -H 'Content-Type: application/json' \
  -H 'Connect-Protocol-Version: 1' \
  -H "Authorization: Bearer $TOKEN" \
  -d '{}'
```

- **Unary calls** (SendMessage, ListModels, EndThread, CancelRun, Approve, and
  the ControlService calls): `Content-Type: application/json`, the request
  message as the body, the response message as the body.
- **Server-streaming calls** (WatchRun, GetArtifact): `Content-Type:
  application/connect+json`. Request and response bodies are *enveloped*: each
  message is a 5-byte prefix (one flags byte, then the JSON length as a
  big-endian uint32) followed by the JSON. The stream ends with an envelope
  whose flags byte is `0x02`; its JSON is `{}` on success or
  `{"error": {"code": "...", "message": "..."}}`. Any Connect client library
  does this framing for you.
- JSON follows the protobuf JSON mapping: field names are lowerCamelCase
  (`threadId`; the proto names such as `thread_id` are accepted too), 64-bit
  integers (`seq`, `maxBytes`, `totalSize`) are strings, `bytes` fields are
  base64, timestamps are RFC 3339 strings.
- The interactive reference on this page sends requests straight to this
  gateway; paste a run token into its Bearer authentication.

## Run tokens

Every call carries `Authorization: Bearer <run token>`. The run token is the
only thing that says who the caller is: tenant, user, space, thread and roles
never come from the request body or another header. Your app authenticates its
user and signs a JWT; the gateway verifies it against your app's key set.

- **Issuer and keys.** The gateway is configured with `APP_ISSUER` (the `iss`
  every token must carry) and `APP_JWKS_URL` (your published JWKS, `https`
  outside development). The token header must name a `kid` from that set.
  Allowed algorithms: `EdDSA`, `ES256`, `RS256`; `none` and HMAC are refused.
- **Audience.** `aud` must be `agent-runtime` (a string or an array containing
  it).
- **Lifetime.** `exp` and `iat` are required, `nbf` is optional; all are
  checked with 30 seconds of clock skew, and `exp - iat` may not exceed
  **15 minutes**.
- **One use.** `jti` is recorded when a token is accepted and every later use
  of the same token is refused, also at another gateway replica. Mint a fresh
  token for **every call**: SendMessage, then WatchRun, then Approve each need
  their own.
- **Claims.**

  | Claim | Meaning |
  |---|---|
  | `sub` | The user. A run remembers it; that user may answer the run's approvals. |
  | `tenant` | The tenant. Every run, thread, artifact and event is scoped to it. |
  | `space` | The user's space within the tenant; scopes the `approver` role. |
  | `thread` | The conversation this token is for. SendMessage runs in this thread. |
  | `jti` | Unique token ID, accepted once. |
  | `roles` | Optional. `approver` answers other users' approvals in the same space; `admin` (own tenant) and `platform_admin` (global) may use ControlService. |
  | `skills` | Optional. The skills the run may load: `{"name", "hash", "url"}` per skill, where `url` is a signed download link and `hash` the approved bundle's hash. |
  | `label` | Optional. The caller's data-classification level, passed to the run with the other claims. |

  `sub`, `tenant`, `space`, `thread` and `jti` must each be 1 to 64 characters
  of `A-Z a-z 0-9 _ -`.
- **Refusals.** A missing, malformed, expired, replayed or otherwise invalid
  token is `unauthenticated` with one generic message; the gateway does not say
  which check failed. When the key set or the replay store cannot be reached
  the answer is `unavailable`, and the call may be retried with a new token.

## Sending a message

`ThreadService/SendMessage` starts a run for one user turn and returns its
`runId`. The runtime keeps **no transcript**: your app holds the conversation
and sends all of it every time.

```json
{
  "threadId": "th-42",
  "messages": [
    {"id": "m1", "role": "user", "content": "Summarise the attached report."},
    {"id": "m2", "role": "assistant", "content": "Which section?"},
    {"id": "m3", "role": "user", "content": "All of it.", "label": "internal"}
  ],
  "model": "",
  "sandboxIdleTimeoutSec": 0
}
```

- `threadId` may be empty; if set it must equal the token's `thread` claim, or
  the call is `permission_denied`. One run at a time per thread: a second
  message while a run is active is `failed_precondition` ("run in progress").
- `messages` is the whole conversation, oldest first: 1 to 500 messages, at
  most 2 MiB of content and tool arguments together. Roles are `user`,
  `assistant` and `tool`; `system` is refused because the runtime owns the
  system prompt. The last message must be a non-empty `user` message. A `tool`
  message must answer (`toolCallId`) a tool call of an earlier `assistant`
  message, at most once, and every tool call's `argumentsJson` must be valid
  JSON.
- `label` per message is its classification (`public`, `internal`,
  `confidential`, `restricted`). The run starts at the highest label in the
  history; an unlabelled message counts at the tenant's default.
- `model` empty means the default; otherwise it must be one of
  `ThreadService/ListModels`' `models`, or the call is `invalid_argument`.
- `sandboxIdleTimeoutSec` sets how long the thread's sandbox may stay idle for
  this and later messages; 0 means the platform default, and the server clamps
  every value.
- **Next turn.** `RUN_FINISHED` carries `new_messages`: the assistant and tool
  messages the run produced, with ids and the run's label. Append them to your
  history (a `toolCalls[].arguments` there becomes `toolCalls[].argumentsJson`
  in the request) and send the next user message after them.
- `devFiles` (inline file bytes) is a development convenience; production
  input files come as `inputFiles`.

## Input files

`inputFiles` hands the run files from your own storage as presigned `GET`
URLs. The gateway downloads them while handling SendMessage, before the run
starts, and stages them into the thread's workspace under `name`.

```json
"inputFiles": [
  {"name": "report.pdf", "url": "https://s3.example/app/report.pdf?X-Amz-...", "sha256": "9f86d0..."}
]
```

- `name` is one plain file name, unique across `inputFiles` and `devFiles`.
- `url` must be `https` (plain `http` only when the operator allows private
  addresses, in development), on a host in the operator's `INPUT_URL_HOSTS`
  (an empty list refuses every input), with no user info. Redirects are not
  followed; private, loopback and link-local addresses are refused.
- `sha256` is optional; when set the content must match it (checked after
  decryption).
- A file may be age-encrypted to the runtime's input recipient; it is
  decrypted while it is fetched.
- Limits (operator settings, defaults): `INPUT_MAX_FILES` 20 files,
  `INPUT_MAX_BYTES` 100 MiB per file, `INPUT_MAX_TOTAL_BYTES` 500 MiB per
  request, `INPUT_FETCH_TIMEOUT` 2 minutes per file.
- Every URL is a bearer credential: the runtime never logs it, puts it in an
  event or shows it to the model. Errors name the file, never the URL.
- All files are validated before any is fetched; a failure part-way removes
  what this request already stored, and no run starts.

| Case | Code | Message |
|---|---|---|
| Bad name, host not allowed, malformed URL | `InvalidArgument` | `input "a.pdf": host not allowed` |
| S3 answers 403 / 404 / 400 | `FailedPrecondition` | `input "a.pdf": the link was refused or has expired` |
| Too large | `ResourceExhausted` | `input "a.pdf": larger than 100 MiB` |
| Hash mismatch | `InvalidArgument` | `input "a.pdf": content does not match sha256` |
| Timeout, 5xx, network | `Unavailable` | `input "a.pdf": could not be downloaded` |
| Encrypted to us but undecryptable | `InvalidArgument` | `input "a.pdf": cannot be decrypted` |

A gateway with no input policy configured answers any `inputFiles` with
`FailedPrecondition` ("input files are not configured").

## Output grant

`outputGrant` is an S3 presigned `POST` policy for your bucket. When it is
present, every file the run exports is uploaded there while the run is still
live, and announced with an `artifact.exported` event.

```json
"outputGrant": {
  "url": "https://s3.example/app-artifacts",
  "fields": {"key": "runs/th-42/${filename}", "policy": "...", "x-amz-signature": "..."},
  "maxBytes": "104857600",
  "expires": "2026-12-16T18:00:00Z",
  "recipient": "age1..."
}
```

- `url`: absolute `http`/`https`, no user info, host in the operator's
  `OUTPUT_URL_HOSTS`.
- `fields` are the signed form fields; `fields["key"]` must contain the literal
  `${filename}`, which the runtime replaces with each export's base name.
- `maxBytes` must be positive; `expires` must be in the future. The policy
  must outlive the run: the agent decides when to export.
- `recipient` is your age X25519 public key. Every export is encrypted to it
  while it is uploaded, so your bucket only ever holds ciphertext. An empty
  recipient is refused unless the operator exempted the tenant from output
  encryption.
- The grant is a bearer credential: it is never logged, evented or shown to
  the model.
- An invalid grant is `invalid_argument` and no run starts.

Without a grant, exports stay in the runtime's temporary storage only; fetch
them with GetArtifact.

## Watching a run

`RunService/WatchRun` (server-streaming) sends the run's events from
`afterSeq` (0 = from the start), then follows them live, and ends after the
terminal event (`RUN_FINISHED` or `RUN_ERROR`). To resume after a dropped
connection, call it again (with a new token) with the last `seq` you
processed. A run of another tenant is `not_found`, the same as a run that does
not exist.

Each `RunEvent` carries `seq`, `type`, `stepId`, `attempt`, `ts` and
`payloadJson`, the AG-UI payload as a JSON string. A step that is retried
after a crash publishes again under a new `attempt`: when you see a new
`attempt` for a `stepId`, discard the partial output of the earlier one.

| `type` | Payload | Render |
|---|---|---|
| `RUN_STARTED` | `{"label", "user", "space"}` | Run begins at this classification label. |
| `STEP_STARTED` / `STEP_FINISHED` | none | One model step. |
| `TEXT_MESSAGE_START` / `TEXT_MESSAGE_END` | none | Open / close an assistant message bubble. |
| `TEXT_MESSAGE_CONTENT` | `{"delta"}` | Append `delta` to the open message. |
| `TOOL_CALL_ARGS` | `{"tool_call_id", "delta"}` | Argument fragments while the model writes a call (`tool_call_id` may be empty on early fragments). |
| `TOOL_CALL_START` | `{"tool_call_id", "name"}` | A tool begins running. |
| `TOOL_CALL_END` | `{"tool_call_id"}` | The tool finished. |
| `TOOL_CALL_RESULT` | `{"tool_call_id", "content", "is_error"}` | Show `content` under the call; `is_error` marks a failed call. |
| `STATE_SNAPSHOT` | `{"plan": [{"title", "status"}]}` | The agent's plan; replace your view with the whole list. |
| `CUSTOM` | `{"name", ...}` | Runtime events, by `name` (below). |
| `RUN_FINISHED` | `{"final", "unexported", "artifacts", "new_messages"}` | `final` is the answer; `unexported` lists workspace files changed but not exported; `artifacts` what reached your bucket; `new_messages` go into your history. |
| `RUN_ERROR` | `{"message"}` | The run failed; show `message`. |

`CUSTOM` events, by `payload.name`:

| `name` | Payload | Meaning |
|---|---|---|
| `approval.requested` | `approval_id`, `tool`, `level`, `phrase`, `arguments`, `args`, `args_sha256`, `timeout_sec` | A tool call waits for a person. See *Approvals*. |
| `approval.resolved` | `approval_id`, `approved`, `reason` | The approval was answered or timed out. |
| `approval.mismatch` | `approval_id` | A typed confirmation did not match. |
| `artifact.exported` | `artifacts`: `[{"name", "key", "size", "sha256"}]` | Exports uploaded through the output grant: `key` in your bucket, `size` and `sha256` of the plaintext. |
| `workspace.not_saved` | `reason` | The thread's workspace was too large to archive. |
| `control.applied` | `kind`, `target`, `scope`, `reason` | An operator's switch stopped a tool, skill, model or runs; show `reason`. |
| `context.compacted` | `dropped`, `kept`, `window` | Older messages were left out of a model step to fit its window. |
| `sandbox.output` | `job_id`, `stream`, `data` | Live output of code running in the sandbox. |

Ignore event types and names you do not know; new ones may be added.

## Approvals

Some tools need a person's consent. The run then emits `CUSTOM`
`approval.requested` and waits, at most `timeout_sec` seconds; no answer is a
denial.

- Show `tool` and `arguments` (the model's raw arguments) to the user.
- `level` is `single` (a yes or no) or `double` (a destructive action). For
  `double`, show `phrase` and have the user type it; it is generated by the
  runtime, never by the model.
- Answer with `RunService/Approve`: `runId`, `approvalId`, `approved`, and for a
  `double` approval with `approved: true`, `confirmation` set to the typed
  phrase.
- Who may answer: the run's own user (`sub` of the token that started it), or
  a token with the `approver` role in the run's space.
- A wrong confirmation is `invalid_argument` and the approval stays pending;
  the third wrong confirmation denies it. An approval already answered or timed
  out is `failed_precondition` ("approval is no longer pending").
- The outcome arrives as `approval.resolved`.

`RunService/CancelRun` asks a run to stop; it returns once the request is
delivered and the run then ends with its terminal event.

## Fetching an artifact

`ThreadService/GetArtifact` (server-streaming) streams one exported file:

```json
{"threadId": "th-42", "runId": "", "path": "out/report.pdf"}
```

- `path` is the workspace-relative path that was exported; it must be a clean
  relative path (no `..`, no leading `/`).
- An empty `runId` means the most recent run in the thread that exported
  `path`. A bare file name (`report.pdf`) also finds an export of that name in
  a subdirectory; if several exports share it the call is
  `failed_precondition` and the message lists their paths.
- The first `ArtifactChunk` carries `totalSize` and `name`; every chunk carries
  `data` (base64 in JSON). Files over 100 MiB are `resource_exhausted`.
- A file of another thread or tenant is `not_found`, the same as a missing one.

`ThreadService/EndThread` archives the thread's workspace and destroys its
sandbox.

## Errors

Errors are Connect errors: a non-200 status with a JSON body
`{"code": "...", "message": "..."}` (for streams, in the end-of-stream
envelope). Messages are safe to show and never contain tokens, URLs or file
contents. Act on `code`:

| Code | Meaning here | What to do |
|---|---|---|
| `unauthenticated` | No run token, or it was refused (invalid, expired, replayed, wrong issuer or audience). | Mint a new token. |
| `permission_denied` | The token names another thread; the caller may not answer this approval; a control call without the role. | Fix the token's claims. |
| `invalid_argument` | A field failed validation: messages, model, an ID, a grant, an input file, a confirmation. | Fix the request; the message says which field. |
| `not_found` | Run or artifact unknown, or another tenant's. | Check the IDs. |
| `failed_precondition` | A run is already active in the thread; the approval is no longer pending; an ambiguous artifact name; an input link refused or expired; input files not configured. | Wait, refresh, or pick a path. |
| `resource_exhausted` | An input or dev file over its limit; an artifact over 100 MiB. | Send less. |
| `unavailable` | A dependency (key set, replay store, runtime, event stream, input host) could not be reached. | Retry with a new token and backoff. |
| `internal` | A gateway fault. | Report it. |
