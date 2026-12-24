# NATS permissions by identity

This is the production permission source alongside `deploy/dev/nats/nats.conf`.
Production has **no generator or template**: operators issue one JWT credential
per identity with these sets. Do not copy an example with `$JS.API.>` or `>`.
Development passwords exercise the same model through `testenv.NATSDevConfig`.

API forms below are literal except values in angle brackets. Star wildcards in
NATS match whole tokens, never a prefix inside a token.

- `CU(S)`: `$JS.API.STREAM.UPDATE.<S>` and `STREAM.CREATE.<S>`.
- `GETKV(B)`: `STREAM.INFO.KV_<B>` and
  `DIRECT.GET.KV_<B>.$KV.<B>.>`. `threadends` instead needs
  `STREAM.INFO.KV_threadends` and `STREAM.MSG.GET.KV_threadends`.
- `WATCHKV(B)`: filtered `CONSUMER.CREATE.KV_<B>.<name>[.$KV.<B>.>]`,
  `CONSUMER.DELETE.KV_<B>.<name>`, FC replies, and subscription `$KV.<B>.>`.
  These legacy ordered push consumers use ACK-none, not `$JS.ACK`.
- `OBJ(B)`: `STREAM.INFO.OBJ_<B>`, direct metadata gets, filtered object chunk
  purges, consumer create/delete/info and FC replies as applicable; publish
  `$O.<B>.C.<nuid>` and `$O.<B>.M.<base64-name>`. Reads require the
  corresponding chunk/meta delivery subjects. Object writes can also use
  `CU(OBJ_<B>)`. A purge body names one chunk subject, but server permissions
  cannot constrain that body.
- Every identity subscribes only to `_INBOX.<identity>.>` for API replies plus
  the application subscriptions listed below. Inbox *publish* is not needed.

## Accounts

`KEYS` contains authority, key material, replay guards and decision/idempotency
records. `CORE` contains work data. The existing `SKILLS` account remains the
separate work-data boundary for shared skill bundles. There are no account
exports or imports. Nodes and the bridge have no KEYS identity. Besides the
three identities named in the task, `artctl-keys` and `toolgw-keys` are required
to preserve their existing issuer-writer and controls-reader operations.

| NATS stream / bucket | Owner and users | Placement | Why |
|---|---|---|---|
| `RUN_EVENTS` | `natsx`; runtime/apigw writers, apigw reader | CORE | Run event work data. |
| `AUDIT_EVENTS` | `natsx`; runtime/apigw writers | CORE | Audit work data, not an authorization or replay decision. |
| `SANDBOX_SESSIONS` | `natsx`; runtime writer, nodes consume | CORE | Sandbox work queue. |
| `SANDBOX_RESULTS` | `natsx`; node writers, runtime/bridge readers | CORE | Sandbox result work data. |
| `controls` (`KV_controls`) | `appcontrols`/`controls`; apigw writes, runtime/toolgw/gatewayctl read | KEYS | Authoritative kill switches. |
| `app_cancels` (`KV_app_cancels`) | `appcontrols`; runtime writes, apigw/toolgw/gatewayctl read | KEYS | Authoritative cancel decisions. |
| `threadends` (`KV_threadends`) | `appcontrols`; runtime/apigw | KEYS | Permanent end-thread replay guard. |
| `issuers` (`KV_issuers`) | `appauth`; artctl writes, runtime/apigw/toolgw read | KEYS | Issuer signing/JWKS registry. |
| `sandbox_nodes` (`KV_sandbox_nodes`) | `natsx`/node daemon; runtime owns, nodes heartbeat | CORE | Ephemeral node presence work data. |
| `tool_providers` (`KV_tool_providers`) | `toolgw`; artctl writes, toolgw reads | CORE | Provider work configuration; no key, signature or replay decision is stored. |
| `model_catalog` (`KV_model_catalog`) | `modelcatalog`; runtime writes, apigw reads | CORE | Deployment catalog work data. |
| `watch-leases` (`KV_watch-leases`) | `apigw`; apigw only | CORE | Short-lived stream ownership lease; it cannot authorize or replay a decision. |
| `runs`, `runs_live` (`KV_runs`, `KV_runs_live`) | `runrecord`; runtime/apigw | KEYS | Run/control authority plus the `appmjti` idempotency index and derived live decisions. |
| `approvals`, `approvals_live` (`KV_approvals`, `KV_approvals_live`) | `approvalstate`; runtime/apigw | KEYS | Authoritative approval records/decisions and derived live decisions. |
| `cmdjournal` (`KV_cmdjournal`) | `cmdjournal`; runtime/apigw | KEYS | Sealed applied-command journal used for restore replay. |
| `token_jti` (`KV_token_jti`) | `authn`; apigw | KEYS | App-token replay cache. |
| `caller_jti` (`KV_caller_jti`) | `callerauth`; runtime | KEYS | Signed-caller replay cache. |
| `ops_leases` (`KV_ops_leases`) | `opsgauges`; runtime | KEYS | CAS singleton ownership for repair decisions; conservatively treated as authority. |
| `signal_backlog` (`KV_signal_backlog`) | `runsignals`; runtime | CORE | Telemetry/backlog work index; no signal body or authorization decision. |
| `threadkeys-*` (`KV_threadkeys-*`) | `runkeys`; runtime/apigw | KEYS | Wrapped thread/run key material. |
| `heldclaim-*` (`KV_heldclaim-*`) | `heldstate`; runtime/apigw | KEYS | Exactly-once continuation claim/replay guard. |
| `held-*` (`OBJ_held-*`) | `heldstate`; runtime/apigw | KEYS | Sealed held state carrying continuation authority and wrapped run keys. |
| `ws-*` (`OBJ_ws-*`) | `natsx`; runtime/apigw, nodes chunk-only | CORE | Sealed uploads, archives, tool output and exports are work data. |
| `skills-*` (`OBJ_skills-*`) | `natsx` skill store; runtime-skills | SKILLS | Sealed skill work data, behind its pre-existing dedicated account. |
| `walk`, `slow`, `future`, `FUTURE_X`, `KV_future` | Test fixtures only; test-local administrators | Ephemeral test account | Negative/default-deny and walker fixtures, never deployment resources. |

Thread settings (including sensitivity policy) are Restate virtual-object state,
not a NATS stream/KV/object bucket, so there is no NATS inventory row to move.
Signing private keys and the dev issuer's JWKS files likewise are not stored in
NATS; the issuer registry above is the NATS-resident signing material.

## Inventory

| Identity | Core publish / subscribe beyond its inbox | JetStream API actually used | Positive dev-config coverage |
|---|---|---|---|
| `runtime` | PUB `run.*.events`, `audit.*.run`, `audit.*.signal`, `sandbox.sessions.create`, `sandbox.node.*.*.cmd`; writes model_catalog, runs/runs_live, approvals/approvals_live, app_cancels, threadends, signal_backlog, caller_jti, ops_leases, tenant threadkeys/heldclaim and ws/held objects. SUB `$KV.>` and ws/held object deliveries for its watchers/readers. | `INFO`, `STREAM.NAMES`; CU/INFO/PURGE on its four streams, startup KV set (`sandbox_nodes`, `app_cancels`, `threadends`, `tool_providers`, `model_catalog`, `watch-leases`), runs/live, approvals/live, signal_backlog, caller_jti, ops_leases and tenant threadkeys/heldclaim/ws/held; INFO and create-only controls/issuers; `GETKV` for owned/read-only buckets; `MSG.GET.KV_threadends`; direct gets on KV/objects; creates only `SANDBOX_SESSIONS.sandboxd` durable; ordered pull repair on runs/approvals; read-only sandbox-result observation by the dev integration observer; watches and object consumers/deletes/FC. | `TestRuntimeAppControlPermissions`, `TestRuntimeCannotManageControlsOrIssuers`, `TestNodeCanDoItsWork`, `TestCreateAssignsAndStagesFiles` |
| `runtime-skills` | PUB/SUB only `skills-<tenant>` object chunks/metadata and its inbox. The separate `SKILLS` account prevents all CORE access. | `INFO`, `STREAM.NAMES` (dev account checks); CU/INFO/PURGE `OBJ_skills-<tenant>`; direct metadata gets; object consumer create/delete and FC; `STREAM.INFO.RUN_EVENTS` as the production wrong-account probe. | `TestSkillStoreAccountDevConfig` |
| `apigw` | PUB run events, `audit._global.control`, `audit.*.control`, `audit.*.input`; writes controls, token_jti, cmdjournal, watch-leases, `runs.appmjti.*` and ws objects; SUB issuers, controls, app_cancels, cmdjournal, watch-leases and ws/held object deliveries. | RUN_EVENTS INFO/MSG.GET plus ordered-consumer create/MSG.NEXT/delete; `GETKV` issuers/controls/app_cancels/threadends/model_catalog/watch-leases/token_jti/cmdjournal/runs/approvals and tenant threadkeys/heldclaim; CU for token_jti, cmdjournal, runs/live, approvals/live, tenant threadkeys/heldclaim/ws/held; watches listed in Core and object consumers/deletes/FC; filtered ws object purges. | `TestReplayCacheUnderApigwDevPermissions`, `TestRuntimeAppControlPermissions`, `TestBridgeAndGatewayPublishOnlyListed` |
| `artctl` | PUB/SUB issuers and tool_providers only. Other artctl commands use HTTP/OpenBao, not NATS. | `INFO`, issuer CU/INFO, provider INFO, `GETKV` and `WATCHKV` on those two buckets. It cannot create/update/purge the provider stream. | `TestArtctlCanMaintainRegistries`, `TestToolgwNATSPermissions` |
| `toolgw` | SUB issuers, controls, app_cancels, tool_providers; no KV writes. | `GETKV` on those four buckets (including the positive direct-read matrix) and `WATCHKV`; no stream lifecycle or pull/ACK APIs. | `TestToolgwNATSPermissions` |
| `bridge` | PUB `run.*.events`; SUB `sandbox.node.*.*.out`. | Exactly `CONSUMER.CREATE.SANDBOX_RESULTS.bridge`, `CONSUMER.MSG.NEXT.SANDBOX_RESULTS.bridge` and `$JS.ACK.SANDBOX_RESULTS.bridge.>`. | `TestBridgeCanConsumeAndPublish` |
| `gatewayctl` | SUB controls and app_cancels; no KV writes. | Exactly INFO and `WATCHKV` on controls/app_cancels. | `TestGatewayctlCanWatchControls` |
| `node-<id>` | PUB `sandbox.results.<id>.*`, its `sandbox.node.<id>.*.out`, `$KV.sandbox_nodes.<id>` and ws object chunks/meta; SUB `sandbox.node.<id>.*.cmd` and its inbox. One command ACK may be sent only through `allow_responses: {max: 1, ttl: "1m"}`, after receiving a request; there is no direct runtime-inbox grant. Credentials-file production uses `_INBOX.sandboxd-<id>.>` (the client Name), not `_INBOX.node-<id>.>`. | Work queue `CONSUMER.INFO/MSG.NEXT.SANDBOX_SESSIONS.sandboxd` plus matching ACK; `STREAM.INFO.KV_sandbox_nodes`; `OBJ(ws-<tenant>)` open/direct metadata/message-get fallback, filtered chunk purge, consumer create/info/delete and FC. No stream/consumer administration on named work/control streams. | `TestNodeCanDoItsWork`, `TestNodeCanAnswerRuntimeInboxOnlyAfterRequest`, `TestCreateAssignsAndStagesFiles`, `TestNodeCannotPurgeOrReadControlStreams` |

## Development/test-only identities

`skills-test-admin` exists only in `deploy/dev/nats/nats.conf`, so tests can
simulate an operator deleting a skill bucket over a separate connection. It can
publish `STREAM.DELETE.*` in the SKILLS account and subscribe to its own inbox.
**Do not issue this identity in production.** The production `runtime-skills`
identity has no stream-delete grant; `TestRuntimeSkillsCannotDeleteSkillBucket`
guards that boundary.

## Default-deny coverage and unavoidable residuals

`TestEveryIdentityDeniedOnUnlistedStream` creates `FUTURE_X` and `KV_future`
after startup. Static identities (`artctl`, `toolgw`, `bridge`, `gatewayctl`)
are denied every listed API; `runtime-skills` cannot see CORE. For `runtime`,
`apigw`, and nodes the required tenant wildcards also match unknown streams.
The test enforces every remaining denied API on those identities rather than
hiding that gap. `TestNodeDeniedOnEveryNonObjectStream` remains intact, and the
new derived test adds every statically named startup stream plus a real
workspace/thread-key setup.

The residual is therefore explicit:

- `runtime` is the trusted stream owner, but its CU/INFO/PURGE, direct-get and
  consumer wildcards can address a future stream. Its `$KV.>` fallback can
  write an unknown bucket.
- `apigw` tenant KV/object access requires CU/INFO/PURGE, direct-get and push
  consumer wildcards. Nodes require INFO/PURGE/MSG.GET, direct-get and push
  consumer wildcards. These APIs are not limited to `OBJ_ws-*` in practice.
- A node can consequently use JetStream APIs on `KV_threadkeys-<tenant>`, held
  or future streams, although direct Core `$KV.threadkeys-...` publish and
  subscribe are denied. All statically named non-object streams are denied as
  belt-and-braces over the required object wildcard grants. Separately, apigw
  is denied CREATE/UPDATE/PURGE on every statically named startup stream; its
  lifecycle grants remain only on owned dynamic/initialized resources.
- Prefix permissions such as `STREAM.INFO.OBJ_ws-*`,
  `STREAM.INFO.KV_threadkeys-*`, and `$O.ws-*.>` **do not work**. A subject
  filter in an object purge request cannot be restricted by NATS permissions;
  a compromised identity allowed that API can request an unfiltered purge.

Cost of accepting this residual: a compromised node or gateway can erase
availability of thread keys and other runtime state and can read or destroy
future/non-workspace streams. Workspace per-thread sealing protects plaintext
confidentiality, not availability and not the authorization boundary.

Proper fixes, in preference order: (1) per-tenant or workspace-only accounts
with exact resource names; (2) short-lived per-session node JWTs enumerating
only assigned `OBJ_ws-<tenant>` streams and matching inbox identity; (3) the
runtime performing object purges on a node's behalf, removing node purge
permission. Reissuing exact tenant-scoped gateway/runtime JWTs when tenants are
added closes the same prefix gap without changing protocol subjects. None of
these contract changes was made in this task.

## Rollout

Before deployment, issue JWTs from the inventory above, include bounded
response permission for each node, and verify the actual inbox prefix. There is
no in-repository production generator to test against the dev file. Apply new
credentials together with this config change; drain in-flight work if current
credentials still have broad permissions. Do not grant new streams to an
identity until its inventory row and a positive operation test are updated.
