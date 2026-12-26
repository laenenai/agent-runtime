# NATS permissions by identity

This is the production permission source alongside `deploy/dev/nats/nats.conf`.
Production has **no generator or template**: operators issue one JWT credential
per identity with these sets. Do not copy an example with `$JS.API.>` or `>`.
Development passwords exercise the same model through `testenv.NATSDevConfig`.
`runtime`, `apigw`, `artctl` and `toolgw` hold separate CORE and KEYS connections;
`ConnectKeys` reads `KEYS_NATS_CREDS` in production and `KEYS_NATS_USER` /
`KEYS_NATS_PASSWORD` in development (gatewayctl's existing flags default to the
same variables). The dev launcher and compose sidecar supply the matching
placeholders. `gatewayctl` uses its single NATS identity in KEYS. Nodes and the
bridge receive no KEYS credentials.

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
  cannot constrain that body. Every identity that writes through
  `natsx.VerifiedPut` also needs `STREAM.MSG.GET.OBJ_<B>`: an unacknowledged
  meta commit is resolved by a leader read, never a direct get, because a
  lagging replica could make the writer purge a committed object.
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
| `ws-*` (`OBJ_ws-*`) | `natsx`; runtime/apigw writes, nodes read-only | CORE | Finalized sealed uploads, archives, tool output and exports. |
| `stage-*` (`OBJ_stage-*`) | `natsx`; runtime owns, nodes publish chunks only | CORE | Unfinalized sealed chunks; never read by restore and never visible as workspace objects. |
| `skills-*` (`OBJ_skills-*`) | `natsx` skill store; runtime-skills | SKILLS | Sealed skill work data, behind its pre-existing dedicated account. |
| `walk`, `slow`, `future`, `FUTURE_X`, `KV_future` | Test fixtures only; test-local administrators | Ephemeral test account | Negative/default-deny and walker fixtures, never deployment resources. |

Thread settings (including sensitivity policy) are Restate virtual-object state,
not a NATS stream/KV/object bucket, so there is no NATS inventory row to move.
Signing private keys and the dev issuer's JWKS files likewise are not stored in
NATS; the issuer registry above is the NATS-resident signing material.

## Inventory

| Identity | Work and authority actually reachable | Positive dev-config coverage |
|---|---|---|
| `runtime` (CORE) | Four streams, `sandbox_nodes`, `tool_providers`, `model_catalog`, `watch-leases`; run events/audit, sandbox commands/results and `ws-*`/`stage-*` objects. No KEYS streams exist in this account. | `TestNodeCanDoItsWork`, `TestCreateAssignsAndStagesFiles` |
| `runtime-keys` | Owns runtime KEY buckets except create-only `controls`/`issuers`; reads both. Covers runs/live, approvals/live, app cancels, thread ends, caller replay, ops leases, thread keys and held state. | `TestRuntimeAppControlPermissions`, `TestRuntimeCannotManageControlsOrIssuers`, `TestRouteAccountsUsesKeysForEveryAuthorityBucket` |
| `apigw` (CORE) | Run events, audit control/input, watch leases and sealed `ws-*` work objects. | `TestBridgeAndGatewayPublishOnlyListed` |
| `gateway-keys` | Existing gateway controls, issuer reads, app cancels, thread ends, runs/live, approvals/live, token replay, command journal, thread keys and held state. | `TestReplayCacheUnderApigwDevPermissions`, `TestRuntimeAppControlPermissions`, `TestRouteAccountsUsesKeysForEveryAuthorityBucket` |
| `artctl` / `artctl-keys` | Provider registry in CORE; issuer registry only in KEYS. | `TestArtctlCanMaintainRegistries` |
| `toolgw` / `toolgw-keys` | Provider registry in CORE; read/watch issuers, controls and app cancels in KEYS. No KV writes or stream lifecycle rights. | `TestToolgwNATSPermissions` |
| `gatewayctl-keys` | Read/watch controls and app cancels only. | `TestGatewayctlCanWatchControls` |
| `bridge` (CORE) | Result consumption ACKs, node output subscription and run-event writes. No KEYS identity. | `TestBridgeCanConsumeAndPublish` |
| `node-<id>` (CORE) | One session pull consumer, own results/output/heartbeat, own archive-confirmation subscribe, read `ws-*`, and exact-tenant `stage-*` **chunk publishes only**. Nodes cannot publish any ws chunks/metadata, publish an archive confirmation, purge either bucket, delete messages or delete consumers. No KEYS identity. | `TestNodeCanDoItsWork`, `TestNodeWriteOnceWorkspacePermissions`, `TestKeysAccountDeniesNodesAndBridge` |
| `runtime-skills` (SKILLS) | Shared skill object store only, in its pre-existing separate account. | `TestSkillStoreAccountDevConfig` |

`RouteAccounts` is the production JetStream facade: it classifies each resource
by exact bucket name or the `threadkeys-`, `heldclaim-` and `held-` prefixes and
returns handles bound to the proper account. Every previous internal opener keeps
its signature. The workspace backstop receives CORE explicitly; held-state
listers receive KEYS. No public Connect contract changed; the node result carries
an additional internal staging reference, verified before normal delivery or
backstop restore.

Node output/archive/export writes are immutable `<thread>/<claim>/<nuid>` chunk
sets in `stage-<tenant>`. On result delivery, the runtime direct-gets those
chunks once in sequence, checks their claimed size/digest while streaming them
into a runtime-written `ws-<tenant>` object, and purges only the
staged set afterward. New visible objects are therefore runtime-written ordinary
objects, never links or metadata over node chunks. Wrong digests produce no ws
object and their staged chunks are purged. Lost Put acknowledgements are
reconciled by the staging source ID on retry. Backstop archives use this same
path; restore and all node/core reads use only ws-*.

**Backstop destroy ordering.** When sandboxd's own reaper expires a sandbox
whose archive it staged, it does **not** destroy the VM immediately: the VM is
the only other copy of the workspace. It republishes the expired result with
backoff and holds the VM until the runtime confirms on
`sandbox.node.<node>.<sid>.archived` (payload: the expiry's claim) that
`SandboxSession/MarkExpired` finalized the archive into `ws-<tenant>` — for at
most **2 minutes**. Past the window it destroys the VM anyway, because
resources are bounded, and records the loss: an ERROR log line plus
`agentruntime.sandbox.backstop_archive_lost{reason=finalize_unconfirmed}`
(reason label only). Only the runtime identity may publish the confirmation
subject; nodes may subscribe to their own, the bridge may neither. Restate's
own `Expire` timer path is unchanged — the runtime ordered that destroy and
already holds the finalized archive.

### Staging storage bounds and blast radius

Every tenant has independent **10 GiB ws-*** and **4 GiB stage-*** `max_bytes`
ceilings with discard-new. A full `stage-<tenant>` blocks only **new uploads for
that tenant**. It does not block reads or runtime writes in `ws-<tenant>`,
finalization of sets already staged, or workspace metadata writes. Successful
runtime finalization purges its staged set, immediately freeing staging bytes.
The separate buckets also cap the finalize copy's bytes moved: archives can be
500 MiB, so finalization streams up to that amount from CORE staging and writes it
again as a runtime-owned ws object; no third full-size in-memory copy is made.

The **1 GiB / 64-object per-claim** limits are still checked at finalize; they
are not a sweep-time deletion policy. Untrusted unscoped usage records are capped
at 64 entries and 64 KiB JSON and refuse overflow.

The runtime-owned CORE claim registry records create, expiry, destroy and
abandonment transitions. The hourly bounded backstop scan runs separately on
stage-* and applies these rules after completely scanning a chunk set:

- A live claim's chunks are **never purged by age**, including arbitrarily slow
  multi-hour uploads.
- An ended/expired/destroyed claim becomes eligible after **15 minutes** grace.
- A claim last heartbeat becomes eligible after the existing **30-second**
  `sandbox_nodes` dead bound **plus 15 minutes** grace.
- Data with no claim record, including copied/forged tags or legacy bare NUIDs,
  becomes eligible after **15 minutes plus one hour** (1h15m total). Only this
  unattributable case uses chunk age.
- Purges are runtime-only, fenced against finalization, bounded per pass and
  retried on failure. Wrong-digest finalization also purges staging immediately.
  Logs never contain chunk content, object names, tenant IDs or claims.

`stage-*` deliberately has no workspace age TTL: age expiry would violate the
live-upload rule. Operators can tune these values without changing code:

| Setting | Default | Meaning |
|---|---:|---|
| `STAGING_MAX_BYTES` | `1073741824` | Sealed staging bytes per claim, checked at finalize. |
| `STAGING_MAX_OBJECTS` | `64` | Staged object count per claim, checked at finalize. |
| `STAGING_GRACE_PERIOD` | `15m` | Grace after claim end or node-dead bound; plus 1h for no record. |
| `STAGING_BUCKET_MAX_BYTES` | `4294967296` | Independent NATS-level bytes in every `stage-*` stream. |
| `WORKSPACE_MAX_BYTES` | `10737418240` | Independent NATS-level bytes in every `ws-*` stream. |

Keep the stage ceiling above expected concurrent claims times
`STAGING_MAX_BYTES`. `WORKSPACE_TTL` applies to finalized ws data, not staging.

The per-bucket pending-release backlog is bounded at 4096 durable intents: a
Delete or finalize that cannot record its release intent is refused with the
retryable `natsx: staging release backlog is full` rather than proceeding
with no durable retry key, so a stuck refusal redelivers once the sweep has
drained the backlog. The bound is deliberately soft and unsynchronized: it may
briefly be exceeded by the number of concurrent finalizers, because it guards
against unbounded growth rather than an exact quota. There is deliberately no
CAS counter on that path.

## G-NATS-1 residuals until per-session credentials (2027-02-15)

The staging quarantine is in force: nodes publish chunks only to `stage-<tenant>`,
the runtime verifies each set and copies it into `ws-<tenant>`, and finalization
is fenced against collection. Four residuals remain until nodes hold
per-session credentials:

- **The per-claim quota is enforced at finalize.** A hostile node can
  therefore fill its tenant's 4 GiB `stage-*` bucket before any finalize
  refuses it. The impact is availability only: new uploads for that tenant are
  blocked, while already-finalized data in `ws-*`, every read, and every
  runtime write remain unaffected. The `STAGING_BUCKET_MAX_BYTES` ceiling is
  what stops the fill.
- **A node holds stage grants for every tenant it may serve**, not just the
  tenant of its current assignment: nodes are not tenant-bound (F8), so their
  credentials cannot be narrowed to one tenant's `stage-*` subject.
- **A node can append to an existing staging set**: an exact-tenant chunk
  publish grant cannot be narrowed per claim. This too is availability only —
  finalize authenticates the whole set against the result's claimed size and
  digest, and refuses an appended chunk with no ws object published.
- **New tenants need node credential reissue**: every node that may serve the
  new tenant must have its credential reissued or reloaded with that tenant's
  exact `$O.stage-<tenant key>.C.>` grant; until then its uploads for the
  tenant fail closed.

Owner gap G-NATS-1 status: steps 1 and 2 are done — the separate runtime-owned
stage bucket with write-once node chunks, and the fenced, reconciled
finalization and collection this runbook's earlier sections describe.
Per-session node credentials, which close the residuals above, are owned by
the agent-runtime lead, target 2027-02-15.

## Default-deny coverage and unavoidable residuals

`TestKeysAccountDeniesNodesAndBridge` creates every static and dynamic KEYS
resource, then checks INFO, DIRECT.GET, MSG.GET, PURGE, CONSUMER.CREATE,
STREAM.DELETE and CONSUMER.DELETE for every node identity and the bridge.
`TestKeysImportsAreExactlyTheApprovedSet` allows **no imports or exports**, so a
CORE permission edit cannot create a bridge into KEYS by itself.
`TestNodeWriteOnceWorkspacePermissions` rejects object metadata, stream purge,
message delete and consumer delete. `TestEveryIdentityDeniedOnUnlistedStream`
and the original stream-specific permission tests remain in force.

The remaining wildcard boundary is smaller than before:

- Whole-token API wildcards are still needed for tenant `ws-*`, thread-key and
  held resources. In CORE, nodes can address only work resources; the old path
  from those wildcards into thread keys, approvals, replay caches or controls is
  closed because those streams no longer exist in CORE.
- Runtime and gateway are trusted administrators of their respective accounts.
  Their wildcards also match future resources in those accounts, not another
  account. Review every new bucket's account placement in the table above.
- Per-tenant `ws-*` reads remain shared at the NATS layer between nodes; envelope
  encryption protects plaintext, not cross-tenant read authorization. Nodes have
  **no ws chunk or metadata publish grants**, so they cannot append to a visible
  object. Production credentials must include an exact
  `$O.stage-<tenant key>.C.>` allow for every tenant assigned to that node, and
  no `$O.*.C.*` grant. NATS `*` matches only a whole token: the requested
  `$O.stage-*.C.>` entry is retained as inert defense-in-depth and never replaces
  exact grants. Before assigning a new tenant, reissue/reload the node's
  credential with that exact grant; otherwise its new uploads fail closed while
  existing runtime finalization and ws reads continue. Dev/lab files render the
  exact test-tenant grant. Node purge/message-delete and object metadata attempts
  are denied in both configurations.
- Prefix subjects such as `STREAM.INFO.KV_threadkeys-*` still do not work and
  are never used as a security control.

## Development/test-only identities

`skills-test-admin`, `core-reset`, `keys-reset` and `skills-reset` exist only in
`deploy/dev/nats/nats.conf`. The first simulates outside deletion of a skill
bucket; the three reset identities can list and delete streams only in their
respective CORE, KEYS and SKILLS accounts, so no work, key, replay, held or skill
state survives a dev reset. `apigw` and `runtime-skills` retain their narrower
service grants. **Do not issue any of these identities in production; the lab
config must not contain the reset identities.**
`TestResetAdminsAreDevOnlyAndServicesStayNarrow` guards those boundaries.
Production deletion remains runtime-owned, bounded and resource-local.

## Future-stream guard

`TestEveryIdentityDeniedOnUnlistedStream` still creates `FUTURE_X` and
`KV_future` after startup and checks each identity's denied operations.
`TestNodeDeniedOnEveryNonObjectStream` also remains intact. KEYS identities
cannot see those CORE fixtures; CORE identities cannot see authority fixtures
in KEYS. Account isolation, rather than a subject prefix permission, now closes
the former node-to-thread-key path.

## Rollout

Before deployment, issue JWTs from the inventory above, include bounded
response permission for each node, and verify the actual inbox prefix. There is
no in-repository production generator to test against the dev file. Apply new
credentials together with this config change; drain in-flight work if current
credentials still have broad permissions. Do not grant new streams to an
identity until its inventory row and a positive operation test are updated.
