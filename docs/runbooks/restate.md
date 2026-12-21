# Restate runbook

How the Restate server learns about the runtime, when to tell it again, and how
the two trust each other.

## What registration is

Restate does not discover services. The runtime (`cmd/runtime`) serves its
Restate handlers on an HTTP endpoint (`LISTEN`, default `:9080`); a
**deployment registration** tells the Restate server that endpoint's address.
Restate then asks the endpoint which services and handlers it has, with their
options (for example the `Run` workflow's invocation retry policy), stores
that, and from then on sends invocations there.

The runtime does not register itself. Registration is an explicit step, so the
runtime never needs access to the Restate admin API. It refuses to start when
any `RESTATE_ADMIN*` variable, or one of the restate CLI's own admin
variables (`RESTATE_AUTH_TOKEN`, `RESTATE_HOST`, `RESTATE_HOST_SCHEME`,
`RESTATE_ENVIRONMENT`, `RESTATE_CLI_CONFIG`, `RESTATE_CLI_CONFIG_HOME`; names
from the v1.8.1 CLI,
<https://github.com/restatedev/restate/blob/v1.8.1/cli/src/cli_env.rs>), is in
its environment (`restatex.RefuseAdminSettings`). That refusal only keeps the
credentials away from the runtime. **The runtime image must not contain
a restate CLI configuration or credential either**: no `~/.config/restate`
(or whatever `RESTATE_CLI_CONFIG_HOME` / `RESTATE_CLI_CONFIG` would point
at), no CLI binary configured for an environment, and no admin token file;
the environment check cannot see a file baked into the image. **Network
policy is the real control**:
in dev nothing stops the runtime reaching the admin port (`127.0.0.1:19070`),
and in production only network policy does.

## Trust between Restate and the runtime

Restate signs every request it sends to the runtime with its request-identity
private key; the runtime refuses to start without the matching public key and
rejects any unsigned request.

| Side | Setting |
|---|---|
| Restate server | `RESTATE_REQUEST_IDENTITY_PRIVATE_KEY_PEM_FILE` (dev: `build/dev/certs/restate-identity.pem`, mounted by `deploy/dev/compose.yaml`) |
| `cmd/runtime` | `RESTATE_IDENTITY_PUBLIC_KEY`, the matching `publickeyv1_...` value (dev: `build/dev/certs/restate-identity.pub`) |

A registration against a Restate server that does not hold the matching private
key fails, because the runtime rejects its discovery request.

## Dev

- `mise run dev` starts the whole stack and registers the runtime for you
  (`scripts/dev.sh`, log in `build/dev/logs/register.log`).
- When you run the pieces by hand (README, "Running it locally"): start Restate
  with `mise run dev-up`, start the runtime, then run

  ```sh
  mise run restate:register
  ```

  which runs `deploy/dev/register.sh`. It sends one call to the admin API:

  ```
  POST http://localhost:19070/deployments
  {"uri":"http://host.docker.internal:9080","force":true,"use_http_11":true}
  ```

  - `host.docker.internal`: Restate runs in a container and reaches the
    runtime on the host.
  - `use_http_11`: the runtime's SDK endpoint is plain HTTP/1.1.
  - `force`: re-running it is safe; it replaces the earlier registration.
  - Override the addresses with `RESTATE_ADMIN_URL` (default
    `http://localhost:19070`) and `RUNTIME_URL` (default
    `http://host.docker.internal:9080`). The dev ports come from
    `AR_RESTATE_ADMIN_PORT` and `AR_RESTATE_INGRESS_PORT`.

Tests do not use this: `internal/testenv` starts its own Restate container and
registers the test endpoint itself.

## When to register again

Register again whenever what Restate stored is out of date:

- after the Restate server restarts with an empty state (dev `dev-down`/`dev:reset`);
- after **any runtime change to its handlers**: a new or removed service or
  handler, or a changed handler option such as an invocation retry policy or
  ingress-private setting ([restate-handlers.md](restate-handlers.md) lists
  every handler's). Restate only reads these at registration, so a rebuilt
  runtime keeps running under the old options until you register: a handler
  made private keeps answering the ingress, and a new retry policy does not
  apply, until then;
- after the runtime's address changes.

A handler whose journal shape changed can hit a journal mismatch when an
invocation started on the old code replays on the new one. Follow the release
notes' drain instructions before deploying such a change, then register.

## Production

The deploy pipeline registers the runtime after each rollout, against the
runtime's internal service address:

```sh
RESTATE_ADMIN_URL=http://<restate-admin>:9070 \
RUNTIME_URL=http://<runtime-internal-address>:9080 \
  deploy/dev/register.sh
```

(the same `POST /deployments` call; the Restate CLI's `restate deployments
register` does the same thing if the pipeline already uses it).

- The Restate admin API and ingress stay on the private network, never
  exposed outside it. **The ingress sits behind the restate-ingress-guard**
  ([below](#the-ingress-guard)): network policy admits only the guard to the
  ingress, and, until their remaining direct calls move (see there),
  `cmd/apigw` and `cmd/runtime`. `cmd/bridge` reaches Restate only through
  the guard. The admin API is reached only
  by the deploy pipeline, operators, and the **restate-query-proxy**
  (below): network policy must allow the proxy's process and nothing else of
  ours to reach it. The runtime refuses to start with any admin setting, but
  that is not the control; the network policy is.
- Ingress-private handlers are a second line, not the first: every handler
  that only another handler calls (for example `RunSignals/Enqueue`, `Ack`,
  `Fail`, `Drop`, `Head` and `RunSignalDelivery/Attempt`) is registered
  ingress-private, so even a component that reaches the ingress cannot invoke
  it; the ingress answers 4xx. [restate-handlers.md](restate-handlers.md) lists
  which handlers are public and why, and each handler's retry policy.
- The private network is not a security boundary: a public handler that
  changes approval, control or thread state (`RunSignalsGate/Transition`,
  `AppControl/Cancel`, `AppControl/EndThread`, the `ThreadGate` handlers)
  also requires a signed
  internal caller ([caller-keys.md](caller-keys.md)), and a run woken on an
  approval awakeable acts only on the approval record, never on the
  awakeable's payload (awakeable ids leak). Provision the caller
  keys and registry before deploying the runtime.
- Set the ingress request-size limit to 16 MiB: see the
  [deploy checklist](#production-deploy-checklist).
- Alert on paused invocations: run the restate-query-proxy and the
  restate-exporter (below) and alert on their metrics
  ([restate-handlers.md](restate-handlers.md#paused-invocations)).
- Verify after registering: `GET <admin>/deployments` lists the runtime's
  address, `GET <admin>/services/Run` shows the expected retry policy, and
  `GET <admin>/services/RunSignals` lists `Ack` with `"public": false`
  (`restate services describe RunSignals` shows the same).

## Production deploy checklist

The repository has no production deploy config for the Restate server (only
`deploy/dev/compose.yaml`), so whoever owns the production Restate
deployment sets and verifies these by hand on every Restate deploy or
upgrade, and ticks each item off:

- [ ] **Ingress request-size limit is 16 MiB.** Restate 1.8.1 setting
  `[ingress] request-size-limit` (server default `32.0 MiB`). Set it in the
  server's config file:

  ```toml
  [ingress]
  request-size-limit = "16 MiB"
  ```

  or in its environment: `RESTATE_INGRESS__REQUEST_SIZE_LIMIT="16 MiB"` (what
  `deploy/dev/compose.yaml` does). Why 16 MiB: the gateway caps a
  conversation at 2 MiB of text, which JSON-escapes to at most 12 MiB, and
  nothing else the runtime sends through the ingress comes close; a larger
  body is refused before any handler, the signed gates included, reads it.

  **Verify**, on the running server, with the same config file and
  environment it runs under (for a container: `docker exec <restate>
  restate-server --dump-config`; add `--config-file <file>` if the server
  uses one):

  ```sh
  restate-server --dump-config | grep -A10 '^\[ingress\]' | grep request-size-limit
  # want: request-size-limit = "16.0 MiB"
  ```

  The 1.8.1 admin API has no configuration view (its routes are deployments,
  services, invocations, subscriptions, query, limits, version and health),
  so `--dump-config` is the check. As a behavioural check, a request body
  over 16 MiB to the ingress answers `413`:

  ```sh
  head -c 17000000 /dev/zero > /tmp/big.bin
  curl -s -o /dev/null -w '%{http_code}\n' -H 'content-type: application/json' \
    --data-binary @/tmp/big.bin http://<restate-ingress>:8080/ThreadGate/Send
  # want: 413
  ```
- [ ] **Ingress bound to loopback or a private address, behind the guard.**
  Restate 1.8.1 setting `[ingress] bind-address` (or
  `RESTATE_INGRESS__BIND_ADDRESS`, for example `127.0.0.1:8080` when the guard
  is a sidecar). Verify with `restate-server --dump-config | grep -A3
  '^\[ingress\]'` (want `bind-address = "<address>"`) and, on the host, that
  nothing but the guard (and, for now, apigw and the runtime) can open a
  connection to it. See [The ingress guard](#the-ingress-guard).
- [ ] **Request identity key** is set (`RESTATE_REQUEST_IDENTITY_PRIVATE_KEY_PEM_FILE`;
  [Trust](#trust-between-restate-and-the-runtime)).
- [ ] **Registered** after the runtime rollout, and verified as described
  under [Production](#production).

## The ingress guard

On Restate 1.8.1 the ingress's `/restate/awakeables/{id}/resolve` and
`/reject` address signals by index, and index 1 is every invocation's
built-in cancel signal: anyone who can reach the ingress and knows an
invocation id can cancel it
(`internal/sandbox/session` `TestKnownPlatformBehaviourAwakeableIndex1Cancels`
pins this). Invocation ids are returned by `/send`. No handler can defend
against it; Restate's own guidance is a gateway in front of the ingress that
strips infrastructure headers (<https://docs.restate.dev/server/security>).
The guard is that gateway.

`agent-runtime serve restate-ingress-guard`, a Standalone component (its own
process; `serve all` never starts it, and `serve` refuses it beside another
component).

| Setting | Meaning |
|---|---|
| `RESTATE_INGRESS_GUARD_ADDR` | listen address, default `127.0.0.1:19072`; loopback or a private IP with a port 1-65535. `0.0.0.0`, `::`, an empty host, a public or link-local address, a hostname other than `localhost`, or port 0 refuses the start |
| `RESTATE_INGRESS_GUARD_UPSTREAM` | the Restate ingress, `http(s)://host:port` with no userinfo or path (required) |
| `RESTATE_INGRESS_GUARD_TLS_CERT_FILE`, `RESTATE_INGRESS_GUARD_TLS_KEY_FILE` | required (together) on a private address; optional on loopback. TLS 1.2 at least. The certificate must name the address clients dial (an IP SAN for an IP) |

It refuses to start with any Restate admin setting in its environment.

**What it forwards (default deny).** Only `POST /<Service>/<Handler>` for
the public handlers of the runtime's registration that require a signed
caller (`restatereg.GuardRoutes`: today `ThreadGate/*`,
`RunSignalsGate/Transition`, `SandboxGate/*`, `AppControl/Cancel` and
`AppControl/EndThread`), compared exactly: no query, no fragment, no escaped
character. **No `/send` form**: it returns an invocation id to the caller and,
with an `Idempotency-Key`, attaches to an earlier invocation without the gate
running. The set is derived from the registration, never configured.
`cmd/runtime` `TestIngressGuardRoutesAreTheSignedPublicHandlers` checks it
against a route list written out by hand in the test (an independent
oracle), with an empty list of exceptions (an exception needs Kin's written
approval and its reason in that test file), and holds a shrink-only ratchet
of the public handlers that are not yet signed gates (`ApprovalDelivery/
Deliver`, `Run/Abandon`, `Run/Cancel`, `RunSignals/QueueState`,
`Thread/Capabilities`, `Thread/Settings`, `ThreadIndex/Owner`; 16g empties
it): a new public handler that is neither fails. **No `/restate/*` route is
forwarded**: not awakeables, signals, invocation, attach or output. A test or
the CLI that needs the workflow-output read uses the direct ingress in dev or
test only. `cmd/runtime` `TestNoRestateRoutesOutsideGuard` fails on any Go
code that builds a `/restate/` path outside the ingress client, or calls it
outside three listed, temporary call sites (the approval-awakeable resolves;
16f removes them and empties the list).

**Refusals.** Any other path or method is a `403`; a body over 16 MiB (the
ingress's own limit) is a `413`; a repeated forwarded header is a `403`; a
request beyond the 32 the guard holds at once is a `503` (each may buffer a
whole body, so the guard's memory stays under 32 x 16 MiB). Restate is not
contacted. Every refusal is counted in
`agentruntime.restate.ingress_guard.refused{reason=method|path|header|body|body_too_large|busy|other}`
(alert on a sustained `path` or `method` rate: someone is probing). The log
line is fixed and rate-limited, at most one per reason per 10 s with the
count held back since:
`restate ingress guard: refused reason=<reason> suppressed=<n>`; it never
names the path (a path can carry an awakeable id, which embeds an invocation
id). An unreachable Restate is an opaque `502`
(`restate ingress guard: upstream unreachable`).

**Headers.** Only `Content-Type`, `X-Internal-Caller`, a `traceparent` and,
on a route that declares it, `Idempotency-Key` reach Restate. The
Idempotency-Key routes are declared in `restatereg` next to the route: today
`SandboxGate/DeliverResult` only (the bridge's result key). `traceparent` is
forwarded only in the strict W3C version-00 form (`00-` + 32 lower-case hex +
`-` + 16 lower-case hex + `-` + 2 lower-case hex, ids not all zero), so a
caller's trace continues into Restate and the runtime; the guard starts no
span of its own, and `tracestate` and `baggage` are dropped. A header the
`Connection` header names is hop-by-hop and dropped, even an allowed one.
Everything else (`Authorization`, `Cookie`, `Forwarded`, `X-Forwarded-*`,
any `X-Restate-*`) is dropped. Only `Content-Type` comes back (no
`X-Restate-Id`).

**Bounds.** Read-header 5 s, read 60 s, write 2 min 30 s (the 2-minute
upstream call plus the answer), idle 60 s, headers 16 KiB, 32 requests in
flight. The upstream transport ignores `HTTP_PROXY`/`HTTPS_PROXY`, sends no
compression or user-agent header and never follows a redirect.

**Clients.** `cmd/apigw` and `cmd/runtime` (`RESTATE_INGRESS`) and
`cmd/bridge` (`--restate-ingress`, default `RESTATE_INGRESS`, **required**:
an unset value refuses the start rather than fall through to Restate's own
ingress) point at the guard. For an `https` guard
they need `RESTATE_INGRESS_CA_FILE` (bridge: `--restate-ingress-ca`, default
the same variable) and trust only that CA; an `https` ingress without it
refuses the start.

**Who uses it today.** The bridge (only signed `SandboxGate` calls). **apigw
and the runtime still use the direct ingress**, and network policy must admit
them until:

- R3 Task 16g signs their remaining public calls (`ApprovalDelivery/Deliver`,
  `Run/Cancel`, `Run/Abandon`, `Thread/Settings`, `Thread/Capabilities`,
  `ThreadIndex/Owner`, `RunSignals/QueueState`); the guard's routes follow the
  registration, so they are forwarded once they are signed gates; and
- the runtime's approval-awakeable resolves (`ApprovalDelivery/Deliver` and
  the in-flight stopper call `/restate/awakeables/{id}/resolve`) move inside
  Restate. That needs a decision; the guard never forwards them.

Until then the index-1 cancel is reachable from those two workloads only.

**Restate's side.** Restate 1.8.1 has no setting that restricts ingress
paths. It can restrict where the ingress listens: `[ingress] bind-address`
(`RESTATE_INGRESS__BIND_ADDRESS`, for example `127.0.0.1:8080`; verified on
1.8.1, it binds only that address), and `--listen-mode unix` serves the
ingress on a Unix socket only (`restate-data/<node>/ingress.sock`). Use the
bind address in addition to the guard: loopback when the guard is a sidecar
beside Restate, otherwise a private address that only the guard's network
policy reaches.

**Deploy.** One guard per Restate cluster: a sidecar on loopback beside
Restate (plain HTTP to Restate) and a private listen address with TLS for
its clients, or its own workload. Issue the guard a server certificate for
the address clients dial, mount the certificate and key into the guard and
the CA into every client (`RESTATE_INGRESS_CA_FILE`). Certificates are read
at start: renewing one needs a restart. Nothing needs a re-register.

**Dev.** `mise run dev` starts the guard on `127.0.0.1:19072`
(`AR_RESTATE_INGRESS_GUARD_PORT`, plain HTTP; log
`build/dev/logs/restate-ingress-guard.log`) in front of Restate's ingress,
which `deploy/dev/compose.yaml` binds to `127.0.0.1` only, and points the
bridge at it.

**Threat note: caller tokens in the journal (accepted).** Restate 1.8.1 keeps
an invocation's request headers in its `Input` journal entry, so a gate
invocation's `X-Internal-Caller` token stays in Restate for the journal
retention (1 day by default), after admission no longer needs it
(`internal/ingressguard` `TestCallerTokenJournaled`). The runtime itself
never journals it: `callerauth.Require` records only the outcome. This is
accepted because:

- the token is single-use (its `jti` is claimed at admission), lives at most
  60 s, and is bound to its handler (`aud`), its target key and the SHA-256
  of its exact body, so a copy read later can be replayed nowhere; and
- the admin API, and with it `sys_journal`, is reached only through the
  restate-query-proxy (which answers one fixed query, never `sys_journal`),
  plus the deploy pipeline and operators, by network policy
  ([Production](#production)).

Revisit it if either changes (a longer token life, reusable tokens, or wider
admin access).

## Paused-invocation alerting: the query proxy and the exporter

Two components of `agent-runtime serve`, each run as **its own process** with
its own settings. Both are standalone: `serve all` never starts them, and
`serve` refuses either beside any other component.

| Process | Command | Holds | Reaches |
|---|---|---|---|
| restate-query-proxy | `agent-runtime serve restate-query-proxy` | `RESTATE_ADMIN_URL` (no userinfo), optional `RESTATE_ADMIN_TOKEN_FILE`, `RESTATE_QUERY_PROXY_TOKEN_FILE`, `RESTATE_QUERY_PROXY_ADDR`, `RESTATE_QUERY_PROXY_TLS_CERT_FILE` + `RESTATE_QUERY_PROXY_TLS_KEY_FILE` (required on a private address) | the admin API's `POST /query` only |
| restate-exporter | `agent-runtime serve restate-exporter` | `RESTATE_QUERY_PROXY_URL`, `RESTATE_QUERY_PROXY_TOKEN_FILE`, `RESTATE_QUERY_PROXY_CA_FILE` (required for `https`), `RESTATE_EXPORTER_INTERVAL` (default `60s`), the `OTEL_*` exporter settings | the proxy, and the OTLP endpoint |

### The proxy

The private network is not a boundary, so the proxy authenticates its
client and limits what it costs the admin API.

- **Client token.** Every request needs `Authorization: Bearer <token>`,
  the token in `RESTATE_QUERY_PROXY_TOKEN_FILE` (the exporter reads the same
  file). It is compared in constant time. The proxy refuses to start without
  the file, or with an empty one.
- **Host and content type.** The `Host` header must be the proxy's bound
  address (a DNS-rebinding guard; `localhost:<port>` too when it is bound to
  `localhost`), and `Content-Type` must be `application/json`.
- **Allow-list.** It accepts exactly `POST /query` with the body
  `{"query_id": "paused_invocations"}` and sends the admin API the fixed SQL
  for that id (`restatex.PausedInvocationsQuery`). The id-to-SQL allow-list
  is code (`internal/restateadmin`), not configuration; the client never
  sends SQL.
- **Refusals.** Anything else is a `403 forbidden`, the fixed log line
  `restate query proxy: refused reason=<host|auth|content_type|method|path|body|query_id>`
  and `agentruntime.restate.query_proxy.refused{reason}`. The admin API is
  not contacted.
- **Load on the admin API.** Concurrent requests share one admin call
  (singleflight), a good answer is reused for 30 s, and at most one admin
  call is in flight. The exporter's default interval is 60 s, so each scrape
  is fresh; a paused invocation shows at most 30 s late.
- **Upstream.** Its own HTTP transport ignores `HTTP_PROXY`/`HTTPS_PROXY`,
  it never follows a redirect, and an admin error is an opaque 502.
- **TLS.** On a private address the proxy serves only TLS (1.2 at least;
  1.3 when the client offers it) with `RESTATE_QUERY_PROXY_TLS_CERT_FILE` and
  `RESTATE_QUERY_PROXY_TLS_KEY_FILE`, and refuses to start without them (or
  with only one). Plain HTTP is allowed on loopback only (`127.0.0.0/8`,
  `::1`, `localhost`); TLS there is optional. The certificate must name the
  address the exporter dials (an IP SAN for an IP).
- **Listener.** Loopback or a private address with a numeric port 1-65535
  (default `127.0.0.1:19071`). `0.0.0.0`, `::`, an empty host, a public or
  link-local address, a hostname other than `localhost`, or port 0 refuses
  the start. The server bounds header, read, write and idle time and header
  size.
- Neither the admin URL nor any token is ever logged. The admin URL may not
  carry userinfo; put an admin credential in `RESTATE_ADMIN_TOKEN_FILE`
  (refused when empty).

### The exporter

It knows only the proxy's URL and the client token, and refuses to start
with any admin setting (as the runtime does) or admin flag. Its HTTP
transport also ignores `HTTP_PROXY`/`HTTPS_PROXY`. It talks plain `http` only
to a loopback proxy; any other proxy URL must be `https`, verified against
`RESTATE_QUERY_PROXY_CA_FILE` only (TLS 1.2 at least). A proxy whose
certificate does not chain to that CA fails the scrape with
`scrape_failures{reason="request"}`, and nothing is sent to it. Every interval it asks the
proxy and exports, through the OTel pipeline (service
`agent-runtime-restate-exporter`):

- `agentruntime.restate.invocations.paused{service, handler}`: every
  registered handler (`restatex.RegisteredHandlers`, which `cmd/runtime`
  `TestRegisteredHandlersMatchDefinitions` pins to `restateDefinitions`) is
  reported, 0 when nothing is paused; a handler the set does not know is
  `handler="other"`, an unknown service `other/other`.
- `agentruntime.restate.exporter.up`: 1 when the last scrape succeeded,
  else 0. A failed scrape keeps the last paused values, so they go stale
  rather than vanish; `scrape_age` shows how stale.
- `agentruntime.restate.exporter.scrape_age`: seconds since the last good
  scrape (since start, before the first).
- `agentruntime.restate.exporter.scrape_failures{reason}`: `request` (proxy
  unreachable), `forbidden` (the proxy answered 403: usually a token
  mismatch), `status` (any other non-200) or `decode`.

Dashboard: `deploy/observe/dashboards/restate.json` (up and scrape age per
series, not aggregated).

### Alert rules

The repository has no alert-rule files; configure these in the monitoring
system. Evaluate them **per series**: never aggregate `up` or `scrape_age`
across exporters, or one cluster's exporter going down hides behind the
others.

```promql
# A paused invocation (per cluster, service and handler).
agentruntime_restate_invocations_paused > 0                        # for: 5m

# An exporter that cannot scrape (per series).
agentruntime_restate_exporter_up == 0                              # for: 5m

# An exporter whose last good scrape is old (per series).
agentruntime_restate_exporter_scrape_age > 300

# An exporter that is not running at all: one rule per expected cluster.
absent_over_time(agentruntime_restate_exporter_up{agentruntime_deployment_id="<cluster>"}[5m])
```

Every exporter's series carry its process's `DEPLOYMENT_ID` as the
`agentruntime.deployment_id` resource attribute (the label name depends on
how the backend maps resource attributes; in OpenObserve check the stream's
fields). Run one exporter per Restate cluster, each with its cluster's
`DEPLOYMENT_ID`. **The expected clusters are the Restate clusters in the
deploy inventory**: list them there (one `DEPLOYMENT_ID` each), and keep one
`absent_over_time` rule per entry; adding a cluster adds a rule. A cluster
whose exporter never started has no series at all, so only the
`absent_over_time` rule sees it.

### Deploying them

- Run one proxy and one exporter per Restate cluster, as two separate
  workloads (or two processes), not inside the runtime's.
- Generate one random client token per cluster (for example
  `head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'`), store it in your
  secret store, and mount it as a file (mode 0600) into both processes as
  `RESTATE_QUERY_PROXY_TOKEN_FILE`. **Rotating it needs a restart of both:**
  each reads its token files once, at start. The same holds for
  `RESTATE_ADMIN_TOKEN_FILE`.
- Give only the proxy the admin URL and, if the admin API is behind auth,
  the admin token file. Network policy: the proxy is the only thing besides
  the deploy pipeline (and operators) that reaches the admin API.
- Bind the proxy to loopback when the exporter runs beside it (same pod or
  host); plain HTTP is fine there. Otherwise bind it to the private address
  the exporter reaches, **with TLS**: issue it a server certificate for that
  address from your internal CA, mount the certificate and key into the
  proxy, and the CA certificate into the exporter
  (`RESTATE_QUERY_PROXY_CA_FILE`, with `RESTATE_QUERY_PROXY_URL=https://<address>`).
  Give the exporter exactly the bound address (the Host check compares it).
  Never expose the proxy outside the private network. Certificates are read
  at start: renewing one needs a restart.
- Give the exporter `RESTATE_QUERY_PROXY_URL`, the token file, its
  cluster's `DEPLOYMENT_ID` and the standard `OTEL_*` settings, and nothing
  else.

Dev: `mise run dev` generates the token (`build/dev/secrets/restate-query-proxy.token`,
0600, git-ignored) and starts both (`build/dev/logs/restate-query-proxy.log`,
`restate-exporter.log`); the proxy listens on `127.0.0.1:19071`
(`AR_RESTATE_QUERY_PROXY_PORT`), plain HTTP, so dev needs no
certificates. In dev the runtime can still reach the
Restate admin port `127.0.0.1:19070` directly: there is no network policy.
