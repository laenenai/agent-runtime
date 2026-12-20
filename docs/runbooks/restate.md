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
any `RESTATE_ADMIN*` variable is in its environment (`restatex.RefuseAdminSettings`).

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
  exposed outside it. Only our own components reach the ingress
  (`cmd/runtime`, `cmd/apigw`, `cmd/bridge`). The admin API is reached only
  by the deploy pipeline, operators, and the **restate-query-proxy**
  (below): network policy must allow the proxy's process and nothing else of
  ours to reach it. The runtime refuses to start with any `RESTATE_ADMIN*`
  setting.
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
- [ ] **Request identity key** is set (`RESTATE_REQUEST_IDENTITY_PRIVATE_KEY_PEM_FILE`;
  [Trust](#trust-between-restate-and-the-runtime)).
- [ ] **Registered** after the runtime rollout, and verified as described
  under [Production](#production).

## Paused-invocation alerting: the query proxy and the exporter

Two components of `agent-runtime serve`, each run as **its own process** with
its own settings. Both are standalone: `serve all` never starts them, and
`serve` refuses either beside any other component.

| Process | Command | Holds | Reaches |
|---|---|---|---|
| restate-query-proxy | `agent-runtime serve restate-query-proxy` | `RESTATE_ADMIN_URL`, optional `RESTATE_ADMIN_TOKEN_FILE` (a bearer token file), `RESTATE_QUERY_PROXY_ADDR` | the admin API's `POST /query` only |
| restate-exporter | `agent-runtime serve restate-exporter` | `RESTATE_QUERY_PROXY_URL`, `RESTATE_EXPORTER_INTERVAL` (default `60s`), the `OTEL_*` exporter settings | the proxy, and the OTLP endpoint |

- **The proxy** accepts exactly `POST /query` with the body
  `{"query_id": "paused_invocations"}` and sends the admin API the fixed SQL
  for that id (`restatex.PausedInvocationsQuery`). The id-to-SQL allow-list
  is code (`internal/restateadmin`), not configuration; the client never
  sends SQL. Any other method, path, id, field or body is a `403 forbidden`,
  the fixed log line `restate query proxy: refused reason=<method|path|body|query_id>`
  and `agentruntime.restate.query_proxy.refused{reason}`; the admin API is
  not contacted. It never follows a redirect, and an admin error is an
  opaque 502. It listens only on loopback or a private address
  (default `127.0.0.1:19071`); `0.0.0.0`, `::`, an empty host, a public or
  link-local address, or a hostname other than `localhost` refuses the start.
  Neither the admin URL nor the token is ever logged.
- **The exporter** knows only the proxy's URL, and refuses to start with
  any `RESTATE_ADMIN*` variable or admin flag. Every interval it asks the
  proxy and exports, through the OTel pipeline (service
  `agent-runtime-restate-exporter`):
  - `agentruntime.restate.invocations.paused{service, handler}`: every
    registered handler (`restatex.RegisteredHandlers`, which
    `cmd/runtime` `TestRegisteredHandlersMatchDefinitions` pins to
    `restateDefinitions`) is reported, 0 when nothing is paused; a handler
    the set does not know is `handler="other"`, an unknown service
    `other/other`;
  - `agentruntime.restate.exporter.up`: 1 when the last scrape succeeded,
    else 0. A failed scrape keeps the last paused values (stale) and shows
    in
  - `agentruntime.restate.exporter.scrape_age`: seconds since the last good
    scrape.
- Dashboard: `deploy/observe/dashboards/restate.json`.
- **Alert** (the repository has no alert-rule files; configure these in the
  monitoring system):
  - `max by (service, handler) (agentruntime_restate_invocations_paused) > 0`
    for 5 minutes;
  - `max(agentruntime_restate_exporter_up) == 0` for 5 minutes, or no
    `agentruntime_restate_exporter_up` series at all for 5 minutes (the
    exporter is not running).

### Deploying them

- Run one proxy and one exporter per Restate cluster, as two separate
  workloads (or two processes), not inside the runtime's.
- Give only the proxy the admin URL and, if the admin API is behind auth,
  the token file. Network policy: the proxy is the only thing besides the
  deploy pipeline (and operators) that reaches the admin API.
- Bind the proxy to loopback when the exporter runs beside it (same pod or
  host), otherwise to the private address the exporter reaches; never
  expose it outside the private network.
- Give the exporter `RESTATE_QUERY_PROXY_URL` and the standard `OTEL_*`
  settings, and nothing else.

Dev: `mise run dev` starts both (`build/dev/logs/restate-query-proxy.log`,
`restate-exporter.log`); the proxy listens on `127.0.0.1:19071`
(`AR_RESTATE_QUERY_PROXY_PORT`).
