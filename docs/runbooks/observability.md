# Observability runbook

How to find a runtime run in OpenObserve, how dev and production export are
configured, and how the telemetry allow-list is governed.

## Where the data goes

- **Dev:** directly to Kin's OpenObserve on `127.0.0.1:15080`, org `default`.
  There is no OpenObserve or collector of ours. Start it from the rust-actor
  repository with:

  ```bash
  docker compose --profile observe up -d openobserve
  ```

  Never stop or reset Kin's containers or volumes; the observe profile is shared.
- **Production:** any OTLP/HTTP endpoint (OpenObserve is the shared choice) over
  TLS, with credentials from `OTEL_EXPORTER_OTLP_HEADERS` or a client
  certificate. `RUNTIME_ENV=production` refuses a plain-`http` endpoint that is
  not loopback (`127.0.0.1`, `::1`, `localhost`).

`scripts/dev.sh` exports the OTLP endpoint, protocol and Basic auth header only
when OpenObserve answers its `/healthz` on 15080. The credentials come from
`OPENOBSERVE_ROOT_USER_EMAIL` / `OPENOBSERVE_ROOT_PASSWORD` (Kin's dev
defaults) and are never printed or written to a repository file. When OpenObserve
is not up, telemetry stays off (`OTEL_EXPORTER_OTLP_ENDPOINT` unset means the
no-op providers).

Our signals are named by `service.name`:

- `agent-runtime-apigw`
- `agent-runtime-runtime`
- `agent-runtime-sandboxd`
- `agent-runtime-toolsd`
- `agent-runtime-devissuer`
- `agent-runtime-bridge`

Resource attributes carry `service.version`, `deployment.environment.name`
(`RUNTIME_ENV`) and `agentruntime.deployment_id` (`agent-runtime:dev` in dev).

### Who exports what in dev

| Process | Exports to OpenObserve | Why |
|---|---|---|
| Our Go processes | Traces, metrics and logs (`OTEL_LOGS_EXPORTER=otlp`) | Configured by `scripts/dev.sh` |
| agentgateway v1.8.1 | Request traces over OTLP/HTTP with the Basic auth header | Its config supports `config.tracing` with an HTTP endpoint and CEL-quoted header values; `scripts/dev.sh` supplies them through the container environment, so the credential is never rendered into `config.yaml` |
| Restate 1.8.1 | Off | `RESTATE_TRACING_ENDPOINT` is OTLP/gRPC only and `restate-server --help` has no header option, so it cannot send the Basic auth OpenObserve requires. Trace context still propagates through Restate to the runtime, so our spans nest under the gateway's trace |

## Find a run

1. Open OpenObserve at <http://127.0.0.1:15080> and sign in with the dev
   root credentials (default `root@example.com`).
2. Choose **Traces** (or **Logs**) and query by the run's correlation id:

   ```sql
   SELECT * FROM "default" WHERE correlation_id = '<mjti-or-run-id>'
   ```

   On a Kin thread, `correlation_id` is the message token's `mjti` — the same
   key Kin writes on its own spans, so one query shows both sides of the run. On a
   legacy thread it is the runtime's `run_id`. You can also use `run_id` (the
   same value as `agentruntime.run_id` on the `run` span):

   ```sql
   SELECT * FROM "default" WHERE agentruntime_run_id = '<run_id>'
   ```

3. Take the `trace_id` from that result and open the whole trace:

   ```sql
   SELECT * FROM "default" WHERE trace_id = '<trace_id>'
   ```

   The run's span tree is `run` → `run.step` → `llm.chat` / `tool.call`. Span
   events are kept only for `exception` (and only its `exception.type`), and a
   failed span's status description is the fixed string `error`.

4. To look at only our signals, filter on `service_name`:

   ```sql
   SELECT * FROM "default" WHERE service_name LIKE 'agent-runtime-%'
   ```

   Or pick the exact service, for example
   `WHERE service_name = 'agent-runtime-runtime'`.

5. `mise run observe:verify` automates this check. With OpenObserve and the dev
   stack up, it sends one Kin-style `SendMessage` through the dev issuer (port
   `127.0.0.1:18095`) and asserts that the trace has `run`, `run.step` and
   `llm.chat` from our services, carries the required attributes with
   `correlation_id` = the message token's `jti`, and has no forbidden key or
   canary value in the trace or in the last five minutes of our logs and spans.
   It starts and stops nothing: a missing OpenObserve exits 2 with the start
   command above, and a missing dev stack (`mise run dev`) exits 1.

## Sampling

The sampler is `ParentBased(TraceIDRatioBased(r))`, with `r` from
`OTEL_TRACES_SAMPLER_ARG` (dev default `1.0`; production default `0.1`).
Inbound trace context at the gateway and from Kin is a link, never a parent, so
a caller cannot force sampling or graft our spans under its trace.

**To turn sampling up** (or down) for a dev run: restart the dev stack with
`OTEL_TRACES_SAMPLER_ARG` set, for example:

```bash
OTEL_TRACES_SAMPLER_ARG=1 mise run dev
```

For a single binary started by hand, put `OTEL_TRACES_SAMPLER_ARG` in its
environment. In production, set it in the deployment's configuration; record the
value beside the endpoint and credentials.

## The allow-list changes only in review

One allow-list in `internal/telemetry/allowlist.go` decides every sink: OTLP
spans, OTLP logs, metric labels and the stdout JSON log. Anything not on it is
dropped and counted in `agentruntime.telemetry.redacted{signal}`. The
`MustAppear` / `MustNeverAppear` lists are shared by the Go canary test and
`mise run observe:verify`.

**Adding a key requires review. Never add a key — or turn off a filter — to make
a debugging session easier.** In particular, no tenant, thread, run-owner, person
or organisation id, no content, file name, URL, header, exception message or ctx
value may be added: if a trace does not show something, inspect the correlated
audit record or run events under access control. Change the allow-list only by a
reviewed code change with a test that proves the new key cannot carry content or
identifiers.

## Retention

- **Dev:** OpenObserve keeps telemetry for **30 days** (Kin's `observe-data`
  volume; cleanup is part of the observe profile's settings).
- **Production:** retention is the operator's setting on the OTLP backend. Record
  the configured retention period in the deployment's operations notes beside the
  endpoint; do not rely on the dev 30-day default.
