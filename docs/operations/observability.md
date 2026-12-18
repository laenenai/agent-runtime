# Observability in a deployment

How the runtime's telemetry is exported, how its dashboards are loaded, and
what a deployment must configure around LiteLLM. The dev stack's own setup is
in [`docs/runbooks/observability.md`](../runbooks/observability.md).

## Export

The runtime ships **no default destination**. Every Go process exports OTLP/HTTP
wherever the deployment's standard variables say:

| Variable | Meaning |
|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Base URL of the OTLP/HTTP receiver (unset: telemetry off) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `http/protobuf` |
| `OTEL_EXPORTER_OTLP_HEADERS` | Credentials, e.g. `Authorization=Basic …`, from the deployment's secret store |
| `OTEL_LOGS_EXPORTER` | `otlp` to export logs as well |
| `OTEL_SERVICE_NAME` | `agent-runtime-<process>`; the dashboards filter on the `agent-runtime` prefix |

`RUNTIME_ENV=production` refuses a plain-`http` endpoint that is not loopback.

### A shared copy: one collector, fan-out

A deployment that also wants a copy in another organisation's backend runs
**one OpenTelemetry Collector** and points every exporter at it. The collector
has one pipeline per signal (traces, metrics, logs) with two `otlphttp`
exporters, each with its own credentials from the deployment's secret store:

```yaml
receivers:
  otlp:
    protocols:
      http: {endpoint: 0.0.0.0:4318}
processors:
  batch: {}
exporters:
  otlphttp/ours:
    endpoint: ${env:OURS_ENDPOINT}
    headers: {Authorization: ${env:OURS_AUTH}}
  otlphttp/shared:
    endpoint: ${env:SHARED_ENDPOINT}
    headers: {Authorization: ${env:SHARED_AUTH}}
    retry_on_failure: {enabled: true, max_elapsed_time: 60s}
service:
  pipelines:
    traces:  {receivers: [otlp], processors: [batch], exporters: [otlphttp/ours, otlphttp/shared]}
    metrics: {receivers: [otlp], processors: [batch], exporters: [otlphttp/ours, otlphttp/shared]}
    logs:    {receivers: [otlp], processors: [batch], exporters: [otlphttp/ours, otlphttp/shared]}
```

A collector rather than two exporters: agentgateway takes exactly one OTLP
endpoint and the Go SDK's environment configuration takes one, so the fan-out
in one place keeps every component unchanged. When the shared backend is
down, its exporter retries and drops; the primary copy is unaffected. The dev
stack's version of this is `deploy/dev/otel-collector/config.yaml`
(`OBSERVE_FORWARD_KIN=1`).

## Dashboards

`deploy/observe/dashboards/*.json` are OpenObserve dashboards (overview, safety,
cost, capacity). They filter only on `service_name=~"agent-runtime.*"` and the
runtime's own metric labels (`app`, `outcome`, `reason`, `kind`, …), never on
an organisation, stream or host, so they load into any OpenObserve.

- `mise run observe:dashboards:check` (offline, part of `mise run check`):
  parses them and proves every metric they name is an instrument in
  `telemetry.MetricNames()` and every label is on the metric allow-list.
- `mise run observe:dashboards:load`: imports them through OpenObserve's
  dashboards API into one folder, updating a dashboard of the same title
  rather than adding a second. It prints its target first.

| Setting | Default |
|---|---|
| `OBSERVE_DASHBOARDS_URL` | `http://127.0.0.1:${AR_OPENOBSERVE_PORT:-15180}` (the dev instance) |
| `OBSERVE_DASHBOARDS_ORG` | `default` |
| `OBSERVE_DASHBOARDS_FOLDER` | `agent-runtime` |
| `OBSERVE_DASHBOARDS_USER`, `OBSERVE_DASHBOARDS_PASSWORD` | the dev credentials file |

The loader refuses a target on port 15080 or equal to Kin's configured address
(`KIN_OPENOBSERVE_URL`), before any request.

## Metric labels

Labels are bounded: `app` (the issuer entry's registry `name`, contract §2.2
T-1; or a reserved label: `legacy` for the legacy run-token path, `unknown`
only where no app can be known, today the controls watcher counting an
undecodable app-control record it sees by tenancy key alone), `outcome`, `reason` (the closed `RefusalReasons()` set; anything else is
`other`), `kind`, `model`, `model_class`, `direction`, `tool_kind`, `backend`,
`image`, `decision`, `typ`, `state`. Never a tenant, person, thread or run id,
and never an `iss` URL.

## LiteLLM

Every model call carries LiteLLM `metadata: {app, tenancy}` and nothing else:
`app` is the registry name and `tenancy` a keyed tag (`tm<v>_` + 32 hex of
HMAC-SHA256 under the runtime-only secret `runtime/telemetry/tenancy-tag`).
Create the secret once with `artctl tenancy-tag init` and rotate it with
`artctl tenancy-tag rotate` (both with an operator's `OPENBAO_ADDR` and
`OPENBAO_TOKEN`; the value is never printed). Only the runtime's own OpenBao
policy (`deploy/openbao/runtime-policy.hcl`) may read it; no app policy names
it. If the secret or an app's configured model key cannot be read, the model
call is refused (`model_key_unavailable`).

Secrets are cached for 5 minutes and used for at most 15 minutes after their
last successful read. **A first read that fails, with nothing cached, ends the
run** at its first model step with stop reason `model_key_unavailable`: the
refusal is terminal and is not retried, as the contract requires (no call
without metadata, no fallback key). An OpenBao outage longer than 15 minutes
does the same to every run. Watch `agentruntime.model.errors{kind="key_unavailable"}`
and `agentruntime.dependency.errors{kind="openbao"}`.

LiteLLM's error answers are never kept: a failed call's error carries the HTTP
status and its class only, never the response body, which for a refused key
(401, 403) can echo the key's last characters and its hash.

### The legacy label

Runs started through the legacy run-token `SendMessage` (no issuer entry)
carry the reserved app label `legacy`: they use the deployment key and compute
their tenancy tag with app `legacy`. No issuer entry may be named `legacy` or
`unknown`; both are reserved.
The path, and with it the label, goes away with R3 Task 12. No metric is ever
recorded with an empty `app`.

**Production requirement:** LiteLLM is inside the trust boundary; its database
(SpendLogs) holds the metadata. A deployment must configure **no**
`success_callback` or `failure_callback` that sends data outside LiteLLM's own
database. `scripts/litellm_callbacks_check.sh` checks a running LiteLLM's
`/active/callbacks` read-only, with `LITELLM_URL` and `LITELLM_API_KEY` from the
environment (the key is never printed).
