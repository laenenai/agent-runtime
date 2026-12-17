# Observability: traces, metrics, logs, correlation — design

- **Date:** 2026-12-17
- **Status:** DRAFT for the product owner. The Kin boundary addendum (§4.8) is agreed by the Kin lead, subject to the owner approving this design · plan: `docs/superpowers/plans/2026-12-17-observability.md`
- **Builds on:** Kin's observability (`rust-actor` `docs/observability.md`: one `ALLOWED_KEYS` list dropped at every sink, OpenObserve in the `observe` compose profile), design §18 ("OpenTelemetry traces propagated across Restate steps, NATS messages and sandbox commands"), contract kin-skills-v1 (§2.9 `mjti`, §2.10 audit line), the Kin privacy rules (no raw Kin thread id in telemetry)

## 1. Why

Today the runtime logs with `slog` and its run events and audit records carry `run_id`. Nothing links a caller's request, the gateway, the Restate steps, the model calls, the tool calls and the sandbox commands of one run; there are no traces and no metrics. Before R3 adds approvals, controls and continuations, every hop gets OpenTelemetry tracing and every event and audit record gets correlation and causation ids, so new features are traced from their first line.

## 2. Goals, non-goals, anti-goals

**Goals**
- One trace per request through gateway → Restate → run steps → model / tool / sandbox calls → NATS, in W3C trace context.
- `event_id`, `correlation_id` and `causation_id` on every run event and audit record; `trace_id` beside them.
- A small, fixed set of metrics for runs, model calls, tool calls, sandboxes, approvals and refusals.
- Logs carry `trace_id`, `span_id` and `correlation_id`.
- Exported over OTLP/HTTP. In dev, straight to the OpenObserve Kin's compose already runs, so a Kin request and our run land in one place and line up by trace and by `correlation_id` (= `mjti`). In production, any OTLP endpoint; OpenObserve is the shared choice.

**Non-goals**
- Profiling, continuous or per-request.
- Telemetry from inside the sandbox (untrusted code, no network).
- Per-tenant dashboards or alerting rules (operations work, later).
- Cost metering (the contract has no cost limit until the runtime meters cost).

**Anti-goals: failure even if it "works"**
- Content in telemetry: prompts, model output, tool arguments or results, file names or contents, ctx values, labels' compartments.
- Credentials or links in telemetry: tokens, presigned URLs, POST policies, keys, `Authorization` headers, `url.full` of a presigned request.
- Kin's raw thread id in any span, log, metric or error; only the derived `kt_` id.
- **Any tenant, thread, run-owner, person or organisation id in any attribute, span, log field or metric label** (raw Kin thread ids, Kin `sub`, tenant ids, legacy client-chosen thread ids included). Allowed instead: the derived `kt_` thread key, runtime-generated run ids, and the pseudonymous `tenant_ref` (§4.5).
- Ids of any kind as **metric labels**.
- An inbound malformed or oversized `traceparent`/`tracestate` causing an error, a log line with its raw value, or `tracestate` crossing the Kin boundary.
- A caller (Kin or any client) controlling our sampling or becoming the trusted parent of our traces.
- The sandbox receiving trace headers.

## 3. Approaches considered

| | Approach | Verdict |
|---|---|---|
| **A** | **OTel Go SDK + OTLP/HTTP direct to the backend (OpenObserve); W3C trace context on every hop; one attribute allow-list enforced at every sink** | **Chosen**: standard, vendor-neutral; Restate and agentgateway already speak it; the same backend and allow-list approach as Kin |
| A′ | A with our own OTel collector in between | Not needed now: redaction happens in-process at every sink (the collector would only be a second filter), and OpenObserve accepts OTLP/HTTP directly. Revisit for tail-based sampling or fan-out to several backends |
| B | Correlation ids only (no tracing), carried in logs and events | Rejected: answers "which records belong together", not "where did the time go"; we'd add tracing later anyway |
| C | Vendor SDK (Datadog, Honeycomb) | Rejected: on-prem product; lock-in; A's OTLP reaches any of them |

## 4. Design

### 4.1 Setup: `internal/telemetry`
- `telemetry.Setup(ctx, Config) (shutdown func(context.Context) error, err)` in every binary (`apigw`, `runtime`, `sandboxd`, `toolsd`, `devissuer`, `bridge`).
- Configured by the standard `OTEL_*` env (`OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_PROTOCOL`, `OTEL_EXPORTER_OTLP_CERTIFICATE`, `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE`/`_KEY`, `OTEL_TRACES_SAMPLER_ARG`). No endpoint set → no-op providers (tests and plain dev are unaffected).
- Resource: `service.name` = `agent-runtime-<binary>`, `service.version`, `deployment.environment.name` (`RUNTIME_ENV`), `agentruntime.deployment_id`. No tenant in the resource.
- **One allow-list, enforced at every sink** (mirroring Kin's `ALLOWED_KEYS`): OTLP spans, OTLP logs, metric labels and the stdout JSON log. A key not on the list (§4.5) is dropped, and each drop increments `agentruntime.telemetry.redacted{signal}` (spans, logs, metrics), so an unexpected field is visible without its value. Span events are dropped except `exception` with only `exception.type`; status descriptions become a fixed string. Libraries (otelhttp, otelconnect) add `url.full`, `http.request.header.*` and error texts; the sink filter is what guarantees none of it leaves. OTLP headers (they carry the backend credential) are never logged.
- Export never blocks the work: bounded batch queues; a full queue drops and counts.

### 4.2 Propagation, hop by hop

| Hop | How | Trust |
|---|---|---|
| Client/Kin → apigw (Connect) | `connectrpc.com/otelconnect` interceptor, **default (untrusted remote)**: a new root span per request with a **link** to the inbound `traceparent`. Before that, a bounding filter: a `traceparent` that is not exactly the W3C format (55 chars, version `00`, non-zero ids) or any `tracestate` over 512 bytes / 32 members is **dropped silently** (no error, never logged raw, counted in `agentruntime.telemetry.redacted{signal="context"}`); from Kin, `tracestate` is dropped always | Inbound context never becomes our parent; our sampler decides |
| apigw/runtime → Restate ingress | `otelhttp` transport on `restatex.Ingress.HC` injects `traceparent` | internal |
| Restate → our handlers, handler → handler | **Native.** Restate server 1.8 propagates W3C trace context on invocations; Go SDK 1.2.1's `server.Restate.handler` extracts it (`propagation.TraceContext`) into the handler context. Restate emits its own invocation spans when `RESTATE_TRACING_ENDPOINT` is set. Our spans in handlers are children of Restate's | internal |
| Run → model (LiteLLM) | `otelhttp` transport on the LLM client, span `llm.chat`; `traceparent` sent so the operator's LiteLLM (OTel callback) can join | internal (our infra) |
| Run → MCP tools via agentgateway | `otelhttp` on the MCP transport; agentgateway's own tracing exports to the same OTLP endpoint where it can. **Outside** connections (§12d `operator: outside`, R7) get `traceparent`/`tracestate` **stripped** at agentgateway | internal; outside services see no trace ids |
| Run → Kin (call tokens) | `otelhttp` on `kinclient`; `traceparent` sent, **no `tracestate`**, Kin links (§4.8) | cross-boundary link |
| SandboxSession → sandboxd (NATS) | `traceparent` in NATS message headers (`natsx` carrier); sandboxd extracts and makes it the parent | internal |
| sandboxd → envd | **No trace headers.** sandboxd spans `sandbox.exec` etc. around the call; the request into the sandbox carries none | sandbox is untrusted |
| Run events, audit (JetStream) | `traceparent` in the message headers, and `trace_id` in the body (§4.3) | internal |

**Replays.** A Restate replay re-runs handler code; journaled steps are not re-executed. Spans are created per attempt; `agentruntime.attempt` distinguishes them. Ids that must be stable (`event_id`) come from `restate.UUID(ctx)`, which is deterministic per invocation, never from `crypto/rand`.

### 4.3 Correlation and causation

New fields on `events.Event` (JSON names):

| Field | JSON | Value |
|---|---|---|
| `EventID` | `event_id` | `restate.UUID(ctx)`, drawn **outside** `restate.Run`, before the publish step: identical across replays, so a client deduplicates on it |
| `CorrelationID` | `correlation_id` | Kin thread: the run's **`mjti`**; legacy run: the **`run_id`** |
| `CausationID` | `causation_id` | the `event_id` of the event that directly caused this one; for `RUN_STARTED`: the `mjti` (Kin) or the run id (legacy); for an event caused by a Kin-signed command (approval, control, cancel, shred; R3 on): the command's `jti`, on both sides |
| `TraceID` | `trace_id` | hex trace id of the span that published it; empty when tracing is off |

Causation chain in a run: `RUN_STARTED` ← cause; `STEP_STARTED` ← previous step's `STEP_FINISHED` (or `RUN_STARTED`); `TOOL_CALL_START` ← its step's `STEP_STARTED`; `TOOL_CALL_RESULT` ← its `TOOL_CALL_START`; `RUN_FINISHED`/`RUN_ERROR` ← the last event.

**Same keys as Kin.** `correlation_id` and `causation_id` are exactly Kin's key names (`crates/kin-observe/src/allow.rs`). Kin keeps its own per-request id under a separate key; for calls from the runtime it sets `correlation_id` = the call token's `mjti`, so one query on `correlation_id` returns both sides of a run.

**Why `mjti` for Kin threads.** It already exists on both sides: Kin records every message token it signs (§2.9) and audits every call by `mjti` (§2.10); every call token we send carries it. One opaque id then joins Kin's audit, our run, our events and our audit, without sharing a trace backend. It is not secret (it is a token id, not a token) and carries no personal data. **Why `run_id` for legacy runs:** the legacy run token's `jti` is per token, not per request chain, and the legacy path goes away in R2; `run_id` exists for every run and is already the audit key.

Audit records (`audit.RunRecord`, the input record, `audit.ControlRecord`) gain `event_id`, `correlation_id`, `causation_id`, `trace_id` with the same meanings. `event_id` for a run record is `run/<run_id>`, matching its existing `Nats-Msg-Id`, so deduplication and the id agree.

Non-run operations (`CreateThread`, `UpdateThreadSettings`, `ApplyKinControl`): no correlation id; their audit records carry `causation_id` = the signed command's `jti` where it has one, and `trace_id`.

### 4.4 Spans

| Span | Where | Kind |
|---|---|---|
| `<package.Service>/<Method>` (otelconnect's names) | apigw | server |
| `run` | `RunWorkflow.Run` | internal |
| `run.step` | each loop step | internal |
| `llm.chat` | model call | client |
| `tool.call` | each tool call | internal |
| `mcp.call` | MCP request | client |
| `kin.call` | Kin RPC (`GetThreadSettings`, later more) | client |
| `kinauth.verify` | verifying a Kin-signed object | internal |
| `inputfetch.get` | presigned GET at intake | client |
| `sandbox.ensure`, `sandbox.exec`, `sandbox.archive` | SandboxSession and sandboxd | internal / server |
| `audit.publish`, `events.publish` | JetStream publish | producer |

### 4.5 Attribute allow-list

Only these keys leave the process (anything else is dropped by the processor):

- Shared with Kin, unprefixed so one OpenObserve query spans both systems: `correlation_id`, `causation_id`.
- Ours: `agentruntime.run_id`, `agentruntime.thread` (the `kt_` key only; omitted for legacy threads, whose ids are client-chosen), `tenant_ref` (below), `agentruntime.step`, `agentruntime.attempt`, `agentruntime.tool.name`, `agentruntime.tool.kind`, `agentruntime.model`, `agentruntime.model_class`, `agentruntime.outcome`, `agentruntime.stop_reason`, `agentruntime.label.level` (level only, no compartments), `agentruntime.image`, `agentruntime.sandbox.backend`, `agentruntime.node`, `agentruntime.kin.typ`, `agentruntime.refusal` (a fixed reason code), `agentruntime.deployment_id`.
- **`tenant_ref`** (owner-optional, §6): for per-tenant operations only, a pseudonym `"tr_" + base64url(first 12 bytes of HMAC-SHA256(K_telemetry, tenant))`. Limits:
  1. **Spans and logs only, never a metric label.** The allow-list is per signal: `tenant_ref` is on the span and log lists and absent from the metric-label list, so a metric recorded with it loses the label and counts a redaction.
  2. **Its own key.** `K_telemetry` is a dedicated key in our OpenBao (a key file only in dev), sharing no material with any other HMAC or signing key (not `K_tenant` of §12e, not the token keys). It is rotatable. Rotation deliberately breaks linkage to older telemetry.
  3. **Pseudonymous, not anonymous.** Whoever holds the key can recompute a tenant's ref, so the key is a secret and every read of it is audited. Telemetry retention is bounded and stated: 30 days in dev; in production the operator's setting, documented in the runbook.
  4. **Erasure.** On `offboard_tenant` nothing in telemetry needs scrubbing. The ref links a tenant's telemetry only within the retention window, or until the key rotates, and telemetry holds no raw tenant id to delete.
  
  Without a configured key (tests, dev by default) the attribute is simply omitted. Kin does not adopt it: Kin's telemetry carries no tenant reference of any kind.
- Standard: `rpc.system`, `rpc.service`, `rpc.method`, `rpc.connect_rpc.error_code`, `http.request.method`, `http.response.status_code`, `server.address` (host only; never a path or query), `error.type`, `exception.type`, `messaging.system`, `messaging.operation.type`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.request.model`.
- Never: any tenant, person (`sub`), organisation or raw thread id key (`tenant`, `agentruntime.tenant`, `user`, `sub`, `owner`, `thread_id`), `url.full`, `url.path`, `url.query`, `http.request.header.*`, `http.response.header.*`, `messaging.destination.name` (NATS subjects contain run and thread ids, allowed above as their own attributes), `exception.message`, `exception.stacktrace`, `db.*`.

### 4.6 Metrics

Names in OTel style (dots; the Prometheus exporter renders underscores), **no ids as labels**; labels are bounded enums only.

| Metric | Type, unit | Labels |
|---|---|---|
| `agentruntime.runs` | counter | `outcome` (final, stopped, limit_steps, limit_time, failed, cancelled), `kin` (true/false) |
| `agentruntime.run.duration` | histogram, s | `outcome` |
| `agentruntime.model.calls` | counter | `model` (configured alias set), `model_class`, `outcome` |
| `agentruntime.model.duration` | histogram, s | `model_class` |
| `agentruntime.model.tokens` | counter | `model_class`, `direction` (input/output) |
| `agentruntime.tool.calls` | counter | `tool_kind` (sandbox, mcp, builtin, kin_data), `outcome` |
| `agentruntime.sandbox.start.duration` | histogram, s | `backend`, `image` |
| `agentruntime.approvals` | counter | `decision` (approved, rejected, expired) |
| `agentruntime.kin.refusals` | counter | `typ`, `reason` (fixed codes) |
| `agentruntime.input.fetch.bytes` | histogram, By | — |
| `agentruntime.telemetry.redacted` | counter | `signal` (spans, logs, metrics) |

### 4.7 Logs
- A `slog` handler wrapper (`telemetry.NewLogHandler(next)`) adds `trace_id`, `span_id` and `correlation_id` from the context to every record. stdout JSON stays the primary sink.
- OTLP log export through the `otelslog` bridge, behind `OTEL_LOGS_EXPORTER=otlp`, filtered by the same allow-list plus the log keys `run`, `node`, `err`, `tenant_ref` and `kt`. Existing log calls that use `tenant` or a raw `thread` are changed at the call site to `tenant_ref` / `kt` or lose the field; at the sink an unlisted key is dropped and counted.
- Existing log calls already carry no content (house rule); the wrapper adds ids only.

### 4.8 Sampling and the Kin boundary
- Sampler: `ParentBased(TraceIDRatioBased(r))`, `r` from `OTEL_TRACES_SAMPLER_ARG` (dev 1.0; production default 0.1). Parent-based applies only to **internal** parents (Restate, NATS); at the gateway every request is a new root (§4.2) with a link to whatever the caller sent.
- Errors: a run ending `failed` or `model_misbehaved` sets the span status to error.
- **Kin boundary (contract addendum; agreed by the Kin lead, subject to the owner):**
  - Both sides send `traceparent` on every call across the boundary (Kin → runtime: `CreateThread`, `UpdateThreadSettings`, `SendMessage`, `Approve`, `ApplyKinControl`, `PutConnection`, `ConfirmConnect`, `RunJob`; runtime → Kin: every call-token call and `LandRun`). **`tracestate` is never sent across the boundary**, and a received one is dropped.
  - The receiver validates `traceparent` strictly (W3C format, version `00`, non-zero ids); a malformed or oversized value is dropped silently: never an error, never logged raw.
  - A valid `traceparent` is recorded as a **span link**, never a parent, and never influences sampling.
  - Correlation across the boundary is the run's `mjti`, as the attribute `correlation_id` on both sides; for an event caused by a Kin-signed command, `causation_id` is the command's `jti` on both sides.
  - Neither side returns trace data beyond the opaque `trace_id` in run events.
  - In development both sides export to the same OpenObserve, told apart by `service.name`.

### 4.9 Dev and production
- **Dev: export straight to Kin's OpenObserve.** One instance for both systems: start it in the rust-actor repo with `docker compose --profile observe up -d openobserve` (image `public.ecr.aws/zinclabs/openobserve:v1.2.0`, `127.0.0.1:15080`). No second OpenObserve and no collector in our compose.
  - Endpoint and auth from env, exactly as Kin's `deploy/observe/verify.sh` does: `OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:15080/api/default` (a base; the SDK appends `/v1/traces`, `/v1/logs`, `/v1/metrics`), `OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`, `OTEL_EXPORTER_OTLP_HEADERS=Authorization=Basic <base64(email:password)>`. `scripts/dev.sh` builds the header from `OPENOBSERVE_ROOT_USER_EMAIL` / `OPENOBSERVE_ROOT_PASSWORD` (Kin's dev defaults; not secrets, never used outside a developer's machine). No credential is written to the repo.
  - Telemetry is off unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set; `dev.sh` sets it only when OpenObserve answers on 15080.
  - Separation from Kin's signals: `service.name` = `agent-runtime-apigw`, `agent-runtime-runtime`, `agent-runtime-sandboxd`, `agent-runtime-toolsd`, `agent-runtime-devissuer`, `agent-runtime-bridge`; resource `agentruntime.deployment_id` (`agent-runtime:dev`) and `deployment.environment.name`.
  - Restate (`RESTATE_TRACING_ENDPOINT`) and agentgateway export to the same endpoint if they accept OTLP/HTTP with headers; if one of them only speaks gRPC or cannot send the auth header, its own spans stay off in dev (ours still nest correctly via `traceparent`). The builder records which.
  - `mise run observe:verify` (runtime side): with OpenObserve up, run the dev stack, send one Kin-style `SendMessage` through the dev issuer (`artctl` or a small script), then query OpenObserve's `_search` API: the trace exists with `apigw`, `run`, `run.step` and `llm.chat` spans of our `service.name`s, every event's `correlation_id` equals the token's `jti`, and no `MUST_NEVER_APPEAR` key or canary value reached any stream. The `MUST_NEVER_APPEAR` and `MUST_APPEAR` lists are Go constants shared with the canary test, so the verifier cannot drift from the tests (Kin's pattern).
- **Production:** any OTLP endpoint (OpenObserve is the shared choice): OTLP/HTTP over **TLS**, credentials via `OTEL_EXPORTER_OTLP_HEADERS` from a secret file or a client certificate (`OTEL_EXPORTER_OTLP_CERTIFICATE`, `_CLIENT_CERTIFICATE`, `_CLIENT_KEY`). `RUNTIME_ENV=production` refuses a plain-`http` endpoint that is not loopback (same rule as the JWKS and Kin endpoints). The header value is held as a secret and never logged.

## 5. Decisions

1. `correlation_id` = `mjti` (Kin threads) / `run_id` (legacy); rationale in §4.3.
2. Inbound trace context is a link, never a parent (gateway and Kin boundary).
3. No trace headers into the sandbox; no trace headers to outside MCP services.
4. One allow-list, enforced at every sink (spans, logs, metric labels, stdout), with a redaction counter, mirroring Kin.
6. Dev exports straight to Kin's OpenObserve; no collector of our own until a real need appears.
7. No tenant, thread, owner, person or organisation id in telemetry; only `kt_`, run ids and the optional `tenant_ref`.
8. Inbound trace context is bounded; `tracestate` never crosses the Kin boundary.

The dev issuer moves from `127.0.0.1:18090` to `127.0.0.1:18095` (plan Task 7), because Kin's own dev server uses 18090.
5. `event_id` is deterministic per invocation (`restate.UUID`), so replays don't mint new ids.

## 6. Open points
- **`tenant_ref` (owner decision):** a pseudonymous per-tenant attribute (spans and logs only, its own rotatable key, audited key access, bounded retention; §4.5) lets operators group one tenant's traces without exposing the tenant id. It is a design choice we can drop: without it, telemetry carries no tenant dimension at all. Kin will not adopt it.
- Whether Restate 1.8.1 and agentgateway v1.8.1 can export OTLP/HTTP with a Basic auth header to OpenObserve directly (otherwise their spans stay off in dev, or a collector becomes the justified exception).

## 7. Left to the builder
- Batch queue sizes (Kin uses 2048 / 512).
- Histogram bucket boundaries.
- Whether `sandboxd` creates its spans as children of the NATS-propagated context or links when the session's trace was not sampled (parent-based suffices).
- `toolsd` instrumentation beyond setup (its handlers are thin).
