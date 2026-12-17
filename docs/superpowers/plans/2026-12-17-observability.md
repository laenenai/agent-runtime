# Observability Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** OpenTelemetry traces, metrics and trace-aware logs across the runtime, plus `event_id` / `correlation_id` / `causation_id` / `trace_id` on every run event and audit record, with an attribute allow-list enforced at export.

**Architecture:** A new `internal/telemetry` package sets up OTLP providers from `OTEL_*` env and wraps the span exporter in an allow-list processor. Each hop propagates W3C trace context (otelconnect at the gateway as an untrusted root with a link, otelhttp on outgoing HTTP, NATS headers to sandboxd, Restate natively), except into the sandbox. Correlation ids live on `events.Event` and audit records; `event_id` comes from `restate.UUID` so replays keep it.

**Tech Stack:** Go, `go.opentelemetry.io/otel` (already v1.47.0 indirect; becomes direct), `go.opentelemetry.io/otel/sdk`, OTLP/HTTP exporters (`otlptracehttp`, `otlpmetrichttp`, `otlploghttp`) direct to OpenObserve in dev, `go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp` (v0.69.0 indirect today), `go.opentelemetry.io/contrib/bridges/otelslog`, `connectrpc.com/otelconnect`, Restate Go SDK v1.2.1, NATS, OpenObserve v1.2.0 (Kin's `observe` compose profile, `127.0.0.1:15080`) in dev.

**Spec:** `docs/specs/2026-12-17-observability-design.md`

## Global Constraints

- New modules pinned to a release at least 2 weeks old, compatible with `go.opentelemetry.io/otel v1.47.0`; record each in the commit message. No other new dependencies.
- No content, credentials, links, file names, ctx values or Kin's raw thread id in any span, log, metric or error (spec §2 anti-goals). Kin threads appear only as the `kt_` id.
- One attribute allow-list (spec §4.5) enforced at every sink (OTLP spans, OTLP logs, metric labels, stdout JSON), each drop counted in `agentruntime.telemetry.redacted{signal}`; `correlation_id` and `causation_id` are unprefixed to match Kin's keys.
- Endpoint and credentials only from env (`OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_HEADERS`); no credential in the repo; the headers value is never logged.
- `service.name` = `agent-runtime-<binary>`; resource `agentruntime.deployment_id`.
- Metrics: the names, units and label sets of spec §4.6 exactly; no ids as labels.
- `OTEL_EXPORTER_OTLP_ENDPOINT` unset → no-op providers; every existing test passes unchanged.
- `RUNTIME_ENV=production` refuses a plain-`http` OTLP endpoint that is not loopback (127.0.0.1, ::1, localhost).
- Inbound trace context at the gateway and from Kin is a **link**, never a parent.
- No `traceparent`/`tracestate` header into envd (the sandbox).
- No tenant, thread, run-owner, person or organisation id in any attribute, span, log field or metric label. Allowed: the `kt_` thread key, run ids, and `tenant_ref` (spans and logs only, never a metric label; only when `K_telemetry` is configured; spec §4.5).
- Inbound `traceparent` is validated strictly and `tracestate` is bounded (≤ 512 bytes, ≤ 32 members); anything malformed or oversized is dropped silently, never an error and never logged raw. `tracestate` is never sent to Kin, and is dropped when received from Kin.
- `causation_id` for an event caused by a Kin-signed command = the command's `jti` (from R3).
- The dev issuer's default port is `127.0.0.1:18095` (Kin's dev server owns 18090).
- `event_id` from `restate.UUID(ctx)`, drawn outside `restate.Run`/`RunVoid`.
- `correlation_id` = the run's `mjti` on Kin threads, the `run_id` otherwise.
- Go only through mise (`mise exec -- go test ...`); tests without `-short` before claiming a pass; `mise run check` green.
- Dev: no OpenObserve or collector of our own; use Kin's (`docker compose --profile observe up -d openobserve` in /Users/plaenen/Documents/github/rust-actor, `127.0.0.1:15080`, org `default`). Never stop or reset it, and never touch Kin's other services. Never use ports 5432, 8080, 8090–8093, 8190, 8191, 8290, 8490, 8498, 8499, 18192, 18292, 18392.

## Review Focus

1. A library adding `url.full` / headers / `exception.message` to a span (otelhttp on a presigned GET, otelconnect on an error): the exported span must not carry them. Test: Task 1 `TestAllowListDropsForbidden`, Task 8 canary test.
2. A client sending a `traceparent` with sampled=1 to force sampling, or to graft our spans under its trace: our span is a new root with a link; our sampler decides. Test: Task 4 `TestInboundTraceparentIsLink`.
3. A Restate replay of the run: events keep the same `event_id`; no duplicate ids. Test: Task 3 `TestEventIDStableAcrossReplay`.
4. Kin's raw thread id or a ctx value reaching an attribute through a log or span helper. Test: Task 8 canary test.
5. Tracing on but OpenObserve (or any OTLP backend) down: runs must not block or fail; exports drop. Test: Task 1 `TestExporterDownDoesNotBlock`.

---

## File Structure

| File | Responsibility |
|---|---|
| `internal/telemetry/setup.go` | `Setup`, `Config`, providers, resource, sampler, endpoint rule |
| `internal/telemetry/allowlist.go` | attribute keys, the allow-list, `MustAppear`/`MustNeverAppear` lists, the filtering span exporter, the redaction counter |
| `internal/telemetry/log.go` | slog handler wrapper; OTLP log bridge with the filter |
| `internal/telemetry/ctx.go` | correlation id in context: `WithCorrelation`, `CorrelationFrom` |
| `internal/telemetry/metrics.go` | the spec §4.6 instruments, `telemetry.Metrics()` |
| `internal/natsx/trace.go` | NATS header carrier: `InjectTrace(ctx, nats.Header)`, `ExtractTrace(ctx, nats.Header)` |
| `internal/events/event.go`, `jetstream.go` | new fields, header injection |
| `internal/audit/audit.go` | new fields on records |
| `internal/agent/*` | ids on events, run/step/tool/llm spans, metrics |
| `internal/apigw/server.go`, `cmd/*/main.go` | otelconnect, Setup per binary |
| `internal/restatex/ingress.go`, `internal/llm/client.go`, `internal/kinclient/client.go`, `internal/tools/mcp.go`, `internal/inputfetch` | otelhttp transports |
| `internal/sandbox/session/*`, `internal/sandbox/node/daemon.go` | NATS propagation, sandbox spans |
| `scripts/dev.sh`, `scripts/observe-verify.sh`, `mise.toml`, `deploy/dev/compose.yaml` (Restate env), `deploy/dev/agentgateway/config.tmpl.yaml` | dev export to Kin's OpenObserve, `mise run observe:verify` |
| `docs/runbooks/observability.md` | finding a run by correlation id |

---

### Task 1: `internal/telemetry` setup and the allow-list

**Files:**
- Create: `internal/telemetry/setup.go`, `internal/telemetry/allowlist.go`, `internal/telemetry/setup_test.go`, `internal/telemetry/allowlist_test.go`
- Modify: `go.mod`, `go.sum`

**Interfaces:**
- Produces:
  - `type Config struct { Service, Version, DeploymentID, Env string }`
  - `func Setup(ctx context.Context, cfg Config) (shutdown func(context.Context) error, err error)`: sets the global tracer, meter and propagator (`propagation.TraceContext{}` only, no baggage).
  - `func NewFilteringExporter(next sdktrace.SpanExporter) sdktrace.SpanExporter`
  - `const` attribute keys: `AttrRunID = "agentruntime.run_id"`, and the rest of spec §4.5's `agentruntime.*` keys as `Attr…` constants.
  - `type Signal int` (`SignalSpans`, `SignalLogs`, `SignalMetrics`) and `func Allowed(sig Signal, key string) bool`: one list with a per-signal column; `tenant_ref` is allowed for spans and logs only, and metric labels allow only the label names of spec §4.6.
  - `func TenantRef(tenant string) (string, bool)`: `"tr_" + base64url(HMAC-SHA256(K_telemetry, tenant)[:12])`, or `("", false)` when no key is configured. The key comes from `TELEMETRY_HMAC_KEY_FILE` (dev) or the OpenBao path in `TELEMETRY_HMAC_KEY_BAO` (production). It is a dedicated key, never shared with any other HMAC or signing key, and loaded once at startup.
  - `var MustNeverAppear = []string{"url.full", "url.path", "url.query", "http.request.header.authorization", "exception.message", "exception.stacktrace", "messaging.destination.name"}` and `var MustAppear = []string{AttrRunID, "correlation_id", "rpc.method"}`: shared by the canary test (Task 8) and the verifier (Task 7)
  - `AttrCorrelationID = "correlation_id"`, `AttrCausationID = "causation_id"` (unprefixed, Kin's keys)

- [ ] **Step 1: Write the failing tests.**
  - `TestAllowListDropsForbidden`: a span with `url.full`, `http.request.header.authorization`, `exception.message`, `messaging.destination.name`, `agentruntime.run_id` and `http.response.status_code`, exported through `NewFilteringExporter(tracetest.NewInMemoryExporter())`, has exactly the last two. Its events are dropped except `exception` with only `exception.type`, and its status description is `"error"` when the status is Error; `agentruntime.telemetry.redacted{signal="spans"}` increased by 4.
  - `TestTenantRef`: the same key and tenant give the same `tr_…` (19 chars); another key gives a different ref; with no key configured, `("", false)`.
  - `TestTenantRefNeverMetricLabel`: recording a metric with a `tenant_ref` label exports the point without that label and increments `redacted{signal="metrics"}`.
  - `TestRawIdKeysDropped`: `tenant`, `agentruntime.tenant`, `user`, `sub`, `owner` and `thread_id` are dropped on all three signals.
  - `TestSetupNoEndpointIsNoop`: with `OTEL_EXPORTER_OTLP_ENDPOINT` unset, the returned tracer provider records nothing and `shutdown` returns nil.
  - `TestHeadersNotLogged`: with `OTEL_EXPORTER_OTLP_HEADERS=Authorization=Basic Q0FOQVJZ`, setup with a captured slog handler and an unreachable endpoint logs nothing containing `Q0FOQVJZ`.
  - `TestProductionRefusesPlainHTTP`: `RUNTIME_ENV=production` with endpoint `http://collector:4318` → error; with `http://127.0.0.1:4318` and with `https://collector:4318` → ok.
  - `TestExporterDownDoesNotBlock`: the endpoint is a closed port; 100 spans ended in a loop finish in < 1 s, and shutdown with a 2 s context returns.
  - `TestSamplerParentBasedRatio`: `OTEL_TRACES_SAMPLER_ARG=0` drops a root span, while a child of a sampled remote parent created through `trace.ContextWithRemoteSpanContext` is sampled.

- [ ] **Step 2:** `mise exec -- go test ./internal/telemetry/ -count=1`. Expected: FAIL (package missing).
- [ ] **Step 3: Implement `Setup` and `NewFilteringExporter`.**
  - Use the HTTP/protobuf OTLP exporters, a batch span processor, and `sdktrace.ParentBased(sdktrace.TraceIDRatioBased(r))` with `r` from `OTEL_TRACES_SAMPLER_ARG` (default 1.0 outside production, 0.1 in production).
  - The resource is per spec §4.1.
  - The filter copies each `ReadOnlySpan` into a `tracetest.SpanStub` with filtered attributes, events and status, then calls `next.ExportSpans`.
- [ ] **Step 4:** Run the tests again. Expected: PASS. Then `mise run lint`.
- [ ] **Step 5: Commit** `feat(telemetry): OTLP setup with an attribute allow-list enforced at export`.

### Task 2: correlation context and trace-aware logs

**Files:**
- Create: `internal/telemetry/ctx.go`, `internal/telemetry/log.go`, `internal/telemetry/log_test.go`

**Interfaces:**
- Consumes: `Allowed` (Task 1).
- Produces:
  - `func WithCorrelation(ctx context.Context, id string) context.Context`
  - `func CorrelationFrom(ctx context.Context) string`
  - `func NewLogHandler(next slog.Handler) slog.Handler`: adds `trace_id`, `span_id` and `correlation_id` when present.
  - `func InstallLogger(service string)`: sets `slog.Default` to JSON on stdout wrapped by `NewLogHandler`, plus the `otelslog` bridge filtered by `Allowed(SignalLogs, …)` (which includes the log keys `run`, `node`, `err`, `tenant_ref` and `kt`) when `OTEL_LOGS_EXPORTER=otlp`.
  - The existing `slog` call sites that log `tenant` or a raw `thread` (grep `"tenant"` and `"thread"` across `internal/` and `cmd/`) change to `tenant_ref` (via `TenantRef`, only when configured) and `kt` (the `kt_` key, only for Kin threads), or drop the field.

- [ ] **Step 1: Write the failing tests.**
  - `TestLogHandlerAddsIDs`: a record logged with a context holding a sampled span and correlation `"mjti-1"` has `trace_id` (32 hex), `span_id` (16 hex) and `correlation_id="mjti-1"`.
  - `TestLogHandlerNoSpan`: without them, none of the three keys appear.
  - `TestOTLPLogFilter`: an attribute `prompt="secret"` is not in the exported record, and `run` is.
  - `TestNoTenantInLogCallSites`: a grep-style test over `internal/` and `cmd/` that fails if a `slog` call passes the key `"tenant"`, `"user"`, `"sub"` or `"thread"`.
  - `TestStdoutLogFilter`: the stdout JSON handler drops `prompt` the same way and counts it under `signal="logs"` (one list, every sink).
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement as specified.
- [ ] **Step 4:** Run them. Expected: PASS. Then lint.
- [ ] **Step 5: Commit** `feat(telemetry): correlation context and trace-aware slog`.

### Task 3: ids on events and audit records

**Files:**
- Modify: `internal/events/event.go`, `internal/events/jetstream.go`, `internal/audit/audit.go`, `internal/agent/run.go` (only the `publish` helper and the event-building sites), `internal/agent/audit.go`, `internal/agent/approval.go` (the one direct publish), `internal/agent/controls.go` and `modelstep.go` (their publish sites)
- Create: `internal/natsx/trace.go`, `internal/natsx/trace_test.go`, `internal/events/ids_test.go`
- Test: `internal/agent/events_ids_integration_test.go`

**Avoid conflicts with:** Task 5 also edits `internal/agent/run.go`; run Task 5 after this one.

**Interfaces:**
- Consumes: `CorrelationFrom` (Task 2).
- Produces:
  - `events.Event` fields `EventID string \`json:"event_id"\``, `CorrelationID string \`json:"correlation_id,omitempty"\``, `CausationID string \`json:"causation_id,omitempty"\``, `TraceID string \`json:"trace_id,omitempty"\``.
  - The same four on `audit.RunRecord`, the input record and `audit.ControlRecord`, with the same JSON names. The run record's `event_id` = `"run/" + runID`.
  - `func natsx.InjectTrace(ctx context.Context, h nats.Header)` and `func natsx.ExtractTrace(ctx context.Context, h nats.Header) context.Context`.
  - The publisher sends `traceparent` in the JetStream message headers.
  - In `internal/agent`: `func (d *durableRun) nextEvent(t events.Type, cause string) events.Event`, which draws `EventID` from `restate.UUID(ctx)` outside any Run step and sets `CorrelationID` (the `mjti` for Kin threads, else the run id) and `CausationID`. The run keeps `lastEventID` for the chain of spec §4.3.

- [ ] **Step 1: Write the failing tests.**
  - `TestEventJSONFields` (events): the four fields marshal under the JSON names above, and empty ones are omitted except `event_id`.
  - `TestInjectExtractTrace` (natsx): a sampled span's context round-trips through `nats.Header`; `ExtractTrace` on empty headers returns the input context unchanged.
  - `TestEventIDStableAcrossReplay` (agent, Restate testenv): a run interrupted and replayed (use the existing crash or replay harness in internal/agent tests) publishes events whose `event_id`s are unique within the run, and a re-published step event has the same `event_id` as its first attempt.
  - `TestCausationChain` (agent): `RUN_STARTED.causation_id` == the mjti on a Kin thread (or the run id on a legacy one); the first `STEP_STARTED.causation_id` == `RUN_STARTED.event_id`; `TOOL_CALL_RESULT.causation_id` == its `TOOL_CALL_START.event_id`; every event's `correlation_id` is the mjti (Kin) or the run id (legacy).
  - `TestAuditRecordIDs` (agent): the run record has `event_id="run/<run_id>"` and the same `correlation_id`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement. The Kin thread's `mjti` is on the run input (task 9's `MessageIAT`/token fields; add `MJTI string` to `RunInput` if it is not there yet, set by `kinSend` from `token.JTI`).
- [ ] **Step 4:** `mise exec -- go test ./internal/events/ ./internal/natsx/ ./internal/audit/ ./internal/agent/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(events): event, correlation and causation ids on events and audit records`.

### Task 4: the gateway, the Restate ingress, Kin and the binaries

**Files:**
- Modify: `internal/apigw/server.go` (interceptor list), `internal/restatex/ingress.go` (default client), `internal/kinclient/client.go` (default transport), `internal/inputfetch/*` (client transport, span `inputfetch.get`), `cmd/apigw/main.go`, `cmd/runtime/main.go`, `cmd/sandboxd/main.go`, `cmd/toolsd/main.go`, `cmd/devissuer/main.go`, `cmd/bridge/main.go`, `go.mod`
- Test: `internal/apigw/telemetry_test.go`, `internal/restatex/ingress_test.go`, `internal/inputfetch/telemetry_test.go`

**Avoid conflicts with:** Task 6 also touches `cmd/sandboxd/main.go`. This task adds only the `telemetry.Setup` and `InstallLogger` lines there; Task 6 adds none.

**Interfaces:**
- Consumes: `Setup`, `InstallLogger`, `WithCorrelation` (Tasks 1–2).
- Produces:
  - Every binary calls `telemetry.Setup(ctx, telemetry.Config{Service: "agent-runtime-<binary>", ...})` and `defer shutdown`.
  - apigw adds `otelconnect.NewInterceptor()` (default options: untrusted remote) before the auth interceptor.
  - `kinSend` sets `WithCorrelation(ctx, token.JTI)`.
  - Outgoing HTTP clients use `otelhttp.NewTransport`, with span names `kin.call` and `inputfetch.get`.

- [ ] **Step 1: Write the failing tests.**
  - `TestInboundTraceparentIsLink` (apigw, in-memory exporter installed through a test hook in telemetry): a SendMessage with `traceparent: 00-<T>-<S>-01` produces a server span whose trace id != T and whose `Links` contain (T, S).
  - `TestIngressCarriesTraceparent` (restatex): an httptest ingress receives a `traceparent` whose trace id equals the caller span's.
  - `TestPresignedURLNotInSpans` (inputfetch): a fetch of `https://bucket.example/obj?X-Amz-Signature=canary` exports spans in which no attribute value contains `canary` or `X-Amz`.
  - `TestKinCallSpan` (kinclient, with kinfake): the call produces a `kin.call` client span; the fake receives a `traceparent` and **no `tracestate`**, even with a `tracestate` in the caller's context.
  - `TestInboundTraceContextBounded` (apigw), table-driven, each a SendMessage that must succeed normally:
    - `traceparent` of `00-zz…` (bad hex), version `ff`, all-zero trace id, 56 chars, and 4 KB of junk: each yields a root span with **no** link, no error, and no log record containing the raw value;
    - `tracestate` of 513 bytes or 33 members: dropped, and the span has no link from it;
    - a valid `traceparent` plus a `tracestate` on a Kin-authenticated call: a link to the traceparent, and the `tracestate` is not propagated to any outgoing call (assert on the ingress test server's request).
    
    Each drop increments `redacted{signal="context"}`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement as specified.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/apigw/ ./internal/restatex/ ./internal/inputfetch/ ./internal/kinclient/ ./cmd/... -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(telemetry): trace the gateway, Restate ingress, Kin calls and input fetch`.

### Task 5: run spans, model and tool calls, metrics

**Files:**
- Create: `internal/telemetry/metrics.go`, `internal/telemetry/metrics_test.go`, `internal/agent/telemetry_integration_test.go`
- Modify: `internal/agent/run.go`, `internal/agent/loop.go`, `internal/agent/modelstep.go`, `internal/llm/client.go`, `internal/tools/mcp.go`

**Avoid conflicts with:** Task 3 (`run.go`); start after it is merged.

**Interfaces:**
- Consumes: `nextEvent`, `CorrelationFrom`, the attribute constants.
- Produces:
  - `func telemetry.Metrics() *Instruments`, a struct with one field per spec §4.6 metric (`Runs`, `RunDuration`, `ModelCalls`, `ModelDuration`, `ModelTokens`, `ToolCalls`, `SandboxStart`, `Approvals`, `KinRefusals`, `InputFetchBytes`).
  - Spans `run`, `run.step`, `llm.chat`, `tool.call` and `mcp.call`, with the spec §4.5 attributes.

- [ ] **Step 1: Write the failing tests.**
  - `TestMetricNamesAndLabels`: a manual reader collects exactly the names and units of spec §4.6. Recording with a label outside the listed sets is impossible through the `Instruments` methods (typed label arguments).
  - `TestRunSpanTree` (agent, scripted LLM, in-memory exporter): one `run` span; under it a `run.step` per step, `llm.chat` under the step, and `tool.call` under the step for a tool call. The run span has `agentruntime.run_id`, `agentruntime.outcome=final`, and `correlation_id` equal to the event correlation id.
  - `TestRunSpanNoContent`: the user message is `"CANARY-PROMPT-7"` and a tool argument is `"CANARY-ARG-7"`; no exported span attribute, event or status contains either.
  - `TestRunMetrics`: after one run, `agentruntime.runs{outcome="final",kin="false"}` == 1 and `agentruntime.model.calls` equals the scripted call count.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
  - Spans start in the handler context, never inside `restate.Run`. Each carries `agentruntime.attempt` from Restate's invocation attempt.
  - The LLM client uses an `otelhttp` transport with span name `llm.chat`, and adds `gen_ai.usage.*` from the response.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/telemetry/ ./internal/agent/ ./internal/llm/ ./internal/tools/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(agent): run, step, model and tool spans; runtime metrics`.

### Task 6: sandbox propagation and spans

**Files:**
- Modify: `internal/sandbox/session/session.go`, `internal/sandbox/node/daemon.go`, `internal/sandbox/envd/client.go`
- Test: `internal/sandbox/node/telemetry_test.go`, `internal/sandbox/envd/client_test.go`

**Interfaces:**
- Consumes: `natsx.InjectTrace`/`ExtractTrace` (Task 3), `telemetry.Metrics().SandboxStart`.
- Produces:
  - SandboxSession publishes commands with trace headers.
  - The daemon's handler extracts them and opens `sandbox.ensure`, `sandbox.exec` or `sandbox.archive` (server spans) with `agentruntime.node`, `agentruntime.sandbox.backend` and `agentruntime.image`.
  - `SandboxStart` is recorded per VM start.

- [ ] **Step 1: Write the failing tests.**
  - `TestDaemonSpanParentFromNATS`: a command published with a sampled parent yields a `sandbox.exec` span with that parent.
  - `TestEnvdRequestHasNoTraceHeaders`: with a sampled span in context, the request envd receives (httptest over the existing unix-socket harness) has no `traceparent`, `tracestate` or `baggage` header.
  - `TestSandboxSpanNoContent`: exec code `echo CANARY-CODE-9` → no exported attribute contains `CANARY`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement. The envd client's transport strips those three headers defensively, even if a caller adds them.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/sandbox/... -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(sandbox): trace sandbox commands over NATS; nothing into the sandbox`.

### Task 7: dev export to Kin's OpenObserve and `mise run observe:verify`

**Files:**
- Modify: `scripts/dev.sh`, `mise.toml` (task `observe:verify`), `deploy/dev/compose.yaml` (Restate tracing env only, if it can send the auth header), `deploy/dev/agentgateway/config.tmpl.yaml` (tracing block, same condition), `README.md` (one line)
- Create: `scripts/observe-verify.sh`, `docs/runbooks/observability.md`
- Modify (port rename): `cmd/devissuer/main.go` (`-addr` and `-issuer` defaults → `127.0.0.1:18095`), `cmd/devissuer/main_test.go`, `deploy/dev/kin-issuers.yaml` (`iss` and `jwks_url`), `scripts/dev.sh`, `docs/contracts/kin-skills-v1/conformance/runtime-reference.md`, and any test or doc that hard-codes 18090 for the dev issuer (grep `18090`; leave Kin's references alone)

**Interfaces:**
- Consumes: the env contract of Task 1; `telemetry.MustAppear` and `MustNeverAppear` (printed by a tiny `go run ./internal/telemetry/cmd/keys` added here, so the shell script reads the same lists).
- Produces:
  - `dev.sh`: when `curl -fsS http://127.0.0.1:15080/healthz` answers, export `OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:15080/api/default`, `OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf` and `OTEL_EXPORTER_OTLP_HEADERS=Authorization=Basic <base64(email:password)>`. The credentials come from `OPENOBSERVE_ROOT_USER_EMAIL`/`OPENOBSERVE_ROOT_PASSWORD`, defaulting to Kin's dev values. Set `OTEL_SERVICE_NAME` per process. When OpenObserve is not up, telemetry stays off.
  - `mise run observe:verify`.

- [ ] **Step 0: Rename the dev issuer's port to 18095.** Update the tests first (`cmd/devissuer/main_test.go` expects the new default), run `mise exec -- go test ./cmd/devissuer/ ./internal/cli/... -count=1` (expected FAIL), change the files listed above, and run again (expected PASS). Commit separately: `chore(devissuer): default port 18095 (Kin's dev server owns 18090)`.
- [ ] **Step 1: Write `scripts/observe-verify.sh`.**
  - It requires OpenObserve on 15080. If it's missing, it prints the start command for Kin's profile and exits 2; it never starts or stops Kin's services.
  - It requires the dev stack (`mise run dev`); it doesn't start a second one.
  - It sends one Kin-style `SendMessage` through the dev issuer. The message text, a dev file name and a ctx value are canaries (`CANARY-OBS-<random>`).
  - Then it polls OpenObserve's `_search` API (`POST /api/default/_search?type=traces`, then `?type=logs`) for up to 60 s and asserts:
    - (a) a trace with spans `run`, `run.step` and `llm.chat`, and `service.name` in `agent-runtime-*`;
    - (b) every `MustAppear` key is present on the `run` span, and `correlation_id` equals the message token's `jti`;
    - (c) no `MustNeverAppear` key and no canary string appears in any span or log record of that trace or of the last 5 minutes of our `service.name`s.

  Run it before the wiring exists. Expected: FAIL on (a).
- [ ] **Step 2:** Wire `dev.sh`. Find out whether Restate 1.8.1 (`RESTATE_TRACING_ENDPOINT`, plus any header option in `restate-server --help`) and agentgateway v1.8.1 (its tracing schema) can export OTLP/HTTP with the auth header. Configure each one that can; record the answer for each in the commit message and the runbook.
- [ ] **Step 3:** Start Kin's OpenObserve: `docker compose --profile observe up -d openobserve` in `/Users/plaenen/Documents/github/rust-actor`. Only start it; leave it running for Kin. Then run `mise run observe:verify` with the dev stack up. Expected: PASS. If the shared dev stack belongs to another session or is down, report that instead of starting or stopping anything.
- [ ] **Step 4:** Write the runbook:
  - find a run by `correlation_id` (Kin's `mjti`; the same key in Kin's spans) or `run_id`, in the OpenObserve UI;
  - filter our signals by `service.name`;
  - turn sampling up;
  - the rule that the allow-list changes only in review, never to make debugging easier.
  - retention: telemetry is kept 30 days in dev; in production it's the operator's setting, recorded in the runbook;
  - `tenant_ref`: spans and logs only; `K_telemetry` is its own key in OpenBao, its reads are audited, and rotating it deliberately breaks linkage to older telemetry; on `offboard_tenant` nothing in telemetry is scrubbed, because the ref links only within the retention window or until rotation.
- [ ] **Step 5: Commit** `chore(dev): export telemetry to Kin's OpenObserve; mise run observe:verify`.

### Task 8: the canary test across the whole run

**Files:**
- Create: `internal/apigw/telemetry_canary_integration_test.go`

**Interfaces:**
- Consumes: everything above; `internal/kinfake`; the end-to-end harness of `internal/apigw/kin_e2e_integration_test.go`.

- [ ] **Step 1: Write `TestTelemetryCanaries`.** Using the R1 end-to-end harness with the in-memory span exporter, the metric reader and a captured log handler, run a Kin thread where:
  - the Kin thread id contains `CANARYTHREAD`;
  - the tenant id is `CANARYTENANT` and the person (`sub`) is `CANARYPERSON`, with no `K_telemetry` configured in one sub-test and a test key configured in another;
  - `ctx` has `flowdoc=CANARYCTX`;
  - the user message is `CANARY-PROMPT`;
  - a dev file is named `CANARY-FILE.pdf`;
  - an input URL carries the query `?sig=CANARY-SIG`;
  - the model replies `CANARY-OUT`.

  Assert that none of those strings appear in any exported span (name, attribute, event, status), metric (name, label) or log record. Assert that `CANARYTENANT` and `CANARYPERSON` appear nowhere. With the key configured, `tenant_ref` appears on spans and logs but in no metric label, and its value is not the raw tenant. Assert that every `telemetry.MustAppear` key appears on the `run` span, that `correlation_id` == the token's `jti`, that `kt_` ids appear, and that no `telemetry.MustNeverAppear` key appears anywhere.
- [ ] **Step 2:** Run it: `mise exec -- go test ./internal/apigw/ -run TestTelemetryCanaries -count=1`. Expected: PASS if Tasks 1–6 hold. If it fails, fix the leaking site in its own commit, with the narrowest change, and re-run.
- [ ] **Step 3:** Run `mise run check`. Expected: exit 0.
- [ ] **Step 4: Commit** `test(telemetry): no content, credential or raw Kin id leaves in telemetry`.

## Order

Task 1 → Task 2 → Tasks 3, 4 and 6 in parallel (6 needs Task 3's `natsx/trace.go`, so merge 3 first, or let 6 start once 3 is merged) → Task 5 (after 3) → Task 7 → Task 8.
