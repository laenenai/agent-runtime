# Kill Switch — Implementation Plan

> Superseded for operator auth and CLI by S-2: see docs/runbooks/operator-access.md

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Operators can stop a tool, skill, model, or all runs of a tenant, globally or per tenant, within seconds, enforced independently by the runtime and agentgateway.

**Architecture:**
- A `controls` package owns the NATS KV bucket `controls`, the key scheme, precedence and a watcher holding a live snapshot.
- The API gateway gets a `ControlService` that writes switches and audits them.
- The runtime checks the snapshot at journaled decision points and cancels matching in-flight calls.
- A `gatewayctl` sidecar renders a deny list into agentgateway's config.

**Tech Stack:** unchanged (Go, NATS JetStream KV, Restate 1.8.1, Connect, agentgateway v1.8.1).

**Spec:** `docs/specs/2026-12-15-kill-switch-design.md` (approved 2026-12-15).

## Global Constraints

- Everything in the earlier plans' Global Constraints still applies.
- **Every switch decision inside a run is journaled** (inside `restate.Run`), so a replay sees the same answer. In-flight cancellation is *not* journaled; it only interrupts.
- **The runtime never writes to `controls`.** Only the API gateway's `ControlService` does.
- **Keys are built only through `controls.Key`.** No hand-built key strings anywhere else.
- **Boot is fail-closed** (no runs before the first snapshot). **After that, keep running on the last known state** for as long as NATS is unreachable (spec §5.1).
- A reason is required and is at most 200 characters.

## Review Focus

1. **Precedence:** a tenant switch can never re-enable a global stop, and an expired switch (`until` in the past) has no effect. Test: Task 1.
2. **Replay determinism:** a run that saw "stopped", then replays after the switch was removed, still sees "stopped". Test: Task 3.
3. **Cross-tenant isolation:** `kill runs --tenant A` must not touch tenant B's runs. Test: Task 4.
4. **Privilege:** a tenant admin can't set or remove a global switch, or another tenant's switch. Test: Task 2.
5. **A switch set while the runtime's watch is disconnected** applies as soon as the watch reconnects. Test: Task 1.

---

### Task 1: `controls` package (key scheme, precedence, watcher)

**Interfaces (produces):**
- `natsx.EnsureStreams` adds KV bucket `controls` (file storage, replicas as given, `History: 10`).
- `internal/controls`:
  - `type Kind string`: `KindTool`, `KindSkill`, `KindModel`, `KindRuns`
  - `type Switch struct { Kind Kind; Name string; Tenant string /* "" = global */; State string /* "stopped" */; Reason, By string; At time.Time; Until *time.Time }`
  - `func Key(kind Kind, name, tenant string) (string, error)` → `global.<kind>.<escaped name>` or `tenant.<tenant>.<kind>.<escaped name>`. `runs` has no name (`global.runs`, `tenant.<t>.runs`). Escaping: any byte outside `[A-Za-z0-9_-]` becomes `_xHH` (lowercase hex); `_` itself becomes `_x5f`, so escaping is reversible. Tenants must pass `natsx.ValidID`.
  - `func ParseKey(key string) (kind Kind, name, tenant string, err error)`, the inverse
  - `type Snapshot struct{ … }`:
    - `func (s Snapshot) Stopped(kind Kind, name, tenant string, now time.Time) (Switch, bool)`: true if the global **or** the tenant switch exists and isn't expired; returns the global one when both exist;
    - `func (s Snapshot) RunsStopped(tenant string, now time.Time) (Switch, bool)`;
    - `func (s Snapshot) Active(tenant string, now time.Time) []Switch` (global ones plus that tenant's).
  - `type Watcher struct{ … }`, `func NewWatcher(ctx context.Context, js jetstream.JetStream) (*Watcher, error)`:
    - starts a KV `WatchAll` (include history: no; updates only after the initial values);
    - `Ready() <-chan struct{}`, closed after the initial values have loaded;
    - `Snapshot() Snapshot`;
    - `Subscribe() (<-chan Switch, func())`: every applied **put** (not deletes) is fanned out, used by Task 4;
    - `StaleSeconds() float64`: 0 while connected; time since disconnect otherwise;
    - reconnects automatically, rebuilds the snapshot from the current values, and keeps the last snapshot meanwhile.

**Tests:**
- `TestKeyRoundTrip`: names with `/`, `.`, `_`, spaces and unicode → `ParseKey(Key(x)) == x`; an invalid tenant → error.
- `TestPrecedence`, table-driven: global only, tenant only, both, the tenant switch of another tenant (no effect), `until` in the past (no effect) and in the future (stopped).
- `TestWatcherLoadsAndFollows` (in-process NATS): put before start → present after `Ready`; put after → visible within 200 ms; delete → gone.
- `TestWatcherKeepsLastKnownStateWhenDisconnected`: shut the NATS server down after `Ready` → the snapshot is unchanged and `StaleSeconds() > 0`. Start a new server on the same store directory, put a switch while the watcher is disconnected, then let it reconnect → the switch becomes visible.

Commit: `feat(controls): control switches in NATS KV with precedence and a live watcher`

---

### Task 2: `ControlService`, audit and the CLI

**Interfaces (produces):**
- proto: `service ControlService { rpc Stop(StopRequest) returns (StopResponse); rpc Resume(ResumeRequest) returns (ResumeResponse); rpc List(ListRequest) returns (ListResponse); }`
  - `StopRequest{kind, name, tenant, reason, duration_sec}`, `ResumeRequest{kind, name, tenant}`, `ListRequest{tenant}`, `ListResponse{repeated Switch switches}`, where `Switch` mirrors `controls.Switch`.
- `apigw`:
  - **authorization (dev):** header `X-Role` with `platform-admin` (any scope) or `tenant-admin` (only switches whose tenant equals `X-Tenant`; global → `PermissionDenied`). Anything else → `PermissionDenied`.
  - **Stop:** validates kind, name and tenant; the reason must be non-empty and ≤ 200 characters; the duration ≤ 30 days. Puts the switch through `controls.Key`, then publishes an audit record.
  - **Resume:** deletes the key and publishes an audit record.
  - **List:** returns the active switches for the scope, using the same authorization.
- **Audit:** `audit.ControlRecord{Schema "agent-runtime.audit.control.v1", Action "stop"|"resume", Kind, Name, Tenant, Reason, By, At, Until, PreviousReason}` on subject `audit.<tenant>.control`, or `audit._global.control` for global switches. `Nats-Msg-Id` = `control/<kv revision>`. **Depends on alpha-2 Task 5's `internal/audit`;** start this task after it is merged.
- CLI `artctl`:
  - `artctl kill <tool|skill|model> <name> [--tenant T] --reason R [--for D]`
  - `artctl kill runs [--tenant T] --reason R [--for D]`
  - `artctl resume <tool|skill|model|runs> [name] [--tenant T]`
  - `artctl controls [--tenant T]`: a table of kind, name, scope, reason, by, since and until.
  - `--role` flag (dev, default `platform-admin`) sets `X-Role`.
  - Before sending, it warns if the reason looks like it contains a secret (`token`, `password`, `key=`, or long base64-like runs).

**Tests:**
- `apigw`: `TestStopWritesKVAndAudits`; `TestResumeDeletes`; `TestTenantAdminCannotSetGlobal`; `TestTenantAdminCannotTouchOtherTenant`; `TestReasonRequired`; `TestListScoped`.
- `cli`: `TestKillCommandBuildsRequest`; `TestReasonSecretWarning`.

Commit: `feat: ControlService, control audit records and artctl kill/resume/controls`

---

### Task 3: Runtime enforcement at journaled decision points

**Interfaces (produces):**
- `cmd/runtime` starts a `controls.Watcher`, waits for `Ready()` before registering with Restate's endpoint handlers as healthy, logs WARN every 10 s while `StaleSeconds() > 0`, and exposes `controls_stale_seconds` (an expvar or Prometheus gauge, whichever the codebase already uses; otherwise expvar).
- `agent.RunWorkflow` gets `Controls interface{ Snapshot() controls.Snapshot; Ready() <-chan struct{} }`.
- **Decision helper:** `func (d *durableRun) stopped(kind controls.Kind, name string) (controls.Switch, bool, error)` evaluates `Snapshot().Stopped(…)` **inside `restate.Run`**, returning the switch or nothing, so the decision is journaled.
- Decision points, per spec §5.1 table:
  - **run start:** if `Ready()` isn't closed yet → terminal `RUN_ERROR "controls not loaded yet"`; if runs are stopped → `RUN_ERROR "runs are stopped for this tenant: <reason>"`;
  - **before each model step:** runs, then model → `RUN_ERROR "model stopped: <reason>"`;
  - **building the tool list per step:** remove stopped tools and the tools of stopped skills. One journaled decision per step, returning the set of hidden names;
  - **`activate_skill`:** a stopped skill → error result `skill stopped by an operator: <reason>`;
  - **before each tool call:** tool, then the active skill → error result `tool stopped by an operator: <reason>`;
  - **pending approvals:** while waiting, also race a "stopped" signal (Task 4 delivers it). This task resolves the approval as denied if the switch is already set when the wait starts.
- The first time a switch affects a run, publish `CUSTOM {"name":"control.applied","kind","name","scope","reason"}` once per switch.
- `render`: `⛔ <name> stopped by an operator: <reason>`.

**Tests (integration, local backend):**
- `TestRunRefusedBeforeControlsReady`; `TestRunsStoppedForTenant`; `TestStopModelEndsRun`;
- `TestStoppedToolHiddenFromModel` (the fake LLM records the tools of its next request);
- `TestStoppedToolCallReturnsErrorResult`; `TestStoppedSkillCannotActivate`;
- `TestReplaySeesSameDecision`: stop the tool, let the run decide, then crash and replay after removing the switch (use the Restate kill and re-invoke pattern from existing tests, or force a retry by making the next step fail once), and assert it still saw "stopped";
- `TestControlAppliedEventOnce`.

Commit: `feat(agent): enforce control switches at journaled decision points`

---

### Task 4: Stopping in-flight work

**Interfaces (produces):**
- `internal/agent/inflight.go`:
  - `type inflight struct{ … }`
  - `func (r *inflight) Track(tenant, tool, run, sandboxID string, cancel context.CancelFunc) (done func())`
  - `func (r *inflight) Match(sw controls.Switch) []entry`
  - one registry per process.
- In `cmd/runtime`, a goroutine reads `Watcher.Subscribe()`. For each switch, it calls `Match` and, for every matching entry:
  - **MCP or web tool:** `cancel()`;
  - **sandbox tool:** send `OpInterrupt` for that sandbox ID through the existing `SandboxSession` interrupt path, from outside the run;
  - **`runs`:** resolve each matching run's `cancel` durable promise. The registry also tracks runs, under tool `""`.
- A tool call aborted this way returns the error result `tool stopped by an operator: <reason>`. Distinguish it from a user `/cancel` by checking the snapshot after the abort.
- A pending approval for a now-stopped tool resolves as **denied** (`stopped by an operator`).

**Tests (integration):**
- `TestStopToolMidCallInterruptsSandbox`: `python time.sleep(300)`; stop `python` → an error result within 2 s; the next call in the thread sees earlier files;
- `TestStopToolAbortsMCPCall`: a fake MCP tool sleeps 30 s → aborted within 2 s;
- `TestKillRunsCancelsRunningRuns`: two tenant-A runs end with `RUN_ERROR` within 2 s; a tenant-B run finishes normally;
- `TestPendingApprovalDeniedWhenToolStopped`.

Commit: `feat(agent): stop in-flight tool calls and runs when a switch is set`

---

### Task 5: `gatewayctl`, agentgateway's deny list

**Interfaces (produces):**
- `cmd/gatewayctl`:
  - flags `--nats-url`, `--template deploy/dev/agentgateway/config.tmpl.yaml`, `--out deploy/dev/agentgateway/config.yaml`;
  - watches `controls` (`controls.Watcher`);
  - renders the template with `{{ .DeniedTools }}` (a sorted, de-duplicated list of tool names stopped globally or for any tenant; the per-tenant JWT condition comes with the STS);
  - writes atomically (temp file plus rename in the same directory);
  - `/healthz` returns 503 while disconnected from NATS.
- `deploy/dev/agentgateway/`:
  - move `agentgateway.yaml` to `config.tmpl.yaml` here, with an `mcpAuthorization` deny condition `!(mcp.tool.name in {{ .DeniedTools | celList }})` added to every target's rules;
  - compose mounts the **directory** at `/etc/agentgateway`;
  - `gatewayctl` runs as a compose service sharing that directory;
  - `scripts/dev.sh` and the README are updated.
- MCP tool names at the gateway are the server-side names (e.g. `fx_convert`), while the runtime's names are prefixed (`mcp_tools_fx_convert`). `controls` stores the runtime name, and `gatewayctl` maps it to the server-side name by stripping the `mcp_<target>_` prefix. Document this in both places and test it.

**Tests:**
- `TestRenderDenyList` (golden file);
- `TestRuntimeNameToGatewayName`;
- `TestAtomicWrite` (a concurrent reader never sees a partial file);
- **Manual dev-stack check, recorded in the commit message:**
  1. `artctl kill tool mcp_tools_fx_convert --reason test`;
  2. within 10 s, a direct MCP `tools/call fx_convert` through agentgateway is refused (bypassing the runtime, e.g. with the go-sdk client in a tiny script);
  3. `artctl resume …` → allowed again.

Commit: `feat(gatewayctl): render control switches into agentgateway's deny list`

---

## Order and parallelism

| Wave | Tasks | Why |
|---|---|---|
| 1 | Task 1 | Everything uses `controls` |
| 2 | Task 3 · Task 5 · Task 2 (once alpha-2 Task 5 is merged) | Independent areas: runtime / gateway sidecar / API and CLI |
| 3 | Task 4 | Builds on Task 3's decision points and the watcher's `Subscribe` |

## Done when

- `mise run check` passes.
- In the dev stack:
  - `artctl kill tool python --tenant dev --reason test` during a long Python cell interrupts it within 2 s;
  - the model stops being offered `python`;
  - `artctl kill runs --tenant dev` ends a running run;
  - agentgateway refuses a stopped MCP tool even when called directly;
  - every action appears on `audit.dev.control`.
