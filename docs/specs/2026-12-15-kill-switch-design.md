# Kill Switch — Design

> Superseded for operator auth and CLI by S-2: see docs/runbooks/operator-access.md

- **Date:** 2026-12-15
- **Status:** Approved 2026-12-15
- **Parent design:** `docs/specs/2026-12-15-agent-runtime-design.md` (§1a stateless scope, §10 tools, §17a identity, §18 security)

## 1. Intent

An operator must be able to **stop a tool, a skill, a model, or all runs of a tenant immediately**, during an incident, without a deploy and without waiting for anyone. The stop has to hold even if one enforcement point is wrong or slow.

agentgateway alone can't do this: sandbox tools (`python`, `bash`), web tools and built-ins never pass through it. So the switch has **one control source** and **independent enforcement points**: the runtime (including the tool tokens it issues) and agentgateway.

## 2. Goals, non-goals, anti-goals

**Goals**
1. Stop a tool, skill or model **globally or for one tenant**, and stop **all runs of a tenant**.
2. New calls are refused within **1 s**. In-flight calls and runs are cancelled within **2 s** (runtime). MCP calls are refused by agentgateway within **10 s**.
3. Every switch change is authorised, carries a reason, and is audited.
4. The runtime stays stateless: it watches the switch state and holds none of its own.
5. Replays stay deterministic: a run that crashes and replays makes the same decisions it made the first time.

**Non-goals (this design)**
- Rate limits and quotas.
- Blocking individual users. That belongs in the user's app, through memberships.
- Automatic triggers (anomaly detection flipping switches). The data model allows it later.

**Anti-goals**
- A switch that one enforcement point honours and another silently ignores.
- A disabled tool still offered to the model (the model would keep trying and fill the run with errors).
- A missing or unreachable control store causing everything to run unrestricted without anyone noticing.

## 3. Concepts

### 3.1 Switches

| Kind | Key | Stops |
|---|---|---|
| Tool | `tool.<tool-name>` | Every call to that tool: MCP, sandbox, web or built-in |
| Skill | `skill.<skill-name>` | Activating the skill; calls to the skill's tools made *because of* the skill |
| Model | `model.<model-name>` | Model steps using that model |
| Runs | `runs` | Every run: new runs refused, running ones cancelled |

### 3.2 Scope

Each switch exists **globally** or **per tenant**:

```
global.tool.mcp_erp_book_invoice
tenant.finance.tool.fetch_url
tenant.finance.runs
global.model.zai-org/GLM-5.3        (stored with "/" escaped, see §4.1)
```

**Precedence: the most restrictive wins.** A tool is stopped for tenant T if `global.tool.X` **or** `tenant.T.tool.X` is set. There is no "allow" switch: switches only take capabilities away, so a tenant switch can never re-enable what a global switch stopped.

### 3.3 Switch value

```json
{
  "state": "stopped",
  "reason": "INC-2041 duplicate bookings",
  "by": "CgVhbGljZRIFZW50cmE",
  "at": "2026-12-15T17:02:11Z",
  "until": "2026-12-15T19:02:11Z"
}
```

- `until` is optional. Past that time the switch has no effect, and readers ignore it without anyone having to remove it.
- Removing the switch (`artctl resume …`) deletes the key.

## 4. Control source: NATS KV

### 4.1 Bucket

- Bucket **`controls`**: file storage, replicas as the other streams (3 in production), **history 10** (the last 10 values per key, for forensics), no TTL on the bucket itself.
- Keys use NATS token rules. Characters outside `[A-Za-z0-9_-]` in a name are escaped as `_xHH` (for example, `/` in `zai-org/GLM-5.3` becomes `_x2F`), through one function, `controls.Key(...)`, used everywhere.
- **Why NATS KV:** it's already in the stack, replicated, and **pushes changes to watchers within milliseconds**. That push gives the 1-second target without polling.

### 4.2 Who writes

Only the **control API** writes (§7). No runtime component writes to `controls`: the runtime's R3 `AppControl/Cancel` handler writes its `appcancel.` records to the separate `app_cancels` bucket, which the controls watcher reads alongside `controls`. The NATS permissions: the API gateway's account may `put` and `delete` on `$KV.controls.>`; the runtime and the gateway watcher may only read and watch. The runtime creates the `KV_controls` stream only when it is missing and is denied `STREAM.UPDATE`, `PURGE`, `DELETE` and `MSG.DELETE` on it, so it cannot wipe a switch through the JetStream API either.

## 5. Enforcement points

### 5.1 Runtime (all tool kinds)

**The control view:** each runtime process runs one `controls.Watcher`, a KV watch over all keys, holding an in-memory snapshot that's updated on every change. Every decision reads from this snapshot.

**At decision points**, each decision is **journaled** (inside `restate.Run`) so that a replay sees the same answer:

| Decision point | Check | Result when stopped |
|---|---|---|
| Run start | `runs` (global / tenant) | The run is refused: `RUN_ERROR "runs are stopped for this tenant: <reason>"` |
| Before each model step | `runs`, `model.<model>` | The run ends: `RUN_ERROR "model stopped: <reason>"` (no silent fallback to another model) |
| Building the tool list for the model | `tool.*`, `skill.*` | Stopped tools and the tools of stopped skills are **not offered** |
| `activate_skill` | `skill.<name>` | Error result to the model: `skill stopped by an operator: <reason>` |
| Before each tool call | `tool.<name>`, the active skill | Error result to the model: `tool stopped by an operator: <reason>`. The tool is not called. |
| A pending approval for a now-stopped tool | `tool.<name>` | The approval is resolved as **denied** (`stopped by an operator`) |

**In-flight cancellation (not journaled; it only interrupts):**
- Each runtime process keeps a **process-local registry of in-flight calls**: `(tenant, tool, run) → cancel`. This is ephemeral bookkeeping, not durable state.
- When the watcher sees a new or changed switch, it cancels every matching in-flight call:
  - **MCP and web calls:** the call's context is cancelled, which aborts the HTTP request;
  - **sandbox calls:** the runtime sends `OpInterrupt` to the sandbox. The process group is killed and the Python kernel restarted; the sandbox and its files stay.
- **For `runs`:** each matching run's cancel promise (the existing `/cancel` path) is resolved, so the run ends with `RUN_ERROR "runs stopped by an operator: <reason>"`.
- The interrupted call returns the same "stopped by an operator" error result. The run continues unless `runs` or its model was stopped.

**Freshness and failure** *(decided with the user: keep running on the last known state)*:
- **On start-up,** the runtime refuses to start runs until its first full snapshot has loaded. Without one there is no known state to run on.
- **If the watch disconnects,** the runtime **keeps enforcing the last known snapshot, with no time limit**, and keeps starting and running runs. It logs a WARN every 10 s while disconnected, exposes `controls_stale_seconds` (an alert threshold is the operator's choice), and resumes the watch automatically. A switch set during the outage takes effect as soon as the watch reconnects.

### 5.2 Tool-token issuance (MCP tools)

*(Updated 2026-12-15: there is no STS; the runtime issues tool tokens itself, design §17a.)*
- The runtime **refuses to issue a tool token** for a stopped tool, skill, model or tenant run, using the same snapshot. An MCP call can then reach agentgateway only with a token minted before the stop; such tokens expire within 60 s, and agentgateway's own deny list (§5.3) refuses them sooner.

### 5.3 agentgateway (MCP tools, independent of the runtime)

- A small sidecar, **`gatewayctl`**, watches `controls` and renders a **deny list** into agentgateway's config as an extra `mcpAuthorization` condition, `!(mcp.tool.name in [<stopped tools for any tenant>])`, combined per tenant with `jwt.tenant` once tokens exist.
- It writes the config **atomically** (write to a temp file, then rename) into a **mounted directory** (not a single-file mount, which broke reloads before), and agentgateway reloads it on change.
- If `gatewayctl` cannot reach NATS, it leaves the last rendered config in place and reports unhealthy.
- Dev: `gatewayctl` runs in the compose stack next to agentgateway.

## 6. What the user and the model see

- The model sees stopped tools disappear from its list at the next step. If it still names one, it gets: `tool stopped by an operator: <reason>`. The reason is shown because it helps the model explain to the user; operators must not put secrets in reasons, and the CLI warns about this.
- The client gets a `CUSTOM {"name":"control.applied","kind":"tool","name":"…","scope":"tenant|global","reason":"…"}` event in any run the switch affected, so UIs can show "an operator stopped X".
- `artctl chat` prints: `  ⛔ mcp_erp_book_invoice stopped by an operator: INC-2041 duplicate bookings`.

## 7. Control API and CLI

**`ControlService`** on the API gateway (Connect):
- `Stop(StopRequest{kind, name, tenant /* empty = global */, reason /* required, ≤ 200 chars */, duration /* optional */})`
- `Resume(ResumeRequest{kind, name, tenant})`
- `List(ListRequest{tenant})` → the active switches, with who, when, why and until.

**Authorization:**
- **now (dev auth):** the `X-Role: platform-admin` or `tenant-admin` header;
- **with run tokens (design §17a):** `platform_admin` for global switches; `admin` of the tenant for that tenant's switches, taken from the caller's app-issued token. A tenant admin can never set or remove a global switch.

**Audit:** every Stop and Resume publishes `audit.<tenant>.control` (or `audit._global.control`) with kind, name, scope, reason, who, until and the previous value. Same JetStream stream as run audits; de-duplicated by the KV revision.

**CLI:**
```
artctl kill tool mcp_erp_book_invoice --tenant finance --reason "INC-2041 duplicate bookings" [--for 2h]
artctl kill skill invoice-intake --reason "..."            # global
artctl kill model zai-org/GLM-5.3 --reason "..."
artctl kill runs --tenant finance --reason "suspected prompt injection"
artctl resume tool mcp_erp_book_invoice --tenant finance
artctl controls [--tenant finance]
```

## 8. Latency budget (targets, measured in tests)

| Path | Target |
|---|---|
| `Stop` → KV write → runtime snapshot updated | ≤ 200 ms |
| A new tool call refused after `Stop` returns | ≤ 1 s |
| An in-flight MCP/web call aborted, or a sandbox exec interrupted | ≤ 2 s |
| A running run cancelled after `kill runs` | ≤ 2 s (plus the end-of-run archive) |
| agentgateway refusing the MCP tool | ≤ 10 s |

## 9. Testing

- **Unit:**
  - `controls.Key` escaping, which must be reversible;
  - precedence (global, tenant, expiry with `until`);
  - the snapshot applies watch events in order;
  - the staleness rule.
- **Integration** (in-process NATS + Restate container + local or Docker sandbox):
  - `TestStopToolHidesItFromTheModel`: the next model request has no such tool;
  - `TestStopToolMidCallInterruptsSandbox`: `python time.sleep(300)`, then stop `python`, gives an error result within 2 s while the sandbox stays;
  - `TestStopToolAbortsMCPCall`: a slow fake MCP tool is aborted within 2 s;
  - `TestKillRunsCancelsRunningRuns`: two runs of tenant A end with `RUN_ERROR`; a run of tenant B continues;
  - `TestStopModelEndsRun`;
  - `TestPendingApprovalDeniedWhenToolStopped`;
  - `TestReplaySeesSameDecision`: a decision is journaled, the switch is removed, and the replay still sees "stopped";
  - `TestRefuseRunsBeforeFirstSnapshot`, and `TestKeepsLastKnownStateWhenDisconnected` (stop NATS after a snapshot → runs still start, the stopped tool stays stopped, the staleness metric grows);
  - `TestTenantAdminCannotSetGlobal`;
  - `TestStopIsAudited`.
- **Gateway:** `TestGatewayctlRendersDenyList` (golden config), and a dev-stack check that agentgateway refuses a stopped `toolsd` tool within 10 s.

## 10. Decisions taken in this spec (please review)

1. **One control source (NATS KV)**, three enforcement points. No per-component switch storage.
2. **The most restrictive wins.** There is no allow switch, and no tenant re-enabling of a global stop.
3. **Stopped tools are hidden from the model,** not just refused.
4. **A stopped model ends the run;** there's no automatic fallback model.
5. **A stopped tool resolves its pending approvals as denied.**
6. **Fail-closed on boot; afterwards, keep running on the last known state** for as long as the store is unreachable (decided with the user), with staleness logged and exposed as a metric.
7. **Reasons are visible** to the model and the user. Operators are warned not to put secrets in them.
8. **Switches can expire on their own** (`--for 2h`), so a forgotten stop doesn't linger.
