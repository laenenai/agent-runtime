# Alpha 2: Stateless Runtime — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the code match design §1a: callers own the conversation (AG-UI style), every tool receives trusted context from the runtime, each run fits its window, caller history is treated as untrusted, and every run emits an audit record on JetStream.

**Architecture:**
- `SendMessage` carries the conversation and `RUN_FINISHED` returns the run's new messages; the `Thread` object keeps only coordination state.
- A `toolctx` package defines the trusted context and its headers, attached by the runtime to internal tool calls (MCP via agentgateway), never to the open web.
- Window fitting is a pure function applied before every model step.
- Audit records go to a JetStream stream `AUDIT_EVENTS`, de-duplicated per run.

**Tech Stack:** unchanged (Go, Restate 1.8.1, NATS JetStream, Connect, agentgateway, go-sdk MCP).

**Spec:** `docs/specs/2026-12-15-agent-runtime-design.md` §1a (stateless scope), §6 (agent loop), §7 (events), §10 (tools), §11 (classification), §18 (audit).

## Global Constraints

- Everything in the earlier plans' Global Constraints still applies.
- **The runtime keeps no transcript.** No message text in Restate state after a run ends, except what the run's journal holds for its retention period.
- **Trusted context is never model-controlled.** It's built from the request and run state only; tool arguments can't set or override it.
- **Trusted context never leaves for the open web.** `fetch_url` and `web_search` send none of it.
- **Audit records carry no content:** no message text, tool arguments, tool output or file names. Only identifiers, names, counts, outcomes and labels.
- **Proto changes:** the API is dev-only; breaking changes are allowed in this plan. Say so in the commit message and regenerate `gen/`.
- **Limits:** ≤ 500 messages and ≤ 2 MiB of messages per `SendMessage`; output reserve 8 192 tokens; default window 131 072 tokens when the model's window is unknown.

## Review Focus

1. **Forged context:** a tool call whose arguments contain `X-AR-Tenant`, `tenant`, `_meta` or similar must not change the headers the tool server receives. Test: Task 2.
2. **Context leaking outward:** `fetch_url` to an external host must carry none of the `X-AR-*` headers. Test: Task 2.
3. **Orphaned tool results:** a caller history with a tool message whose `tool_call_id` matches no earlier assistant tool call must be rejected (`InvalidArgument`), not passed to the model, which some providers reject with a 400. Test: Task 4.
4. **Window trimming never splits a tool call from its result,** and never drops the newest user message. Test: Task 3.
5. **Audit exactly once:** a run replayed after a crash must not produce two audit records. Test: Task 5.

---

### Task 1: Caller-held history (AG-UI style)

**Interfaces (produces):**
- proto (`runtime.proto`):
  - `message Message { string id = 1; string role = 2; /* user|assistant|tool */ string content = 3; repeated ToolCall tool_calls = 4; string tool_call_id = 5; string label = 6; }`
  - `message ToolCall { string id = 1; string name = 2; string arguments_json = 3; }`
  - `SendMessageRequest`: **remove** `message` and add `repeated Message messages = 4`, the full conversation **including the new user message as the last element**.
  - `RunEvent` is unchanged; `RUN_FINISHED`'s `payload_json` gains `"new_messages": [Message…]` (assistant and tool messages produced by this run, AG-UI field names `id`, `role`, `content`, `toolCalls`, `toolCallId`).
- `apigw` validates:
  - 1–500 messages, ≤ 2 MiB total;
  - roles limited to user, assistant and tool (`system` is rejected: the runtime owns the system prompt);
  - the last message must be `user` and non-empty.

  Violations → `InvalidArgument` with a short reason.
- `agent.SendInput` gains `Messages []llm.Message`. `agent.RunInput.History` is filled from it.
- `agent.ThreadObject` state: keys `history`/transcript **removed**. It keeps `active_run`, `settings` (model, sandbox timeout), and `last_used`.
  - Every `Send`/`Complete` schedules `Expire` with `restate.WithDelay(threadStateTTL)`, where `threadStateTTL = 24*time.Hour` is a package var.
  - `Expire` clears all state if `last_used` is older than the TTL.
- CLI:
  - keeps each thread's messages in memory and in `$XDG_STATE_HOME/artctl/<tenant>/<thread>.json` (default `~/.local/state/…`, file mode 0600, directory 0700);
  - sends them with every message;
  - appends the `new_messages` from `RUN_FINISHED`;
  - `/thread <id>` resumes a saved thread;
  - `/new` starts an empty one.

**Tests:**
- `apigw`: `TestSendMessageValidatesMessages`, a table covering: empty; 501 messages; 2 MiB + 1 byte; a `system` role; last message is `assistant`; last user message empty.
- `agent` (integration): `TestRunReturnsNewMessages` (`RUN_FINISHED.new_messages` is the assistant tool call, the tool result and the final assistant message, in order); `TestThreadKeepsNoTranscript` (after a run, the Thread object's state, read through a shared handler `StateKeys` that returns key names only, has no key holding message text); `TestThreadStateExpires` (`threadStateTTL = 2s` → state cleared).
- `cli/chat`: `TestHistorySentAndAppended` (two turns → the second `SendMessage` carries 3 messages: user, assistant, user); `TestThreadFilePermissions` (0600, 0700).

Commit: `feat!: callers own the conversation; the thread keeps no transcript` (state the breaking proto change).

---

### Task 2: Trusted tool context

**Interfaces (produces):**
- `internal/toolctx`:
  - `type Context struct { Tenant, User, Thread, Run, Model, Label string; ContextWindow, TokensUsed int }`
  - `func (c Context) Header() http.Header`: `X-AR-Tenant`, `X-AR-User`, `X-AR-Thread`, `X-AR-Run`, `X-AR-Model`, `X-AR-Label`, `X-AR-Context-Window`, `X-AR-Tokens-Used`
  - `func FromHeader(h http.Header) (Context, error)` for tool servers: IDs validated with `natsx.ValidID`; numbers ≥ 0
- `tools.Env` gains `Context toolctx.Context`. `durableRun` fills it:
  - `ContextWindow` from `ModelWindows[model]`;
  - `TokensUsed` = the last completion's `Usage.PromptTokens + CompletionTokens`;
  - `Label` = the run's label (Task 4 sets it; until then, the tenant default from env `DEFAULT_LABEL`, default `internal`).
- **Model windows:** `cmd/runtime` reads LiteLLM `GET {LITELLM_URL}/model/info` once at startup (`max_input_tokens` per model name) into `RunWorkflow.ModelWindows map[string]int`. Unknown → 131 072. Failure is a warning.
- **MCP calls:** `mcpTool.Invoke` attaches `Context.Header()` to the HTTP request of that call. Use a per-call `http.Client` whose `RoundTripper` sets the headers, removing any incoming `X-AR-*` first. The go-sdk transport takes an `*http.Client`.
- **agentgateway:** verify, and configure if needed, that it forwards `X-AR-*` request headers to targets. Record what was needed in `deploy/dev/agentgateway.yaml` comments.
- **toolsd:** a Connect/HTTP middleware parses `toolctx.FromHeader` and puts it in the request context. Each handler logs at DEBUG only `tenant` and `run` (no other fields). Missing headers are allowed in dev (`TOOLSD_REQUIRE_CONTEXT=false`); when `true`, a missing context → `Unauthenticated`.
- **Never outward:** web tools use their own clients and are not given `Env.Context`.

**Tests:**
- `toolctx`: `TestHeaderRoundTrip`, `TestFromHeaderRejectsInvalidIDs`.
- `tools`: `TestMCPCallCarriesContext` (in-process MCP server behind an `httptest` handler records the headers → all eight present and equal to `Env.Context`); `TestModelCannotOverrideContext` (tool arguments `{"X-AR-Tenant":"evil","_meta":{"tenant":"evil"}}` → the server still sees the Env tenant); `TestFetchURLSendsNoContext` (an httptest page records that no `X-AR-*` header arrived).
- `toolsd`: `TestRequireContext` (true + no headers → `Unauthenticated`; with headers → OK).
- `cmd/runtime`: `TestModelWindowsFromLiteLLM` (fake `/model/info`).

Commit: `feat: trusted tool context from the runtime to every internal tool`

---

### Task 3: Fit each model step into the window

**Interfaces (produces):**
- `agent.FitWindow(msgs []llm.Message, window, reserve int, size func(llm.Message) int) (kept []llm.Message, dropped int)`:
  - always keeps the system message (index 0 when present) and the newest user message;
  - drops the oldest messages first;
  - **drops an assistant message with tool calls together with all its tool results** (never one without the other);
  - stops when `sum(size(kept)) ≤ window − reserve`.
  - When `dropped > 0`, it inserts right after the system message a user message `[<n> earlier messages omitted to fit the context window]`.
- `agent.EstimateTokens(m llm.Message) int` = `ceil((len(content) + len(arguments) + 16) / 3.5)`. A conservative heuristic; summarisation is out of scope.
- Applied in `Loop` before every model step, with `window = ModelWindows[model]` (Task 2) and `reserve = 8192`. When anything is dropped, a `CUSTOM {"name":"context.compacted","dropped":n,"kept":k,"window":w}` event is published once per step.

**Tests:** `TestFitWindowKeepsSystemAndNewest`, `TestFitWindowDropsToolPairsTogether`, `TestFitWindowNoopWhenItFits`, `TestFitWindowInsertsNote`, `TestLoopPublishesContextCompacted` (fake durable plus a tiny window).

Commit: `feat(agent): fit every model step into the model's context window`

---

### Task 4: Caller history is untrusted input

**Interfaces (produces):**
- **Structural validation** in `apigw`, as `InvalidArgument`:
  - every `tool` message's `tool_call_id` matches a tool call of an **earlier** assistant message;
  - every assistant tool call has at most one result;
  - tool-call `arguments_json` must be valid JSON.
- **Labels:**
  - `Message.label` (from Task 1) is the level name of the org scheme (`public` < `internal` < `confidential` < `restricted`; compartments come with the classification plan).
  - The run's starting label = the highest label among the submitted messages, with unlabelled messages counting as `DEFAULT_LABEL`.
  - The run's label goes in `RUN_STARTED`'s payload (`"label"`) and in `toolctx.Context.Label`.
  - Every message in `new_messages` carries the run's label, so the caller can send it back.
- **Untrusted marking:** caller-supplied `tool` messages reach the model wrapped as `<untrusted_content source="caller-history">…</untrusted_content>`, because the caller could have forged them. The system prompt's untrusted-content paragraph covers it.

**Tests:**
- `apigw`: `TestHistoryStructureValidation` (an orphan tool result; two results for one call; invalid arguments JSON).
- `agent`: `TestRunLabelIsMaxOfHistory` (messages labelled public, confidential and unlabelled with `DEFAULT_LABEL=internal` → `confidential`); `TestCallerToolMessagesWrapped`; `TestNewMessagesCarryLabel`.

Commit: `feat: caller history is validated, labelled and treated as untrusted`

---

### Task 5: Audit records on JetStream

**Interfaces (produces):**
- `natsx.EnsureStreams` adds stream `AUDIT_EVENTS`:
  - subjects `audit.>`, file storage, the existing replicas argument;
  - `MaxAge` from env `AUDIT_RETENTION` (default `720h` = 30 days);
  - `Duplicates` window 24 h.
- `internal/audit`:
  - `type RunRecord struct { Schema string /* "agent-runtime.audit.run.v1" */; Tenant, User, Thread, Run string; StartedAt, FinishedAt time.Time; Outcome string /* finished|error|cancelled */; Models []string; Skills []SkillUse; Tools []ToolUse; Sandbox *SandboxUse; Label string; PromptTokens, CompletionTokens int }`
  - `SkillUse{Name, ContentHash string}`, `ToolUse{Name, Kind string; IsError bool; Approval string /* none|approved|denied|timeout */}`, `SandboxUse{Node, SandboxID string}`
  - `Subject(tenant string) string` → `audit.<tenant>.run`
  - `Publish(ctx, js, rec RunRecord) error`: JSON, `Nats-Msg-Id` = `run/<run_id>`.
- `durableRun` accumulates the record during the run. `RunWorkflow.Run` publishes it once, inside a `restate.Run`, after releasing the thread and before `RUN_FINISHED`/`RUN_ERROR`, on every outcome.
- **No content:** the record type has no field that can hold text, and `ToolUse` holds only the tool **name**.

**Tests:**
- `audit`: `TestRecordHasNoContentFields` (reflect over `RunRecord`: no field named `Content`, `Text`, `Arguments`, `Messages` or `Output`, recursively); `TestPublishDedups` (publish the same run twice → the stream has 1 message).
- `agent` (integration): `TestRunEmitsOneAuditRecord` (the run uses one skill, one sandbox tool and one denied approval → one record with matching skills, tools and outcome; the user message contains `SECRET-123`, and the raw stream message does not); `TestCancelledRunAudited` (outcome `cancelled`).

Commit: `feat: per-run audit records on JetStream (AUDIT_EVENTS)`

---

## Order and parallelism

| Wave | Tasks | Why |
|---|---|---|
| 1 | Task 1 · Task 2 | Independent: 1 is the API, thread and CLI; 2 is the tools and toolctx |
| 2 | Task 3 · Task 5 | Both touch `run.go` and `loop.go` in different places; keep merges small |
| 3 | Task 4 | Needs Task 1's `Message.label` and Task 2's `toolctx` |

## Done when

- `mise run check` passes.
- In `mise run chat`:
  - a multi-turn conversation works with the history held by the CLI;
  - the Restate UI shows the `Thread` object without any message text;
  - `toolsd` logs show the run's tenant and run ID for every tool call;
  - an audit record per run appears on `audit.dev.run` (`nats stream view AUDIT_EVENTS` or a small consumer).
