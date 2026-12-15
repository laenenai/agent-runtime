# Walking Skeleton Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One tenant can upload a file, ask a question, and watch a durable agent run (local LLM via LiteLLM) activate a skill, run Python/bash in a network-less sandbox VM, and stream tokens and progress back, end to end.

**Architecture:** Go services on Restate (agent loop as a workflow, conversation and sandbox sessions as Virtual Objects), NATS JetStream for events, sandbox commands and temporary files, and a per-node `sandboxd` that runs `envd` inside Firecracker microVMs reached over vsock. A trusted bridge turns sandbox results into Restate awakeable completions. The agent loop is pure Go behind a `Durable` interface, so it's unit-testable without Restate.

**Tech Stack:** Go (version pinned in `mise.toml`), mise, `github.com/restatedev/sdk-go`, `github.com/nats-io/nats.go` (+ `jetstream`), `github.com/nats-io/nats-server/v2` (in-process server in tests), `connectrpc.com/connect` + buf, `github.com/testcontainers/testcontainers-go`, `github.com/firecracker-microvm/firecracker-go-sdk`, `github.com/mdlayher/vsock`, `gopkg.in/yaml.v3`, `github.com/modelcontextprotocol/go-sdk` (spike only). Docker Compose for manual dev runs; Lima for Firecracker on macOS. Postgres + sqlc are not needed in this stage (see `docs/architecture/overview.md` for where they come in).

**Spec:** `docs/specs/2026-12-15-agent-runtime-design.md` (stage 1 of §20, plus the agentgateway check from §10).

**Out of scope for this plan (later plans):** policy/Cedar, classification and compartments, HITL/HOTL, OIDC and multi-tenancy, RAG, skill registry, workflows DSL, warm pools/snapshots, node-loss recovery, sandbox egress, presigned-manifest intake, control-plane UIs.

## Global Constraints

- Module path: `github.com/laenenai/agent-runtime`. Go version and every tool version are pinned in `mise.toml`; run tools through mise.
- **Follow the laenen-ai conventions** (`CONVENTIONS.md`, copied from the sibling `audit` repo in Task 1):
  - `CGO_ENABLED=0`; gofumpt; golangci-lint with the shared `.golangci.yml`, unmodified;
  - `forbidigo`: no `fmt.Print*` or `panic` outside `cmd/`;
  - **tests skip at runtime** (`testing.Short()`, missing Docker/KVM/root), **never behind build tags**;
  - containers in tests come from `testcontainers-go`;
  - a port with several adapters ships a conformance suite in a sibling `<pkg>test` package.
- mise tasks (same names and meanings as the sibling repos): `fmt`, `fmt-check`, `lint`, `test` (`-short`, no containers), `build`, `test-all` (`-race`, everything), `generate` (buf), `generate-check`, `vuln`, `check` (the merge gate). Dev tasks: `dev-up`, `dev-down`, `image`, `kernel`, `fc-vm`, `smoke`.
- Go for everything. Python exists only inside `images/` (the sandbox image) and in `internal/sandbox/envd/kernel.py`, which runs only inside the VM.
- Every ID that ends up in a NATS subject, bucket name or Restate key (tenant, session, run) must pass `natsx.ValidID` (`^[A-Za-z0-9_-]{1,64}$`).
- Subjects, streams and buckets are built only through the helpers in `internal/natsx` and `internal/sandbox/proto`, never by string concatenation elsewhere.
- Sandbox VMs have **no network device**. Their only channel is vsock to `sandboxd`.
- Sandbox nodes never talk to Restate. Only the bridge completes awakeables.
- Every container image and binary version is pinned exactly (Compose tags, kernel, Firecracker release). Record each pin where it's used.
- Tool output returned to the LLM is capped at **32768 bytes per stream** (`proto.MaxStreamBytes`). Full output goes to the object store.
- Exec timeouts: default **120 s**, maximum **600 s**.
- Dev ports: Restate ingress `8080`, Restate admin `9070`, NATS `4222`, runtime endpoint `9080`, API gateway `8088`.

**Two refinements of the spec, decided here:**
1. The results subject includes the node: `sandbox.results.<node>.<sid>`. NATS permissions then prove which node published a result.
2. The event envelope's `attempt` is a string ID generated per execution of a step, not a counter.

## Review Focus

1. **Path escapes:** `read_skill_file`, envd file operations and upload filenames given `../x`, absolute paths, or symlinks pointing outside the root must be rejected, never followed. Tests: Task 2, Task 4, Task 11.
2. **Runaway code:** an infinite loop, a background child process, or megabytes of output must time out, kill the whole process group, and truncate what the LLM sees. Tests: Task 4, Task 6.
3. **LLM sends garbage:** a malformed JSON tool argument or an unknown tool name must come back to the LLM as an error result, and the run continues. Tests: Task 9.
4. **Reconnecting viewers:** a `WatchRun` client reconnecting mid-run or after the run finished must resume after `after_seq`, and the stream must end after `RUN_FINISHED`. Tests: Task 11.
5. **Retries and duplicate delivery:** a retried model step must start a new attempt that the UI can distinguish; a sandbox command delivered twice must execute once. Tests: Task 10 (attempts), Task 6 (deduplication).

---

## File Structure

```
agent-runtime/
  go.mod  mise.toml  .golangci.yml  CONVENTIONS.md  AGENTS.md  opencode.json  README.md
  buf.yaml  buf.gen.yaml
  proto/laenenai/agentruntime/v1/   public API (Connect)
  gen/go/                    generated protobuf + connect-go (committed)
  cmd/runtime/main.go        Restate endpoint: Run, Session, SandboxSession
  cmd/apigw/main.go          Connect API (SendMessage, WatchRun)
  cmd/bridge/main.go         sandbox results → Restate awakeables
  cmd/sandboxd/main.go       node daemon
  cmd/envd/main.go           in-VM agent (vsock)
  internal/natsx/            connect, IDs, streams, workspace buckets
  internal/events/           AG-UI event envelope, publisher, replay
  internal/testenv/          embedded NATS, Restate endpoint registration (tests)
  internal/skills/           SKILL.md parsing + catalog
  internal/llm/              LiteLLM (OpenAI-compatible) streaming client
  internal/sandbox/proto/    shared sandbox wire types + subjects
  internal/sandbox/envd/     envd server, client, python kernel
  internal/sandbox/node/     sandboxd daemon, VMManager (local + firecracker)
  internal/sandbox/session/  SandboxSession Virtual Object, RestateSandbox
  internal/sandbox/bridge/   result verification + awakeable resolution
  internal/restatex/         Restate ingress HTTP client
  internal/tools/            Tool interface, registry, built-in + sandbox tools
  internal/agent/            loop, system prompt, Run workflow, Session object
  internal/apigw/            HTTP handlers
  images/base/               sandbox rootfs Dockerfile, requirements, envd-init
  images/build.sh  images/fetch-kernel.sh
  deploy/dev/compose.yaml  deploy/dev/register.sh  deploy/lima/fc.yaml
  skills/examples/data-analyst/
  scripts/smoke.sh
  spikes/agentgateway/       MCP test server, authz stub, compose, results
```

---

### Task 1: Repo scaffold, NATS helpers, event envelope

**Files:**
**Owner: the lead (not a worker).** This task sets the standards every worker follows.

- Create: `go.mod`, `mise.toml`, `.golangci.yml` and `CONVENTIONS.md` (both copied from `../audit`), `AGENTS.md`, `opencode.json`, `.gitignore`, `deploy/dev/compose.yaml`
- Create: `internal/natsx/natsx.go`, `internal/events/event.go`, `internal/events/jetstream.go`, `internal/testenv/nats.go`
- Test: `internal/natsx/natsx_test.go`, `internal/events/event_test.go`, `internal/events/jetstream_test.go`

**Interfaces:**
- Produces:
  - `natsx.ValidID(s string) bool`
  - `natsx.EnsureStreams(ctx context.Context, js jetstream.JetStream, replicas int) error`. Creates:
    - `RUN_EVENTS`: subjects `run.*.events`, MaxAge 24h, file storage
    - `SANDBOX_SESSIONS`: subject `sandbox.sessions.create`, WorkQueue retention
    - `SANDBOX_RESULTS`: subject `sandbox.results.>`, MaxAge 1h
    - KV bucket `sandbox_nodes`, TTL 30s
  - `natsx.WorkspaceBucket(ctx, js, tenant string) (jetstream.ObjectStore, error)`: bucket `ws-<tenant>`, TTL 24h, created if missing; error if tenant is invalid
  - `events.Type` constants: `RUN_STARTED RUN_FINISHED RUN_ERROR STEP_STARTED STEP_FINISHED TEXT_MESSAGE_START TEXT_MESSAGE_CONTENT TEXT_MESSAGE_END TOOL_CALL_START TOOL_CALL_ARGS TOOL_CALL_END TOOL_CALL_RESULT STATE_SNAPSHOT CUSTOM`
  - `events.Event{Tenant, RunID string; Seq uint64; StepID, Attempt string; Type Type; Payload json.RawMessage; TS time.Time}`, JSON tags snake_case, `seq` and `step_id`/`attempt`/`payload` omitempty
  - `events.Subject(runID string) string` → `run.<runID>.events`
  - `events.Publisher` interface `{ Publish(ctx context.Context, e Event) error }`
  - `events.NewPublisher(js jetstream.JetStream) Publisher`
  - `events.Replay(ctx, js, runID string, afterSeq uint64) (<-chan Event, error)`: ordered consumer; sets `Seq` from the stream sequence; closes the channel after delivering `RUN_FINISHED` or `RUN_ERROR`, or when ctx ends
  - `testenv.NATS(t *testing.T) (*nats.Conn, jetstream.JetStream)`: in-process JetStream server in `t.TempDir()`, streams ensured with replicas 1

- [x] **Step 1: Scaffold.**
  - Run `git init` and `go mod init github.com/laenenai/agent-runtime`.
  - `mise.toml`: tasks per Global Constraints, with tools pinned to the same versions as `../audit/mise.toml` plus `buf`.
  - `opencode.json`: `{"model": "litellm/deepseek-ai/DeepSeek-V4.1-Flash"}`.
  - `AGENTS.md`: the worker contract, modelled on `../rust-actor/AGENTS.md` and adapted to Go:
    - read the task and the Global Constraints;
    - tests first, exactly as the plan gives them;
    - never weaken a test;
    - use the plan's names exactly;
    - no edits under `docs/`;
    - run only the touched packages' tests (`mise exec -- go test ./internal/x/...`);
    - one commit per task, no push;
    - the security checklist and the report format.
  - `deploy/dev/compose.yaml`, used for manual runs only: pinned `restatedev/restate` (ports 8080, 9070, with `extra_hosts: host.docker.internal:host-gateway`) and pinned `nats` with `-js` (port 4222).

- [x] **Step 2: Write the failing tests**

```go
func TestValidID(t *testing.T) {
	for _, s := range []string{"abc", "A-1_b", strings.Repeat("x", 64)} {
		if !natsx.ValidID(s) { t.Errorf("want valid: %q", s) }
	}
	for _, s := range []string{"", "a.b", "a*", "a>", "a b", "a/b", strings.Repeat("x", 65)} {
		if natsx.ValidID(s) { t.Errorf("want invalid: %q", s) }
	}
}

func TestSubject(t *testing.T) {
	if got := events.Subject("r1"); got != "run.r1.events" { t.Fatal(got) }
}

func TestReplay(t *testing.T) {
	_, js := testenv.NATS(t)
	pub := events.NewPublisher(js)
	for _, ty := range []events.Type{events.RunStarted, events.TextMessageContent, events.TextMessageContent, events.RunFinished} {
		must(t, pub.Publish(ctx, events.Event{Tenant: "t1", RunID: "r1", Type: ty}))
	}
	all := collect(t, events.Replay(ctx, js, "r1", 0))   // helper drains channel with 2s timeout
	// len 4, Seq 1..4, last Type RunFinished, channel closed
	tail := collect(t, events.Replay(ctx, js, "r1", 2))
	// len 2, first Seq 3
}

func TestWorkspaceBucketRejectsBadTenant(t *testing.T) {
	_, js := testenv.NATS(t)
	if _, err := natsx.WorkspaceBucket(ctx, js, "a.b"); err == nil { t.Fatal("want error") }
}
```

- [x] **Step 3: Run** `go test ./internal/...`. Expected: FAIL (undefined).
- [x] **Step 4: Implement** the functions listed under Interfaces. Use `jetstream.OrderedConsumer` with `DeliverByStartSequencePolicy` at `afterSeq+1` (or `DeliverAll` when `afterSeq` is 0), filtered on `events.Subject(runID)`.
- [x] **Step 5: Run** `go test ./internal/...`. Expected: PASS.
- [x] **Step 6: Commit** `feat: scaffold repo, NATS helpers and event envelope`

---

### Task 2: Skills: SKILL.md parsing and catalog

**Files:**
- Create: `internal/skills/skill.go`, `internal/skills/catalog.go`
- Test: `internal/skills/skill_test.go`, `internal/skills/catalog_test.go` (uses `fstest.MapFS`)

**Interfaces:**
- Produces:
  - `skills.Skill{Name, Description, License, Compatibility string; AllowedTools []string; Metadata map[string]string; Body string}`
  - `skills.Parse(dirName string, skillMD []byte) (Skill, error)`
  - `skills.LoadCatalog(fsys fs.FS) (*Catalog, error)`: every top-level directory that contains `SKILL.md`
  - `(*Catalog).List() []Summary`, sorted by Name; `Summary{Name, Description string}`
  - `(*Catalog).Get(name string) (Skill, bool)`
  - `(*Catalog).Files(name string) ([]string, error)`: relative paths under the skill directory, excluding `SKILL.md`
  - `(*Catalog).ReadFile(name, rel string) ([]byte, error)`: returns `skills.ErrPathEscape` for absolute paths or any path not satisfying `fs.ValidPath` after `path.Clean`; `fs.ErrNotExist` if missing

Validation, from agentskills.io:
- `name`: 1–64 characters, `[a-z0-9-]`, no leading, trailing or consecutive hyphens, equal to `dirName`
- `description`: 1–1024 characters
- `compatibility`: ≤ 500 characters
- `allowed-tools`: a space-separated string, split into `AllowedTools`
- `metadata`: all values must be strings
- frontmatter delimited by `---` lines; `Body` is everything after the closing delimiter, trimmed

- [ ] **Step 1: Write the failing tests**

```go
func TestParseValid(t *testing.T) {
	s, err := skills.Parse("data-analyst", []byte("---\nname: data-analyst\ndescription: Analyse tabular files.\nallowed-tools: python bash\nmetadata:\n  x-runtime.sandbox.image: base\n---\n# Steps\nUse duckdb.\n"))
	// err nil; s.AllowedTools == []string{"python","bash"}; s.Metadata["x-runtime.sandbox.image"] == "base"; s.Body == "# Steps\nUse duckdb."
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"name mismatch":     "---\nname: other\ndescription: d\n---\n",
		"uppercase":         "---\nname: Data\ndescription: d\n---\n",
		"double hyphen":     "---\nname: a--b\ndescription: d\n---\n",
		"no description":    "---\nname: data-analyst\n---\n",
		"long description":  "---\nname: data-analyst\ndescription: " + strings.Repeat("x", 1025) + "\n---\n",
		"non-string meta":   "---\nname: data-analyst\ndescription: d\nmetadata:\n  k: [1,2]\n---\n",
		"no frontmatter":    "# just markdown",
	}
	// each: Parse("data-analyst", ...) returns error
}

func TestCatalogReadFileEscape(t *testing.T) {
	c := mustCatalog(t, fstest.MapFS{
		"data-analyst/SKILL.md":         {Data: validMD("data-analyst")},
		"data-analyst/scripts/p.py":     {Data: []byte("print(1)")},
		"secret.txt":                    {Data: []byte("x")},
	})
	// ReadFile("data-analyst","scripts/p.py") == "print(1)"
	// ReadFile("data-analyst","../secret.txt") -> errors.Is(err, skills.ErrPathEscape)
	// ReadFile("data-analyst","/etc/passwd")   -> ErrPathEscape
	// Files("data-analyst") == []string{"scripts/p.py"}
	// List() == []Summary{{"data-analyst", ...}}
}
```

- [ ] **Step 2: Run** `go test ./internal/skills/`. Expected: FAIL.
- [ ] **Step 3: Implement** Parse, Catalog, Files and ReadFile per the signatures above. Use `yaml.v3`, decoding into a struct with a `metadata map[string]any`, then type-checking that every value is a string.
- [ ] **Step 4: Run** `go test ./internal/skills/`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(skills): parse agentskills.io SKILL.md and load catalog`

---

### Task 3: LLM streaming client (LiteLLM, OpenAI-compatible)

**Files:**
- Create: `internal/llm/types.go`, `internal/llm/client.go`
- Test: `internal/llm/client_test.go` (`httptest` server emitting SSE)

**Interfaces:**
- Produces:
  - `llm.Message{Role string; Content string; ToolCalls []ToolCall; ToolCallID string}`. Roles are `system`, `user`, `assistant`, `tool`.
  - `llm.ToolCall{ID, Name string; Arguments json.RawMessage}`
  - `llm.ToolSpec{Name, Description string; Parameters json.RawMessage}` (a JSON Schema object)
  - `llm.CompletionRequest{Model string; Messages []Message; Tools []ToolSpec}`
  - `llm.Completion{Message Message; FinishReason string; Usage Usage}`; `Usage{PromptTokens, CompletionTokens int}`
  - `llm.Delta{Text string; ToolCallIndex int; ToolCallID, ToolName, ArgsFragment string}`
  - `llm.Client` interface `{ Stream(ctx context.Context, req CompletionRequest, onDelta func(Delta)) (Completion, error) }`
  - `llm.NewOpenAICompatible(baseURL, apiKey string, hc *http.Client) Client`: `POST {baseURL}/v1/chat/completions` with `stream: true` and `stream_options: {include_usage: true}`

- [ ] **Step 1: Write the failing tests**

```go
func TestStreamText(t *testing.T) {
	srv := sseServer(t, // helper: asserts request, writes "data: {...}\n\n" lines then "data: [DONE]"
		`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}]}`,
		`{"choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":"stop"}]}`,
		`{"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":2}}`)
	var got []string
	c, err := llm.NewOpenAICompatible(srv.URL, "k", nil).Stream(ctx, llm.CompletionRequest{Model: "local-small",
		Messages: []llm.Message{{Role: "user", Content: "hi"}}}, func(d llm.Delta) { got = append(got, d.Text) })
	// err nil; got == []string{"Hel","lo"}; c.Message.Content == "Hello"; c.Message.Role == "assistant"
	// c.FinishReason == "stop"; c.Usage == llm.Usage{5,2}
	// server saw: Authorization "Bearer k", body.model "local-small", body.stream true
}

func TestStreamToolCallFragments(t *testing.T) {
	srv := sseServer(t,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"python","arguments":"{\"code\":"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"print(1)\"}"}}]},"finish_reason":"tool_calls"}]}`)
	c, _ := llm.NewOpenAICompatible(srv.URL, "k", nil).Stream(ctx, req, func(llm.Delta) {})
	// c.Message.ToolCalls == []llm.ToolCall{{ID:"call_1", Name:"python", Arguments: json.RawMessage(`{"code":"print(1)"}`)}}
	// c.FinishReason == "tool_calls"
}

func TestStreamHTTPError(t *testing.T) {
	// server returns 500 "boom" -> err != nil and strings.Contains(err.Error(), "500")
}

func TestRequestEncodesToolsAndToolMessages(t *testing.T) {
	// req with Tools=[{Name:"python",...}] and a Message{Role:"tool",ToolCallID:"call_1",Content:"ok"}
	// server asserts body.tools[0].type=="function", body.tools[0].function.name=="python",
	// body.messages[1].tool_call_id=="call_1"; assistant message with ToolCalls encodes "tool_calls" with arguments as a string
}
```

- [ ] **Step 2: Run** `go test ./internal/llm/`. Expected: FAIL.
- [ ] **Step 3: Implement** `NewOpenAICompatible` with `net/http` and a `bufio.Scanner` SSE reader (buffer at least 1 MiB). Accumulate tool calls by `index`.
- [ ] **Step 4: Run** `go test ./internal/llm/`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(llm): OpenAI-compatible streaming client for LiteLLM`

---

### Task 4: Sandbox wire types and envd (bash, files)

**Files:**
- Create: `internal/sandbox/proto/proto.go`, `internal/sandbox/envd/server.go`, `internal/sandbox/envd/client.go`, `internal/sandbox/envd/bash.go`
- Test: `internal/sandbox/envd/server_test.go`

**Interfaces:**
- Produces, in `proto`:
  - constants: `EnvdVsockPort = 5000`, `MaxStreamBytes = 32768`, `DefaultExecTimeout = 120*time.Second`, `MaxExecTimeout = 600*time.Second`
  - `ExecRequest{Lang string /*"bash"|"python"*/; Code string; TimeoutSec int}`
  - `OutputFrame{Stream string /*"stdout"|"stderr"*/; Data string; Exit *ExitInfo}`
  - `ExitInfo{Code int; TimedOut, KernelRestarted bool}`
  - `FileInfo{Path string; Size int64; IsDir bool}`
- Produces, in `envd`:
  - `envd.Config{Root string; Python string /* path, default "python3" */}`
  - `envd.New(cfg Config) *Server`; `(*Server).Serve(l net.Listener) error`
  - HTTP API:
    - `POST /exec` → NDJSON `OutputFrame`s, the last one carrying `Exit`
    - `PUT /files/{path...}`
    - `GET /files/{path...}`
    - `GET /list/{path...}` → `[]FileInfo`
    - an escaping path → `400`
  - `envd.NewClient(dial func(ctx context.Context) (net.Conn, error)) *Client` with:
    - `Exec(ctx, proto.ExecRequest, onFrame func(proto.OutputFrame)) (proto.ExitInfo, error)`
    - `WriteFile(ctx, path string, r io.Reader) error`
    - `ReadFile(ctx, path string) (io.ReadCloser, error)`
    - `List(ctx, path string) ([]proto.FileInfo, error)`
    - `ErrPathEscape` when the server returns 400

All file access goes through `os.OpenRoot(cfg.Root)`, which refuses escapes, including through symlinks. A leading `/workspace/` is stripped, so paths can be given either relative to the root or with that prefix.

Bash runs as `bash -c <code>` in Root, with `Setpgid: true`. On timeout, send `SIGKILL` to `-pgid`.

- [ ] **Step 1: Write the failing tests.** Each test starts a server on a unix socket in `t.TempDir()`.

```go
func TestExecBash(t *testing.T) {
	c := startEnvd(t)
	var out, errs string
	exit, err := c.Exec(ctx, proto.ExecRequest{Lang: "bash", Code: "echo hi; echo err >&2; exit 3"}, collectFrames(&out, &errs))
	// err nil; out == "hi\n"; errs == "err\n"; exit.Code == 3; !exit.TimedOut
}

func TestExecTimeoutKillsGroup(t *testing.T) {
	c := startEnvd(t)
	start := time.Now()
	exit, _ := c.Exec(ctx, proto.ExecRequest{Lang: "bash", Code: "sleep 300 & echo $! > child.pid; wait", TimeoutSec: 1}, nil)
	// exit.TimedOut; time.Since(start) < 5*time.Second
	// pid read from child.pid: syscall.Kill(pid, 0) returns ESRCH within 2s
}

func TestFilesRoundTripAndEscape(t *testing.T) {
	c, root := startEnvdRoot(t)
	must(t, c.WriteFile(ctx, "data/a.csv", strings.NewReader("x,y\n")))
	// ReadFile("/workspace/data/a.csv") == "x,y\n"
	// List("data") == []proto.FileInfo{{Path:"data/a.csv", Size:4}}
	os.Symlink("/etc", filepath.Join(root, "link"))
	for _, p := range []string{"../x", "/etc/passwd", "link/passwd"} {
		// ReadFile(p) and WriteFile(p, ...) -> errors.Is(err, envd.ErrPathEscape)
	}
}
```

- [ ] **Step 2: Run** `go test ./internal/sandbox/...`. Expected: FAIL.
- [ ] **Step 3: Implement** the proto types, server, client and bash exec per the Interfaces block.
- [ ] **Step 4: Run** `go test ./internal/sandbox/...`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(envd): exec bash and workspace file API`

---

### Task 5: envd persistent Python kernel

**Files:**
- Create: `internal/sandbox/envd/kernel.py` (embedded with `go:embed`), `internal/sandbox/envd/python.go`
- Modify: `internal/sandbox/envd/server.go` (route `Lang == "python"` to the kernel)
- Test: `internal/sandbox/envd/python_test.go` (calls `t.Skip` if `python3` isn't on PATH)

**Interfaces:**
- Consumes: `proto.ExecRequest`, `proto.ExitInfo`, the `Server` from Task 4
- Produces: `/exec` with `lang: "python"` behaves like a notebook kernel. One kernel per envd, started lazily, with exec calls serialised.

**Kernel protocol (this algorithm is not determined by the tests, so it's specified here):**

1. Go starts `python3 -u -c <kernel.py>` in its own process group, with `cwd = Root`.
2. Go writes `"<len>\n<code bytes>"` to the kernel's stdin.
3. `kernel.py` reads one frame, runs `exec(compile(code, "<cell>", "exec"), G)` with a persistent globals dict `G`, and prints any traceback to stderr.
4. It then flushes, and writes the sentinel `"\x00END:<n>:<status>\n"` to **both** stdout and stderr. `<n>` is the cell counter; status `0` means success, `1` means an exception.
5. Go streams both pipes as frames until it has seen the sentinel on both, stripping the sentinels. Exit code = status.
6. **Timeout:** SIGKILL the kernel's process group, mark the kernel dead, and return `ExitInfo{TimedOut: true, KernelRestarted: true}`. A new kernel starts on the next call.
7. **Kernel exits mid-cell** (EOF before the sentinels): return `ExitInfo{Code: -1, KernelRestarted: true}`.

- [ ] **Step 1: Write the failing tests**

```go
func TestPythonStatePersists(t *testing.T) {
	c := startEnvd(t)
	run(t, c, "python", "x = 41")
	out, exit := run(t, c, "python", "print(x + 1)")
	// out == "42\n"; exit.Code == 0
}

func TestPythonException(t *testing.T) {
	_, errs, exit := runFull(t, c, "python", "1/0")
	// exit.Code == 1; strings.Contains(errs, "ZeroDivisionError")
	out, _ := run(t, c, "python", "print(2)")   // kernel still alive
	// out == "2\n"
}

func TestPythonTimeoutRestartsKernel(t *testing.T) {
	run(t, c, "python", "y = 1")
	exit := runTimeout(t, c, "import time; time.sleep(30)", 1)
	// exit.TimedOut && exit.KernelRestarted
	_, errs, _ := runFull(t, c, "python", "print(y)")
	// strings.Contains(errs, "NameError")
}

func TestPythonKernelExit(t *testing.T) {
	_, _, exit := runFull(t, c, "python", "import os; os._exit(0)")
	// exit.KernelRestarted && exit.Code == -1
	out, _ := run(t, c, "python", "print(3)")
	// out == "3\n"
}
```

- [ ] **Step 2: Run** `go test ./internal/sandbox/envd/`. Expected: FAIL.
- [ ] **Step 3: Implement** `kernel.py` and `python.go` per the protocol above.
- [ ] **Step 4: Run** `go test ./internal/sandbox/envd/`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(envd): persistent python kernel`

---

### Task 6: sandboxd daemon with local backend

**Files:**
- Modify: `internal/sandbox/proto/proto.go` (messages and subjects)
- Create: `internal/sandbox/node/vm.go`, `internal/sandbox/node/local.go`, `internal/sandbox/node/daemon.go`, `cmd/sandboxd/main.go`
- Test: `internal/sandbox/node/daemon_test.go` (uses `testenv.NATS`)

**Interfaces:**
- Consumes: `envd.New`, `envd.NewClient`, `natsx.WorkspaceBucket`, `testenv.NATS`
- Produces, in `proto`:
  - `CreateMsg{SessionID, Tenant, Image, AwakeableID string; Files []StageFile}`
  - `StageFile{ObjectKey, Path string}`: ObjectKey refers to bucket `ws-<tenant>`
  - `Op` constants: `OpExec="exec"`, `OpWriteFile="write_file"`, `OpReadFile="read_file"`, `OpList="list"`, `OpExport="export"`, `OpDestroy="destroy"`
  - `Command{JobID, SessionID, AwakeableID string; Op Op; Exec *ExecRequest; Path string; Data []byte}`
  - `Ack{Accepted bool; Error string}`
  - `ResultKind`: `"assigned"`, `"command"`
  - `Result{Kind ResultKind; NodeID, JobID, SessionID, AwakeableID string; Exit *ExitInfo; Stdout, Stderr string; Truncated bool; FullOutputKey string; Data []byte; Files []FileInfo; ExportKey string; Error string}`
  - subject helpers:
    - `SubjCreate = "sandbox.sessions.create"`
    - `SubjCmd(node, sid string) string` → `sandbox.node.<node>.<sid>.cmd`
    - `SubjOut(node, sid string) string` → `sandbox.node.<node>.<sid>.out`
    - `SubjResult(node, sid string) string` → `sandbox.results.<node>.<sid>`
    - `ParseResultSubject(subj string) (node, sid string, ok bool)`
- Produces, in `node`:
  - `VMSpec{SessionID, Tenant, Image string; VCPU, MemMiB, WorkspaceMiB int}`
  - `VMManager` interface `{ Start(ctx context.Context, spec VMSpec) (VM, error) }`
  - `VM` interface `{ Envd() *envd.Client; Destroy(ctx context.Context) error }`
  - `node.NewLocalManager(baseDir string) VMManager`: runs envd in-process on a unix socket per session. **Insecure, for development only.**
- Produces, in `nodetest` (`internal/sandbox/node/nodetest/suite.go`): the conformance suite every backend must pass.
  - `nodetest.Options{Isolated bool}`
  - `nodetest.RunVMManagerSuite(t *testing.T, newManager func(t *testing.T) node.VMManager, opts Options)`
  - Subtests:
    - `ExecBash`
    - `PythonStatePersists`
    - `FilesRoundTrip`
    - `PathEscapeRejected`
    - `DestroyIsIdempotent`
    - `SessionsDoNotShareWorkspace`: a file written in session A is not visible in session B
    - when `opts.Isolated`, also `NoNetworkInterface` (only `lo` in `/proc/net/dev`) and `RootFSReadOnly`
  - Task 6 runs the suite against `NewLocalManager` with `Isolated: false`. Tasks 7 and 7a run it with `Isolated: true`.
  - `node.Config{NodeID string; Capacity int}`
  - `node.New(cfg Config, nc *nats.Conn, js jetstream.JetStream, vms VMManager) *Daemon`; `(*Daemon).Run(ctx context.Context) error`

**Daemon behaviour:**
- **Claiming sessions:** a durable pull consumer `sandboxd` on `SANDBOX_SESSIONS`. Fetch one message only while active sessions < Capacity.
- **On create:** start the VM, stage each file from `ws-<tenant>` into the workspace, subscribe to `SubjCmd`, publish `Result{Kind: assigned, NodeID, SessionID, AwakeableID}` to `SubjResult`, then ack the message.
- **On a command:** reply with `Ack{Accepted: true}` immediately, then run it asynchronously:
  - publish each frame (JSON `OutputFrame` plus JobID) to `SubjOut` as it arrives;
  - cap Stdout and Stderr at `proto.MaxStreamBytes` each, and set `Truncated`;
  - when truncated, upload the full stdout+stderr to `ws-<tenant>` at `outputs/<sid>/<jobid>.log` and set `FullOutputKey`;
  - `OpExport` copies a workspace file to `ws-<tenant>` at `artifacts/<sid>/<path>` and sets `ExportKey`;
  - `OpDestroy` destroys the VM, unsubscribes and frees capacity;
  - finally publish the Result to `SubjResult`.
- **Deduplication:** keep a map from JobID to Result per session. A repeated JobID re-publishes the cached Result without executing again. If it's still running, the repeat is acked and nothing else happens.
- **Heartbeat:** put `{node, capacity, active}` in KV `sandbox_nodes` under key NodeID every 10 s.
- **`cmd/sandboxd`:** flags `--node-id`, `--nats-url`, `--nats-creds`, `--capacity`, `--backend=firecracker|local`. `--backend=local` exits with an error unless `--insecure-local` is also set, and logs a warning when it is.

- [ ] **Step 1: Write the failing tests**

```go
func TestCreateAssignsAndStagesFiles(t *testing.T) {
	nc, js := testenv.NATS(t)
	putObject(t, js, "t1", "uploads/s1/a.csv", "x,y\n1,2\n")
	startDaemon(t, nc, js, node.Config{NodeID: "n1", Capacity: 2})
	res := createSession(t, js, proto.CreateMsg{SessionID: "s1", Tenant: "t1", AwakeableID: "aw1",
		Files: []proto.StageFile{{ObjectKey: "uploads/s1/a.csv", Path: "a.csv"}}})   // waits on sandbox.results.*.s1
	// res.Kind == "assigned"; res.NodeID == "n1"; res.AwakeableID == "aw1"
	r := command(t, nc, "n1", "s1", proto.Command{JobID: "j1", Op: proto.OpReadFile, Path: "a.csv"})
	// string(r.Data) == "x,y\n1,2\n"
}

func TestCapacityLimitsClaims(t *testing.T) {
	// Capacity 1; create s1 and s2 -> only s1 assigned within 1s
	// destroy s1 -> s2 assigned within 3s
}

func TestExecStreamsAndTruncates(t *testing.T) {
	// subscribe SubjOut("n1","s1") and count frames
	r := command(t, nc, "n1", "s1", proto.Command{JobID: "j2", Op: proto.OpExec,
		Exec: &proto.ExecRequest{Lang: "bash", Code: "head -c 100000 /dev/zero | tr '\\0' a"}})
	// r.Exit.Code == 0; len(r.Stdout) == proto.MaxStreamBytes; r.Truncated
	// object at r.FullOutputKey has length >= 100000; at least one frame was received on SubjOut
}

func TestDuplicateJobExecutesOnce(t *testing.T) {
	cmd := proto.Command{JobID: "j3", Op: proto.OpExec, Exec: &proto.ExecRequest{Lang: "bash", Code: "echo x >> count.txt"}}
	r1 := command(t, nc, "n1", "s1", cmd)
	r2 := command(t, nc, "n1", "s1", cmd)
	// reflect.DeepEqual(r1, r2); file count.txt contains exactly one line
}

func TestExport(t *testing.T) {
	// write "out.html" then OpExport -> r.ExportKey == "artifacts/s1/out.html" and object content matches
}

func TestParseResultSubject(t *testing.T) {
	// ParseResultSubject("sandbox.results.n1.s1") == ("n1","s1",true); "sandbox.results.n1" -> ok false
}
```

- [ ] **Step 2: Run** `go test ./internal/sandbox/node/`. Expected: FAIL.
- [ ] **Step 3: Implement** the proto additions, the local manager, the daemon and `cmd/sandboxd`, as specified above.
- [ ] **Step 4: Run** `go test ./internal/sandbox/...`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(sandboxd): NATS-driven session daemon with local backend`

---

### Task 7: Firecracker backend, sandbox image, Lima dev VM

**Files:**
- Create: `internal/sandbox/node/firecracker_linux.go`, `internal/sandbox/node/vsockdial.go`, `cmd/envd/main.go`
- Create: `images/base/Dockerfile`, `images/base/requirements.txt`, `images/base/envd-init`, `images/build.sh`, `images/fetch-kernel.sh`, `images/kernel.sha256`
- Create: `deploy/lima/fc.yaml`. Modify: `mise.toml` (tasks `image`, `kernel`, `fc-vm`)
- Test: `internal/sandbox/node/firecracker_linux_test.go`. Linux-only through the file-name suffix. Skips at runtime under `-short`, without `/dev/kvm`, when not root, or when the `FC_*` env vars are unset. Runs `nodetest.RunVMManagerSuite` with `Isolated: true` plus the tests below.

**Interfaces:**
- Consumes: `VMManager`, `VM`, `VMSpec` (Task 6), `envd.NewClient` (Task 4), `proto.EnvdVsockPort`
- Produces:
  - `node.FirecrackerConfig{FirecrackerBin, JailerBin, KernelPath, ImagesDir, ChrootBase string; UID, GID int}`. The image file is `<ImagesDir>/<Image>.ext4`.
  - `node.NewFirecrackerManager(cfg FirecrackerConfig) (VMManager, error)`
  - `node.DialFirecrackerVsock(udsPath string, port uint32) func(ctx context.Context) (net.Conn, error)`: connects to the UDS, writes `"CONNECT <port>\n"`, expects a line starting with `"OK "`
  - `cmd/envd` flags: `--vsock-port` (default 5000), `--root` (default `/workspace`), `--unix` (path, for development)

**VM setup:**
- Always launched through the jailer.
- Machine: `VCPU` / `MemMiB` from the spec, defaulting to 2 / 2048.
- Drives:
  - rootfs: read-only
  - workspace: sparse `WorkspaceMiB` (default 4096) file formatted with `mkfs.ext4`, read-write
- One vsock device: CID 3, with its UDS inside the chroot.
- **No network interfaces.**
- Boot args: `console=ttyS0 reboot=k panic=1 pci=off init=/sbin/envd-init`.
- Ready check: poll `List(ctx, "")` until it succeeds, for up to 10 s.
- `Destroy`: stop the VM and remove the chroot directory.

**Image:**
- Debian slim with `python3` plus `requirements.txt`, pinned: pandas, polars, duckdb, pyarrow, matplotlib, openpyxl.
- `bash`, `coreutils`.
- `envd`, built with `CGO_ENABLED=0` for the target arch.
- `envd-init`: mounts proc, sys and dev; mounts `/dev/vdb` on `/workspace`; then `exec /usr/local/bin/envd`.

**Build scripts:**
- `images/build.sh <arch>`: `docker build` → `docker export` → `mkfs.ext4 -d` → `build/images/base-<arch>.ext4`.
- `images/fetch-kernel.sh`: downloads the guest kernel from Firecracker's CI artifacts for the pinned Firecracker release, and checks it against `kernel.sha256`.

**Lima (`deploy/lima/fc.yaml`):** `vmType: vz`, `nestedVirtualization: true`, 8 CPUs, 32 GiB, the repo mounted read-write, and provisioning that installs the pinned Firecracker and jailer.

- [ ] **Step 1: Write the failing tests**

```go
func TestFirecrackerExecAndIsolation(t *testing.T) {
	vms := mustFC(t)                               // config from env FC_* ; skip if /dev/kvm missing
	vm, err := vms.Start(ctx, node.VMSpec{SessionID: "fc1", Tenant: "t1", Image: "base"})
	defer vm.Destroy(ctx)
	out, exit := execVM(t, vm, "bash", "cat /proc/net/dev | tail -n +3 | awk -F: '{print $1}' | tr -d ' '")
	// exit.Code == 0; out == "lo\n"   (no NIC besides loopback)
	_, errs, exit := execVMFull(t, vm, "python", "import socket; socket.create_connection(('1.1.1.1', 53), 2)")
	// exit.Code == 1 and errs mentions "Network is unreachable" or "OSError"
	out, _ = execVM(t, vm, "python", "import duckdb; print(duckdb.sql('select 42').fetchone()[0])")
	// out == "42\n"
}

func TestFirecrackerDestroyCleansUp(t *testing.T) {
	// after Destroy: chroot dir for "fc2" no longer exists; no firecracker process with that id (pgrep -f fc2 exits 1)
}
```

- [ ] **Step 2:** Run `mise run fc-vm`, then in the Lima VM run `mise run kernel` and `mise run image`, then `sudo -E mise exec -- go test -run Firecracker ./internal/sandbox/node/`. Expected: FAIL (`NewFirecrackerManager` undefined).
- [ ] **Step 3: Implement** the Firecracker manager, the vsock dialer, `cmd/envd`, the image files, the scripts and the Lima config, as specified above.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `feat(sandbox): firecracker backend, base image and Lima dev VM`

---

### Task 7a: Docker backend (default for local development)

**Files:**
- Create: `internal/sandbox/node/docker.go`
- Modify: `cmd/envd/main.go` (add the `--connect` mode), `cmd/sandboxd/main.go` (add `--backend=docker`)
- Test: `internal/sandbox/node/docker_test.go`. Skips at runtime under `-short` or if `docker info` fails. Runs `nodetest.RunVMManagerSuite` with `Isolated: true` plus the tests below.

**Interfaces:**
- Consumes: `VMManager`, `VM`, `VMSpec` (Task 6), the `images/base` image (Task 7, built with `docker build -t agent-sandbox-base:dev images/base`), `envd.NewClient` (Task 4)
- Produces:
  - `node.DockerConfig{DockerBin string /* default "docker" */; ImagePrefix string /* default "agent-sandbox-" */}`. The image name is `<prefix><Image>:dev`.
  - `node.NewDockerManager(cfg DockerConfig) (VMManager, error)`
  - `envd --connect <socket>`: a stdio↔unix-socket relay. It copies stdin to the socket and the socket to stdout, then exits when either side closes.

**Container settings** (all required):
- `--network none`
- `--read-only` and `--tmpfs /tmp:size=256m`
- `--cap-drop ALL` and `--security-opt no-new-privileges`
- `--pids-limit 256`, `--memory <MemMiB>m`, `--cpus <VCPU>`
- `--user 1000:1000`
- a named volume `ws-<sid>` mounted at `/workspace`, with **no host bind mounts**
- label `agent-runtime.session=<sid>`
- entrypoint: `envd --unix /run/envd/envd.sock --root /workspace`, with `/run/envd` as a tmpfs

**Transport:** each envd connection is a new `docker exec -i <ctr> envd --connect /run/envd/envd.sock` process. The dial function wraps that process's stdin and stdout as a `net.Conn`. This works with no network at all, the same way vsock does for Firecracker.

**Lifecycle:**
- `Start` waits for `List(ctx, "")` to succeed, for up to 10 s.
- `Destroy` runs `docker rm -f`, then `docker volume rm`.
- On startup, sandboxd removes leftover containers carrying the label.

**Backend flags (replaces the backend flags in Task 6):**
- `--backend` defaults to `firecracker`.
- `docker` and `local` require `--allow-dev-backends`, and log a warning that their isolation is development-grade.
- `local` additionally keeps its `--insecure-local` requirement.

- [ ] **Step 1: Write the failing tests**

```go
func TestDockerExecAndIsolation(t *testing.T) {
	vms := mustDocker(t)
	vm, err := vms.Start(ctx, node.VMSpec{SessionID: "dk1", Tenant: "t1", Image: "base", VCPU: 1, MemMiB: 1024})
	defer vm.Destroy(ctx)
	out, exit := execVM(t, vm, "bash", "cat /proc/net/dev | tail -n +3 | awk -F: '{print $1}' | tr -d ' '")
	// exit.Code == 0; out == "lo\n"
	_, errs, exit := execVMFull(t, vm, "bash", "touch /usr/x")
	// exit.Code != 0; errs mentions "Read-only file system"
	out, _ = execVM(t, vm, "bash", "id -u")
	// out == "1000\n"
	out, _ = execVM(t, vm, "python", "import duckdb; print(duckdb.sql('select 42').fetchone()[0])")
	// out == "42\n"
}

func TestDockerDestroyCleansUp(t *testing.T) {
	// after Destroy: `docker ps -a --filter label=agent-runtime.session=dk2 -q` is empty; `docker volume inspect ws-dk2` fails
}
```

- [ ] **Step 2: Run** `docker build -t agent-sandbox-base:dev images/base && mise exec -- go test -run Docker ./internal/sandbox/node/`. Expected: FAIL.
- [ ] **Step 3: Implement** the Docker manager, the dialer and `envd --connect`.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `feat(sandbox): docker dev backend with no network and read-only rootfs`

---

### Task 8: SandboxSession Virtual Object, Restate ingress client, bridge

**Files:**
- Create: `internal/restatex/ingress.go`, `internal/sandbox/session/session.go`, `internal/sandbox/bridge/bridge.go`, `internal/testenv/restate.go`, `cmd/bridge/main.go`
- Test: `internal/sandbox/bridge/verify_test.go`, `internal/restatex/ingress_test.go`, `internal/sandbox/session/session_integration_test.go` (skips under `-short` or without Docker)

**Interfaces:**
- Consumes: `proto.*` and `node.*` (Task 6), `natsx`, `testenv.NATS`
- Produces:
  - `restatex.Ingress{BaseURL string; HC *http.Client}` with:
    - `Call(ctx, service, key, handler string, in, out any) error`: POST `{base}/{service}/{url.PathEscape(key)}/{handler}`; an empty key means a service or workflow call without a key
    - `Send(...)`: the same, plus `/send`
    - `ResolveAwakeable(ctx, id string, payload any) error`: POST `{base}/restate/awakeables/{id}/resolve`
    - `WorkflowOutput(ctx, workflow, key string, out any) error`: GET `{base}/restate/workflow/{workflow}/{key}/output`
    - every non-2xx response is returned as `*restatex.HTTPError{Status int; Body string}`, so callers can `errors.As` it
  - `session.Assignment{Tenant, NodeID, Status /*"pending"|"active"|"destroyed"*/, PendingAwakeable string}`
  - `session.EnsureRequest{Tenant, Image string; Files []proto.StageFile}`
  - `session.Object{NC *nats.Conn; JS jetstream.JetStream}`, registered as Virtual Object `"SandboxSession"`, keyed by sandbox session ID, with handlers:
    - `Ensure(ctx restate.ObjectContext, req EnsureRequest) (Assignment, error)`: creates the session if it doesn't exist yet; idempotent
    - `Do(ctx restate.ObjectContext, cmd proto.Command) (proto.Result, error)`: sets `JobID = "<sid>-<n>"` from a state counter, plus `SessionID` and `AwakeableID`
    - `Destroy(ctx restate.ObjectContext) error`
    - `GetAssignment(ctx restate.ObjectSharedContext) (Assignment, error)`
  - `bridge.Verify(subjNode, subjSID string, a session.Assignment, r proto.Result) error`
  - `bridge.Ingress` interface `{ GetAssignment(ctx, sid string) (session.Assignment, error); ResolveAwakeable(ctx, id string, payload any) error }`
  - `bridge.New(js jetstream.JetStream, nc *nats.Conn, ing Ingress, pub events.Publisher) *Bridge`; `(*Bridge).Run(ctx) error`
  - `bridge.RelayFrame(subjNode, sid string, a session.Assignment, frame []byte, pub events.Publisher) error`. This is how sandbox stdout reaches the UI: nodes may not publish run events themselves, so the bridge subscribes to `sandbox.node.*.*.out` and relays each frame, but only when `a.Status == "active"` and `a.NodeID == subjNode`. The relayed event is `CUSTOM`, sent to run `sid` (sandbox session ID = run ID), with `Tenant = a.Tenant` and payload `{"name":"sandbox.output","job_id":...,"stream":...,"data":...}`. Assignments are cached for 10 s.
  - `testenv.RestateEndpoint(t, defs ...restate.ServiceDefinition) restatex.Ingress`: skips under `-short` or without Docker. Steps:
    1. serve the definitions on `127.0.0.1:<free port>`;
    2. start a pinned `restatedev/restate` container through testcontainers-go with host port access (`HostAccessPorts`);
    3. register `http://host.testcontainers.internal:<port>` with `force: true` via the container's admin API;
    4. return an `Ingress` for the container's mapped ingress port.

**Handler logic:**
- **`Ensure`:**
  1. If status is `active`, return the assignment.
  2. Otherwise create an awakeable and store `PendingAwakeable` and status `pending`.
  3. In `restate.Run`, publish a `CreateMsg` to `SubjCreate` with header `Nats-Msg-Id: <sid>`.
  4. Wait for the awakeable result (a `proto.Result`), then store `NodeID` and status `active`.
- **`Do`:**
  1. Fail with a terminal error unless status is `active`.
  2. Create an awakeable and store `PendingAwakeable`.
  3. In `restate.Run`, send a NATS request to `SubjCmd(node, sid)` with a 5 s timeout. Treat a non-accepted ack or no responders as a retryable error, capped at 5 attempts, then return the terminal error `"sandbox node unavailable"`.
  4. Race the awakeable against `restate.After(exec timeout + 30s)`. On timeout, return `Result{Error: "sandbox timeout"}`.
  5. Clear `PendingAwakeable`.
- **`Destroy`:** if `active`, send `OpDestroy` the same way, then set status `destroyed`.

**`bridge.Verify` rules** (any violation is rejected, logged as a security event and acked, not redelivered):
- `r.SessionID == subjSID`
- `a.PendingAwakeable != ""` and `r.AwakeableID == a.PendingAwakeable`
- if `r.Kind == assigned`: `a.Status == "pending"` and `r.NodeID == subjNode`
- if `r.Kind == command`: `a.Status == "active"` and `a.NodeID == subjNode`

**Bridge loop:** a durable consumer `bridge` on `SANDBOX_RESULTS`. For each message: `ParseResultSubject` → `GetAssignment` → `Verify` → `ResolveAwakeable(r.AwakeableID, r)` → ack. On ingress errors, nak with a 1 s delay.

- [ ] **Step 1: Write the failing tests**

```go
func TestVerify(t *testing.T) {
	active := session.Assignment{NodeID: "n1", Status: "active", PendingAwakeable: "aw1"}
	pending := session.Assignment{Status: "pending", PendingAwakeable: "aw0"}
	cmd := proto.Result{Kind: proto.ResultCommand, SessionID: "s1", AwakeableID: "aw1"}
	cases := []struct{ name, node, sid string; a session.Assignment; r proto.Result; ok bool }{
		{"good command", "n1", "s1", active, cmd, true},
		{"wrong node", "n2", "s1", active, cmd, false},
		{"wrong awakeable", "n1", "s1", active, withAw(cmd, "awX"), false},
		{"sid mismatch", "n1", "s2", active, cmd, false},
		{"claim while pending", "n3", "s1", pending, proto.Result{Kind: proto.ResultAssigned, SessionID: "s1", AwakeableID: "aw0", NodeID: "n3"}, true},
		{"claim spoofs node", "n3", "s1", pending, proto.Result{Kind: proto.ResultAssigned, SessionID: "s1", AwakeableID: "aw0", NodeID: "n1"}, false},
		{"claim when active", "n1", "s1", active, proto.Result{Kind: proto.ResultAssigned, SessionID: "s1", AwakeableID: "aw1", NodeID: "n1"}, false},
	}
	// for each: (bridge.Verify(...) == nil) == c.ok
}

func TestRelayFrame(t *testing.T) {
	pub := &fakePub{}
	a := session.Assignment{Tenant: "t1", NodeID: "n1", Status: "active"}
	must(t, bridge.RelayFrame("n1", "r1", a, []byte(`{"job_id":"r1-1","stream":"stdout","data":"hi"}`), pub))
	// one event: Type CUSTOM, RunID "r1", Tenant "t1", payload name "sandbox.output", data "hi"
	err := bridge.RelayFrame("n2", "r1", a, []byte(`{}`), pub)
	// err != nil; still exactly one event published
}

func TestIngressPaths(t *testing.T) {
	// httptest records paths:
	// Call(ctx,"Session","acme/s1","Send",in,&out)        -> POST /Session/acme%2Fs1/Send
	// ResolveAwakeable(ctx,"sign_1abc", payload)          -> POST /restate/awakeables/sign_1abc/resolve
	// WorkflowOutput(ctx,"Run","r1",&out)                 -> GET  /restate/workflow/Run/r1/output
}

func TestSandboxSessionEndToEnd(t *testing.T) {
	nc, js := testenv.NATS(t)       // NATS in-process; daemon (local backend) and bridge run in-process against it
	ing := testenv.RestateEndpoint(t, restate.Reflect(&session.Object{NC: nc, JS: js}))
	startDaemon(t, nc, js, node.Config{NodeID: "n1", Capacity: 2}); startBridge(t, js, ing)
	var a session.Assignment
	must(t, ing.Call(ctx, "SandboxSession", "s1", "Ensure", session.EnsureRequest{Tenant: "t1", Image: "base"}, &a))
	// a.Status == "active"; a.NodeID == "n1"
	var r proto.Result
	must(t, ing.Call(ctx, "SandboxSession", "s1", "Do", proto.Command{Op: proto.OpExec, Exec: &proto.ExecRequest{Lang: "bash", Code: "echo hi"}}, &r))
	// r.Stdout == "hi\n"; r.JobID == "s1-1"
}
```

Note: the in-process NATS server isn't reachable from the Restate container, but it doesn't need to be. Only the service endpoint (this process) talks to NATS.

- [ ] **Step 2: Run** `mise exec -- go test ./internal/sandbox/bridge/ ./internal/restatex/ ./internal/sandbox/session/` (without `-short`). Expected: FAIL.
- [ ] **Step 3: Implement** the ingress client, the Virtual Object, Verify, the bridge loop, `testenv.RestateEndpoint` and `cmd/bridge` (flags `--nats-url`, `--restate-ingress`).
- [ ] **Step 4: Run** both commands. Expected: PASS.
- [ ] **Step 5: Commit** `feat(sandbox): SandboxSession object and results bridge`

---

### Task 9: Tools: interface, registry, built-in and sandbox tools

**Files:**
- Create: `internal/tools/tool.go`, `internal/tools/registry.go`, `internal/tools/builtin.go`, `internal/tools/sandboxtools.go`
- Test: `internal/tools/registry_test.go`, `internal/tools/builtin_test.go`, `internal/tools/sandboxtools_test.go` (fakes for Sandbox and Publisher)

**Interfaces:**
- Consumes: `llm.ToolSpec`, `llm.ToolCall`, `skills.Catalog`, `events.Publisher`, `events.Event`, `proto.Result`, `proto.FileInfo`
- Produces:
  - `tools.Kind`: `KindLocal`, `KindSandbox`
  - `tools.Result{Content string; IsError bool}`
  - `tools.Sandbox` interface:
    - `Exec(ctx context.Context, lang, code string, timeoutSec int) (proto.Result, error)`
    - `WriteFile(ctx, path string, data []byte) error`
    - `ReadFile(ctx, path string) ([]byte, error)`
    - `List(ctx, path string) ([]proto.FileInfo, error)`
    - `Export(ctx, path string) (string, error)`
  - `tools.Env{Tenant, RunID, StepID string; Skills *skills.Catalog; Sandbox Sandbox; Events events.Publisher}`
  - `tools.Tool` interface `{ Spec() llm.ToolSpec; Kind() Kind; Invoke(ctx context.Context, env Env, args json.RawMessage) (Result, error) }`
  - `tools.NewRegistry(ts ...Tool) *Registry`; `(*Registry).Specs() []llm.ToolSpec` (sorted by name); `(*Registry).Lookup(name string) (Tool, bool)`
  - `(*Registry).Invoke(ctx, env Env, call llm.ToolCall) (Result, error)`: an unknown tool returns `Result{IsError: true, Content: "unknown tool: <name>"}`; invalid JSON arguments return `Result{IsError: true, Content: "invalid arguments: ..."}`; a Go error is returned only for infrastructure failures from the Sandbox
  - `tools.Builtins() []Tool`: `activate_skill`, `read_skill_file`, `update_plan`
  - `tools.SandboxTools() []Tool`: `bash`, `python`, `read_file`, `write_file`, `list_files`, `export_artifact`

**Tool contracts:**

| Tool | Arguments | Result content |
|---|---|---|
| `activate_skill` | `{name}` | `<skill name="N">` + body + `\nFiles:\n- <each file>` + `</skill>`; unknown name → error result |
| `read_skill_file` | `{name, path}` | the file contents; `ErrPathEscape` → error result `"path not allowed"` |
| `update_plan` | `{items:[{title, status}]}`, status ∈ `pending`, `in_progress`, `done` | publishes `STATE_SNAPSHOT` with payload `{"plan":items}`, returns `"plan updated"`; any other status → error result |
| `bash`, `python` | `{code, timeout_sec?}` (default 120, clamped to 600) | `"exit_code: N\n--- stdout ---\n<stdout>\n--- stderr ---\n<stderr>"`, plus lines as they apply: `"[output truncated; full output saved as <key>]"`, `"[timed out]"`, `"[python interpreter restarted; variables lost]"`. `IsError` when the exit code ≠ 0 |
| `read_file` | `{path}` | text capped at 32768 bytes, with `"[truncated]"` appended when cut |
| `write_file` | `{path, content}` | `"wrote N bytes to <path>"` |
| `list_files` | `{path?}` | one line per entry: `path<TAB>size` (`/` suffix for directories) |
| `export_artifact` | `{path}` | `"exported as <key>"` |

- [ ] **Step 1: Write the failing tests**

```go
func TestRegistryUnknownAndBadArgs(t *testing.T) {
	r := tools.NewRegistry(tools.Builtins()...)
	res, err := r.Invoke(ctx, env, llm.ToolCall{ID: "c1", Name: "nope", Arguments: json.RawMessage(`{}`)})
	// err nil; res.IsError; res.Content == "unknown tool: nope"
	res, err = r.Invoke(ctx, env, llm.ToolCall{ID: "c2", Name: "activate_skill", Arguments: json.RawMessage(`{"name":`)})
	// err nil; res.IsError; strings.HasPrefix(res.Content, "invalid arguments")
}

func TestActivateSkill(t *testing.T) {
	// catalog with data-analyst (body "Use duckdb.", file scripts/p.py)
	// content contains `<skill name="data-analyst">`, "Use duckdb.", "- scripts/p.py"; unknown -> IsError
}

func TestReadSkillFileEscape(t *testing.T) {
	// {"name":"data-analyst","path":"../x"} -> IsError, Content "path not allowed"
}

func TestUpdatePlanPublishes(t *testing.T) {
	pub := &fakePub{}
	res := invoke(t, "update_plan", `{"items":[{"title":"load","status":"done"},{"title":"chart","status":"in_progress"}]}`, withPub(pub))
	// res.Content == "plan updated"; len(pub.events)==1; pub.events[0].Type == events.StateSnapshot
	// payload == `{"plan":[{"title":"load","status":"done"},{"title":"chart","status":"in_progress"}]}`
	bad := invoke(t, "update_plan", `{"items":[{"title":"x","status":"later"}]}`, withPub(pub))
	// bad.IsError
}

func TestPythonFormatting(t *testing.T) {
	sb := &fakeSandbox{exec: proto.Result{Exit: &proto.ExitInfo{Code: 1, KernelRestarted: true, TimedOut: true},
		Stdout: "a", Stderr: "b", Truncated: true, FullOutputKey: "outputs/s1/j1.log"}}
	res := invoke(t, "python", `{"code":"x","timeout_sec":9999}`, withSandbox(sb))
	// sb.lastTimeout == 600; res.IsError
	// res.Content == "exit_code: 1\n--- stdout ---\na\n--- stderr ---\nb\n[output truncated; full output saved as outputs/s1/j1.log]\n[timed out]\n[python interpreter restarted; variables lost]"
}

func TestKinds(t *testing.T) {
	// every tool in Builtins() is KindLocal, every tool in SandboxTools() is KindSandbox
	// Specs() names sorted; every Parameters is valid JSON with "type":"object"
}
```

- [ ] **Step 2: Run** `go test ./internal/tools/`. Expected: FAIL.
- [ ] **Step 3: Implement** the tools per the contracts table.
- [ ] **Step 4: Run** `go test ./internal/tools/`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(tools): registry, built-in skill/plan tools and sandbox tools`

---

### Task 10: Agent loop, Run workflow, Session object, runtime binary

**Files:**
- Create: `internal/agent/loop.go`, `internal/agent/prompt.go`, `internal/agent/modelstep.go`, `internal/agent/run.go`, `internal/agent/session.go`, `internal/sandbox/session/restatesandbox.go`, `cmd/runtime/main.go`, `deploy/dev/register.sh`
- Test: `internal/agent/loop_test.go`, `internal/agent/prompt_test.go`, `internal/agent/modelstep_test.go`, `internal/agent/run_integration_test.go` (skips under `-short` or without Docker)

**Interfaces:**
- Consumes: `llm.*` (Task 3), `tools.*` (Task 9), `skills.Catalog` (Task 2), `events.*` (Task 1), `session.Object`, `session.EnsureRequest` and `restatex.Ingress` (Task 8), `testenv.*`
- Produces:
  - `agent.Durable` interface:
    - `Model(stepID string, req llm.CompletionRequest) (llm.Completion, error)`
    - `Tool(stepID string, call llm.ToolCall) (tools.Result, error)`
  - `agent.LoopInput{System, Model string; History []llm.Message; Tools []llm.ToolSpec; MaxSteps int}`
  - `agent.LoopOutput{Messages []llm.Message /* new messages only */; Final string; Steps int; StopReason string /* "final"|"max_steps" */}`
  - `agent.Loop(d Durable, in LoopInput) (LoopOutput, error)`. Step IDs: model call i is `"m<i>"`; tool call j of model call i is `"t<i>-<j>"`; i counts from 1. Tool results become `Message{Role: "tool", ToolCallID, Content}`, with the prefix `"ERROR: "` when `IsError`.
  - `agent.SystemPrompt(sk []skills.Summary) string`
  - `agent.StepMeta{Tenant, RunID, StepID string}`
  - `agent.StreamModelStep(ctx context.Context, c llm.Client, pub events.Publisher, m StepMeta, req llm.CompletionRequest) (llm.Completion, error)`. It generates an attempt ID with `crypto/rand` and publishes, all with that attempt ID: `STEP_STARTED`, `TEXT_MESSAGE_START`, one `TEXT_MESSAGE_CONTENT` per text delta (payload `{"delta":...}`), `TOOL_CALL_ARGS` per argument fragment, `TEXT_MESSAGE_END`, `STEP_FINISHED`.
  - `session.NewRestateSandbox(ctx restate.Context, sid string, req session.EnsureRequest) tools.Sandbox`: calls `Ensure` lazily on first use, then `Do`. It ignores its `context.Context` argument in favour of the Restate context.
  - `agent.RunInput{Tenant, SessionID, RunID string; History []llm.Message; Files []proto.StageFile}`
  - `agent.RunOutput{Final, StopReason string; Messages []llm.Message}`
  - `agent.RunWorkflow{LLM llm.Client; Model, Image string; MaxSteps int; Registry *tools.Registry; Skills *skills.Catalog; Pub events.Publisher}`: Restate workflow `"Run"` with `(w *RunWorkflow) Run(ctx restate.WorkflowContext, in RunInput) (RunOutput, error)`
  - `agent.SessionObject{}`: Virtual Object `"Session"`, key `"<tenant>/<session>"`, with handlers:
    - `Send(ctx restate.ObjectContext, in SendInput) (SendOutput, error)`; `SendInput{Message string; Files []proto.StageFile}`; `SendOutput{RunID string}`
    - `Complete(ctx restate.ObjectContext, in CompleteInput) error`; `CompleteInput{RunID string; Messages []llm.Message}`

**Run workflow behaviour:**
- Sandbox session ID = RunID (one VM per run). The first message of `History` is preceded by a user note listing the staged files at `/workspace/<path>`.
- The `Durable` adapter:
  - **Model step:** `restate.Run(ctx, func(rc) { return StreamModelStep(...) })`.
  - **Tool step with `KindLocal`:** `restate.Run` around `Registry.Invoke`.
  - **Tool step with `KindSandbox`:** `Registry.Invoke` called directly with `NewRestateSandbox`, because sandbox tools make durable Restate calls themselves.
  - Both kinds publish `TOOL_CALL_START`, `TOOL_CALL_END` and `TOOL_CALL_RESULT` inside a `restate.Run`.
- **Lifecycle:** `RUN_STARTED` first. At the end, `RUN_FINISHED` with payload `{"final":...}`, or `RUN_ERROR`. Then `Destroy` the sandbox if it was created. Then `ObjectSend` `Session.Complete`.
- Defaults: `MaxSteps` 25.

**Session object behaviour:**
- `Send`: if state `active_run` is set, return a terminal error with code 409 `"run in progress"`. Otherwise:
  1. `runID = restate.Rand(ctx).UUID()` (dashes removed);
  2. append the user message to state `history`;
  3. set `active_run`;
  4. `restate.WorkflowSend(ctx, "Run", runID, "Run").Send(RunInput{...})`.
- `Complete`: append the messages to `history` and clear `active_run`.

**`cmd/runtime`:** reads env `NATS_URL`, `LITELLM_URL`, `LITELLM_API_KEY`, `MODEL`, `SKILLS_DIR`, `SANDBOX_IMAGE` (default `base`) and `LISTEN` (default `:9080`). It binds `RunWorkflow`, `SessionObject` and `session.Object`, and runs `natsx.EnsureStreams`. `deploy/dev/register.sh` registers `http://host.docker.internal:9080`.

- [ ] **Step 1: Write the failing tests**

```go
func TestLoopFinalAnswer(t *testing.T) {
	d := &scripted{models: []llm.Completion{{Message: llm.Message{Role: "assistant", Content: "done"}, FinishReason: "stop"}}}
	out, err := agent.Loop(d, agent.LoopInput{MaxSteps: 5})
	// err nil; out.Final == "done"; out.Steps == 1; out.StopReason == "final"; d.modelStepIDs == []string{"m1"}
}

func TestLoopToolThenFinal(t *testing.T) {
	call := llm.ToolCall{ID: "c1", Name: "python", Arguments: json.RawMessage(`{"code":"print(1)"}`)}
	d := &scripted{
		models: []llm.Completion{{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{call, withID(call, "c2")}}}, {Message: llm.Message{Role: "assistant", Content: "1"}}},
		tools:  []tools.Result{{Content: "exit_code: 0"}, {Content: "bad", IsError: true}},
	}
	out, _ := agent.Loop(d, agent.LoopInput{MaxSteps: 5})
	// d.toolStepIDs == []string{"t1-0","t1-1"}; d.modelStepIDs == []string{"m1","m2"}
	// out.Messages roles == ["assistant","tool","tool","assistant"]
	// out.Messages[1].ToolCallID == "c1"; out.Messages[2].Content == "ERROR: bad"; out.Final == "1"
	// second model request contains all 3 prior new messages
}

func TestLoopMaxSteps(t *testing.T) {
	// model always returns a tool call; MaxSteps 2 -> out.StopReason == "max_steps"; len(d.modelStepIDs) == 2
}

func TestSystemPrompt(t *testing.T) {
	p := agent.SystemPrompt([]skills.Summary{{Name: "data-analyst", Description: "Analyse tabular files."}})
	// contains "data-analyst", "Analyse tabular files.", "activate_skill", "/workspace"
}

func TestStreamModelStepAttempts(t *testing.T) {
	pub := &fakePub{}; c := fakeLLM("a", "b")
	m := agent.StepMeta{Tenant: "t1", RunID: "r1", StepID: "m1"}
	_, _ = agent.StreamModelStep(ctx, c, pub, m, req)
	_, _ = agent.StreamModelStep(ctx, c, pub, m, req)   // simulated retry
	// types of first 6 events == [STEP_STARTED, TEXT_MESSAGE_START, TEXT_MESSAGE_CONTENT, TEXT_MESSAGE_CONTENT, TEXT_MESSAGE_END, STEP_FINISHED]
	// all 6 share one non-empty Attempt; events 7..12 share a different Attempt; all StepID == "m1"
}

func TestRunEndToEnd(t *testing.T) {
	// fake LiteLLM (httptest): call 1 -> tool call python {"code":"print(6*7)"}; call 2 -> text "42"
	// in-process NATS, daemon (local backend), bridge; Restate endpoint with RunWorkflow, SessionObject, session.Object
	var so agent.SendOutput
	must(t, ing.Call(ctx, "Session", "t1/s1", "Send", agent.SendInput{Message: "what is 6*7?"}, &so))
	var out agent.RunOutput
	must(t, ing.WorkflowOutput(ctx, "Run", so.RunID, &out))
	// out.Final == "42"
	// replayed event types include RUN_STARTED, TOOL_CALL_START, TOOL_CALL_RESULT (payload contains "42"), RUN_FINISHED
	// second Send while first active -> error containing "run in progress" (send both back-to-back)
}
```

- [ ] **Step 2: Run** `mise exec -- go test ./internal/agent/` (without `-short`). Expected: FAIL.
- [ ] **Step 3: Implement** the loop, prompt, model step, RestateSandbox, Run workflow, Session object, `cmd/runtime` and `register.sh`.
- [ ] **Step 4: Run** both commands. Expected: PASS.
- [ ] **Step 5: Commit** `feat(agent): durable agent loop, Run workflow and Session object`

---

### Task 11: Public API (Connect): SendMessage and WatchRun

**Files:**
- Create: `buf.yaml`, `buf.gen.yaml`, `proto/laenenai/agentruntime/v1/runtime.proto`, `gen/go/...` (generated, committed)
- Create: `internal/apigw/server.go`, `internal/apigw/auth.go`, `cmd/apigw/main.go`
- Modify: `mise.toml`:
  - `generate` runs `buf generate`;
  - `generate-check` runs `buf generate` followed by `git diff --exit-code gen/`;
  - `lint` also runs `buf lint`.
- Test: `internal/apigw/server_test.go` (connect-go client against an `httptest` server)

**Interfaces:**
- Consumes: `restatex.Ingress` and `*restatex.HTTPError` (Task 8), `events.Replay` and `natsx.*` (Task 1), `agent.SendInput`, `agent.SendOutput` and `proto.StageFile` (Tasks 6 and 10)
- Produces, the API contract:

```proto
syntax = "proto3";
package laenenai.agentruntime.v1;

service SessionService {
  rpc SendMessage(SendMessageRequest) returns (SendMessageResponse);
}
service RunService {
  rpc WatchRun(WatchRunRequest) returns (stream RunEvent);
}

message SendMessageRequest {
  string session_id = 1;
  string message = 2;
  // DEV ONLY. Replaced by the app's signed presigned-URL manifest (spec §13a) in a later stage.
  repeated DevFile dev_files = 3;
}
message DevFile { string name = 1; bytes content = 2; }
message SendMessageResponse { string run_id = 1; }

message WatchRunRequest { string run_id = 1; uint64 after_seq = 2; }
message RunEvent {
  uint64 seq = 1;
  string type = 2;          // AG-UI event type, e.g. "TEXT_MESSAGE_CONTENT"
  string step_id = 3;
  string attempt = 4;
  string payload_json = 5;  // AG-UI payload, passed through unchanged
  google.protobuf.Timestamp ts = 6;
}
```

- Produces, in Go:
  - `apigw.SessionSender` interface `{ Call(ctx context.Context, service, key, handler string, in, out any) error }` (satisfied by `restatex.Ingress`)
  - `apigw.Config{DevAuth bool; MaxDevFileBytes int64 /* default 10 MiB total per request */}`
  - `apigw.New(cfg Config, js jetstream.JetStream, s SessionSender) http.Handler`, which mounts both Connect handlers

**Behaviour:**
- **Auth (development only):** a Connect interceptor reads headers `X-Tenant` and `X-User`, only when `DevAuth` is set. Otherwise every call gets `Unauthenticated`. OIDC comes in a later stage.
- **Validation:** tenant, session ID and run ID must pass `natsx.ValidID`, else `InvalidArgument`. A dev file's name is reduced to `filepath.Base` with `/` and `\` normalised; an empty result, `.` or `..` → `InvalidArgument`. More than `MaxDevFileBytes` in total → `ResourceExhausted`.
- **SendMessage:**
  1. Store each dev file in `ws-<tenant>` at `uploads/<sid>/<random>/<base name>`.
  2. Call `Session` / `<tenant>/<sid>` / `Send`.
  3. Return the run ID.
  4. A `*restatex.HTTPError` with status 409 → `FailedPrecondition` with the message "run in progress".
- **WatchRun:**
  - Uses `events.Replay` from `after_seq`.
  - If the first event's tenant isn't the caller's, return `NotFound` before sending anything.
  - The stream ends normally after `RUN_FINISHED` or `RUN_ERROR`.

- [ ] **Step 1: Write the proto, run `mise run generate`, then write the failing tests**

```go
func TestSendMessageStoresDevFiles(t *testing.T) {
	_, js := testenv.NATS(t); fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, js, fs)       // connect clients against httptest server
	res, err := c.sessions.SendMessage(ctx, withDev(connect.NewRequest(&v1.SendMessageRequest{
		SessionId: "s1", Message: "count rows",
		DevFiles: []*v1.DevFile{{Name: "../../etc/data.csv", Content: []byte("a\n1\n")}}}), "t1"))
	// err nil; res.Msg.RunId == "r1"
	// fs.service == "Session"; fs.key == "t1/s1"; fs.handler == "Send"; fs.in.Message == "count rows"
	// fs.in.Files[0].Path == "data.csv"; object fs.in.Files[0].ObjectKey in ws-t1 == "a\n1\n"
	// key has prefix "uploads/s1/" and suffix "/data.csv"
}

func TestAuthAndValidation(t *testing.T) {
	// DevAuth false -> connect.CodeUnauthenticated
	// DevAuth true, no X-Tenant -> CodeUnauthenticated
	// SessionId "a.b" -> CodeInvalidArgument; X-Tenant "x*y" -> CodeInvalidArgument; file name ".." -> CodeInvalidArgument
	// 11 MiB of dev files -> CodeResourceExhausted
}

func TestRunInProgress(t *testing.T) {
	// fakeSender returns &restatex.HTTPError{Status: 409} -> connect.CodeFailedPrecondition, message contains "run in progress"
}

func TestWatchRunReplayAndResume(t *testing.T) {
	_, js := testenv.NATS(t); pub := events.NewPublisher(js)
	publishAll(t, pub, "t1", "r1", events.RunStarted, events.TextMessageContent, events.RunFinished)
	got := drain(t, c.runs.WatchRun(ctx, withDev(connect.NewRequest(&v1.WatchRunRequest{RunId: "r1"}), "t1")))
	// seqs == [1,2,3]; types == ["RUN_STARTED","TEXT_MESSAGE_CONTENT","RUN_FINISHED"]; stream.Err() == nil
	got = drain(t, c.runs.WatchRun(ctx, withDev(connect.NewRequest(&v1.WatchRunRequest{RunId: "r1", AfterSeq: 2}), "t1")))
	// seqs == [3]
}

func TestWatchRunOtherTenant(t *testing.T) {
	// events for r1 published with tenant t1; WatchRun as t2 -> connect.CodeNotFound, zero messages received
}
```

- [ ] **Step 2: Run** `mise exec -- go test ./internal/apigw/`. Expected: FAIL.
- [ ] **Step 3: Implement** the handlers, the interceptor and `cmd/apigw` (env `NATS_URL`, `RESTATE_INGRESS`, `LISTEN` default `:8088`, `DEV_AUTH`).
- [ ] **Step 4: Run** `mise exec -- go test ./internal/apigw/` and `mise run generate-check`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(apigw): Connect API for SendMessage and WatchRun`

---

### Task 12: Example skill, smoke test, developer README

**Files:**
- Create: `skills/examples/data-analyst/SKILL.md`, `skills/examples/data-analyst/scripts/profile.py`, `scripts/smoke.sh`, `README.md`
- Test: `internal/skills/examples_test.go`

**Interfaces:**
- Consumes: every binary from the earlier tasks
- Produces: a runnable demo and the command that proves the skeleton works

**The `data-analyst` skill:**
- `description`: "Analyse CSV and Parquet files with DuckDB and pandas: profile columns, aggregate, chart."
- `allowed-tools`: `python bash read_file write_file list_files export_artifact`
- `metadata`: `x-runtime.sandbox.image: base`
- The body tells the agent to:
  1. run `scripts/profile.py <file>` first, via `python` with `exec(open('/skills/data-analyst/scripts/profile.py').read())` or via `bash`;
  2. use DuckDB SQL for aggregations;
  3. save charts to `/workspace/out/` and export them;
  4. keep `update_plan` current.

**Skill files in the sandbox (decided here):** for the skeleton, the runtime copies the activated skill's files into the workspace at `/workspace/.skills/<name>/` on activation, and the body refers to that path. The read-only `/skills` disk from the spec comes with the image work in a later stage.

- Modify: `internal/tools/builtin.go` so `activate_skill` writes the skill's files through `env.Sandbox.WriteFile` to `.skills/<name>/<file>`. Add a test asserting that the fake sandbox received `.skills/data-analyst/scripts/p.py`.
- **Change `activate_skill`'s `Kind()` to `KindSandbox`.** It now makes durable sandbox calls, so it must not run inside `restate.Run`. Update `TestKinds`: all built-ins are `KindLocal` except `activate_skill`.
- Update the body of `TestActivateSkill` in `internal/tools/builtin_test.go` accordingly.

**`scripts/smoke.sh`:**
1. Generates `sample.csv`: 1000 rows, columns `region`, `amount`, with regions `north`, `south`, `east`, `west` at 250 rows each.
2. Calls `SessionService/SendMessage` with `buf curl` (Connect protocol, headers `X-Tenant: dev`, `X-User: dev`), session `smoke$RANDOM`, `sample.csv` as a `dev_files` entry, and the message "How many rows per region are in sample.csv? Answer as region=count pairs."
3. Streams `RunService/WatchRun` with `buf curl`, reading the JSON lines with `jq`.
4. Exits 0 only if the `RUN_FINISHED` payload contains `north=250`, `south=250`, `east=250` and `west=250`.

**README:** prerequisites; `mise run dev-up`; running `runtime`, `bridge`, `sandboxd --backend=docker --allow-dev-backends` and `apigw`; `register.sh`; `smoke.sh`; and the Firecracker path through Lima (`mise run fc-vm`, then `sandboxd --backend=firecracker` inside the VM).

- [ ] **Step 1: Write the failing test**

```go
func TestExampleSkillsLoad(t *testing.T) {
	c, err := skills.LoadCatalog(os.DirFS("../../skills/examples"))
	// err nil; c.Get("data-analyst") ok; AllowedTools contains "python"; Files includes "scripts/profile.py"
}
```

- [ ] **Step 2: Run** `go test ./internal/skills/ ./internal/tools/`. Expected: FAIL.
- [ ] **Step 3: Implement** the skill, the `activate_skill` change, the smoke script and the README.
- [ ] **Step 4: Run** `mise run test`. Expected: PASS. Then run the full stack per the README, with a real LiteLLM model and `sandboxd --backend=docker --allow-dev-backends`, and run `mise run smoke`. Expected: exit 0.
- [ ] **Step 5:** Repeat the smoke test with `sandboxd --backend=firecracker` inside the Lima VM. Expected: exit 0.
- [ ] **Step 6: Commit** `feat: data-analyst example skill, smoke test and dev README`

---

### Task 13: agentgateway authorization spike (decision task)

**Files:**
- Create: `spikes/agentgateway/mcpserver/main.go` (Go MCP SDK; tools `echo{text}` and `delete_all{confirm}`)
- Create: `spikes/agentgateway/authz/main.go`: an Envoy ext_authz v3 gRPC server (`github.com/envoyproxy/go-control-plane/envoy/service/auth/v3`). It logs each `CheckRequest` as JSON and denies when the MCP tool name is `delete_all`.
- Create: `spikes/agentgateway/compose.yaml` (pinned agentgateway image plus both services), `spikes/agentgateway/config.yaml`, `spikes/agentgateway/client_test.go` (skips unless `SPIKE_AGENTGATEWAY=1`)
- Create: `docs/spikes/2026-12-agentgateway.md`

**Interfaces:**
- Produces: a written decision that the next plan (policy stage) consumes. Either "agentgateway with ext_authz", "agentgateway with native CEL MCP authorization plus a JWT claims check", or "Plan B: our own Go MCP proxy".

**What the spike must answer, each with evidence (log excerpts, configs):**
1. Does the ext_authz `CheckRequest` contain the MCP **tool name** and **arguments**? Try with request-body forwarding enabled.
2. Can agentgateway validate our per-call JWT and expose its claims (tenant, run, skill, label) to authorization?
3. Can it deny per tool name natively (CEL) when the external hook lacks the body?
4. Does streamable HTTP with MCP sessions work through it with our Go MCP SDK client?
5. Which agentgateway version was pinned, and which config surface did we rely on?

**Decision rule:**
- If (1), or (2) and (3), works → keep agentgateway.
- If neither works → Plan B, our own Go proxy (the design's §10 fallback).

- [ ] **Step 1: Write the failing spike test**

```go
func TestGatewayAuthz(t *testing.T) {
	sess := connectMCP(t, "http://localhost:3000/mcp", signedJWT(t, map[string]any{"tenant": "t1", "run": "r1"}))
	_, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi"}})
	// err nil
	_, err = sess.CallTool(ctx, &mcp.CallToolParams{Name: "delete_all", Arguments: map[string]any{"confirm": true}})
	// err != nil (denied)
	// authz log file contains an entry with "delete_all" and "confirm"
}
```

- [ ] **Step 2: Run** `docker compose -f spikes/agentgateway/compose.yaml up -d && SPIKE_AGENTGATEWAY=1 mise exec -- go test ./spikes/agentgateway/`. Expected: FAIL until the gateway is configured.
- [ ] **Step 3: Configure** agentgateway (MCP target, JWT authentication, ext_authz, and/or CEL rules) until the test passes. Or establish that it can't, and record the decision for Plan B.
- [ ] **Step 4: Write** `docs/spikes/2026-12-agentgateway.md` with the answers to questions 1–5, the evidence and the decision.
- [ ] **Step 5: Commit** `spike: agentgateway MCP authorization findings`

---

## Done when

- `mise run check` passes on macOS (Docker running) and Linux.
- `sudo -E mise exec -- go test -run Firecracker ./internal/sandbox/node/` passes in the Lima VM.
- `mise run smoke` exits 0 against both the Docker and the Firecracker backend.
- The agentgateway decision is recorded.
