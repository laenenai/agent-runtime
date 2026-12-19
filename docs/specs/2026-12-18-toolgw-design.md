# toolgw: our own MCP tool gateway — Design

- **Status:** **approved by the owner on 2026-12-18.** The contract changes in §7.5 also need the Kin lead's review, because Kin's tool servers verify the tokens toolgw forwards.
- **Owner decision (2026-12-18, first-hand):** build our own tool gateway (toolgw) instead of agentgateway, for more control; plan the features properly; design the configuration so multiple MCP servers hook in easily.
- **Inputs:** spike `spike/toolgw` (`df23122`): report `docs/spikes/2026-12-toolgw.md`, code `internal/toolgw`, `cmd/toolgw`, `deploy/dev/tool-providers.yaml`; the binaries plan (`2026-12-18-binaries.md`: toolgw becomes `agent-runtime serve toolgw`); contract §12.3 (allowed tools), §12c (qualified names), §12d (credentials), §12e (tool context); the kill-switch design (`2026-12-15-kill-switch-design.md`); `internal/toolauth`.
- **Plan:** `docs/superpowers/plans/2026-12-18-toolgw.md`.

## 1. What toolgw is, and what it is not

toolgw is the single entry point for **MCP tool calls from the runtime** to tool servers: the runtime's own (toolsd), operator-configured providers (third-party and internal MCP servers), and **app-hosted tools** (an app's `tools` capability). It verifies the runtime's per-call tool token, picks the caller's view of the tools, enforces grants, policy, kill switches and limits, injects upstream credentials, and forwards one request to one upstream.

**Scope, written down to stop feature creep:** MCP over streamable HTTP, request and response, with the runtime as the only client. Not a general proxy, not an OAuth server for clients, no stdio, SSE-session or OpenAPI transports. Anything beyond that is a new owner decision.

## 2. Features

| # | Feature | MVP? | Why |
|---|---|---|---|
| F1 | **Token verification:** `toolauth.ToolVerifier` (EdDSA, runtime JWKS over HTTP with kid refresh), exact `typ`, `iss`, lifetime ≤ 60 s, `act`, `scope` against the JSON-RPC method and tool; the call and list tokens of §12f (TG-2) | MVP | The boundary itself; reuses the code toolsd already trusts. |
| F2 | **The `app` claim** in tool tokens: the issuer's app key `ap_…` (§7.5, TG-2), so `aud` stays the upstream's audience while the view is chosen by app | MVP | The spike's main finding: without it, `aud` does double duty and app views break forwarded tokens (toolsd refuses an app audience). |
| F3 | **Routing and naming** (§3) | MVP | Replaces agentgateway's target prefixes; names must be unambiguous. |
| F4 | **Per-app tool catalogues** with caching and invalidation | MVP | The reason for toolgw: app tools change per app; no render or reload. |
| F5 | **Per-tool risk class and approval** from operator config, overriding server hints | MVP | Approval is a safety rule; a third-party `readOnlyHint` must not decide it. |
| F6 | **Kill switch and app controls** (operator `tool.*` switches, app `app.*` stops, tenant-exact) | MVP | Already better than agentgateway in the spike; fails closed. |
| F7 | **Rate limits, per node** (token bucket per provider, and per app × provider) | MVP | Protects upstreams; per node is enough for one or two nodes. |
| F8 | **Timeouts, size caps, streaming of replies** (JSON or SSE reply bodies read to the cap; no server-to-client requests) | MVP | Bounded work per call. |
| F9 | **Upstream safety:** netguard dialer (no loopback, link-local or metadata; private networks only for configured providers), no redirects, https (http only with `dev: true`), no SDK retries, header allow-list | MVP | SSRF and header smuggling are the main gateway risks. |
| F10 | **Telemetry** with the `app` label (registry `name`, T-1), `provider`, `outcome`; one span per call; instruments in `internal/telemetry` | MVP | TEL-1 compliance; operations need it on day one. |
| F11 | **Audit** of every call, refusal and credential mint (opaque ids, no arguments or results) | MVP | Security review requires it; agentgateway has no audit of ours. |
| F12 | **Health and readiness;** not ready while the registry, controls or provider watch is stale; staleness metrics | MVP | Fail closed on stale policy. |
| F13 | **Sampling, elicitation and progress relay** (server-to-client) | Later | The runtime uses none today (standalone SSE disabled); needs session semantics. Revisit when a tool needs it. |
| F14 | **Credential broker** (§12d: per-person tokens, static keys, refresh) as an in-process step | R7 | Built in R7 either way; with toolgw it is a function call, not ext_authz. MVP has the hook and the `service` modes (§4.3). |
| F15 | **Global rate limits** through NATS (KV counters or split budgets, per tenant) | Later | Needed only with several nodes and shared upstream quotas. |
| F16 | **A2A and OpenAPI-to-MCP translation** | Never, unless the owner reopens it | Out of scope (§1); agentgateway's strength, not our need. |
| F17 | Upstream session reuse and pooling | Later | Optimisation; three round trips per call is today's cost too. |
| F18 | **Web session connections** (§4.7): a person's own browser login to a site with no API or OAuth, used by a separate browser-tool provider | Later (R7+; config and trust model fixed now, no tasks yet) | Real need (paywalled content a person pays for), but the remote login view is large and the legal and injection risks need the owner's site allow-list first. |

## 3. Routing and naming

- **Wire names** (what the runtime's MCP client sends and receives): MCP names allow only `[A-Za-z0-9_.-]`, so the wire uses `<prefix>_<tool>`; provider names contain no `_`, so the split is unambiguous.
  - app-hosted tool: `app_<tool>`;
  - configured provider: `<provider>_<tool>` (for example `toolsd_fx_convert`, `github_search_issues`);
  - connected tools (§12d): `mcp_<con>_<tool>` where `<con>` is the connection id's ULID part lowercased (the `con_` prefix dropped; connection ids contain no `_` after it).
- **Qualified names** (controls, policy, `allowed_tools`, audit; contract §12c): `app/<tool>`, `<provider>/<tool>`, `mcp/con_<id>/<tool>`. **Contract change:** §12c's tool pattern gains `<provider>/` for operator-configured providers (§7.5, TG-3).
- **What the model sees:** the runtime's model-facing alias (§12.3), derived from the qualified name; unchanged by toolgw.
- **Views,** chosen by the verified token:

  | Token | View |
  |---|---|
  | `app` = an issuer's `ap_` key, `aud` = that app's `tools` audience | that app's own tools plus the providers granted to that app and the token's tenant |
  | `app` = an issuer's `ap_` key, `aud` = a provider name | calls to that provider, if granted to that app and tenant |
  | `app` = `local` (runtime-internal, no app), `aud` = a provider | providers granted to `local` (today's toolsd shape) |
  | `aud` = `toolgw`, scope `tools/list` | discovery: the catalogue of the view named by `app` |

  The unverified `aud` only selects the verifier; the verified token decides. For an app, toolgw reads the current registry entry (`Registry.Current`) before trusting its endpoint.

## 4. Configuration: multiple MCP servers

### 4.1 Model

- **Providers** are operator configuration, in their own file, `tool-providers.yaml`, not a section of `issuers.yaml`: a different owner, reviewer, lifecycle and NATS write permission. A grant refers to an app by its registry **`name`** (T-1), or `local`.
- **App-hosted tools** come from the issuer registry: an entry with the **`tools` capability** (endpoint, audience; §7.5, TG-1) is an implicit provider named `app` for that app only. It shares the same model as a configured provider (policy, limits, telemetry, audit), with three differences: it is granted only to its own app (all its tenants), its auth mode is always `runtime_token` (the app verifies the tool token, `aud` = its `tools` audience), and its policy defaults come from the app's `tools.policy` block in the issuer entry (operator-set; the app's own `readOnlyHint` never decides approval).
- **One internal type** `Provider` holds both; the gateway code does not distinguish them after load.

### 4.2 Schema (annotated)

```yaml
# deploy/dev/tool-providers.yaml (dev). Production: the infra repository (§4.6).
version: 1                     # schema version; unknown versions refused
providers:
  - name: toolsd               # ^[a-z][a-z0-9-]{1,30}$, unique; not app, builtin, mcp, local
    endpoint: http://toolsd:13002/mcp
    dev: true                  # allows http and private/loopback dial; refused in production
    auth:
      mode: runtime_token      # forward the runtime's tool token; aud = this provider's name
    default_policy: {risk: read, approval: none}
    timeout: 15s               # ≤ 120s
    max_response_bytes: 262144 # ≤ 8 MiB
    rate_limit: {per_second: 20, burst: 40}
    grants:
      - {app: local, tenants: ["*"]}
      - {app: kin,   tenants: ["*"]}

  - name: github               # a third-party MCP server
    endpoint: https://api.githubcopilot.com/mcp/
    auth:
      mode: oauth_client_credentials
      token_url: https://github.com/login/oauth/access_token
      client_id: Iv1.0123456789abcdef
      client_secret_ref: toolgw/providers/github#client_secret   # OpenBao path#field
      scopes: [repo:read]
    allow: [search_issues, get_issue]        # only these are listed or callable
    tools:
      search_issues: {risk: read, approval: none}
      get_issue:     {risk: read, approval: none}
    default_policy: {risk: write, approval: single}
    timeout: 20s
    max_response_bytes: 1048576
    rate_limit: {per_second: 5, burst: 10}
    per_app_rate_limit: {per_second: 2, burst: 4}
    grants:
      - {app: kin, tenants: [org_01J9Z8K3M4N5P6Q7R8S9T0V1W2]}   # the app's own tenant ids

  - name: erp                  # an internal company MCP with mTLS
    endpoint: https://erp-mcp.internal.example:8443/mcp
    auth:
      mode: mtls
      client_cert_ref: toolgw/providers/erp#cert_pem
      client_key_ref:  toolgw/providers/erp#key_pem
      ca_ref:          toolgw/providers/erp#ca_pem         # optional: pin the server CA
    deny: [delete_ledger]                                   # never listed or callable
    tools:
      book_invoice: {risk: write, approval: double}
      void_invoice: {risk: destructive, approval: double}
    default_policy: {risk: write, approval: single}
    timeout: 30s
    grants:
      - {app: kin, tenants: ["*"]}

  - name: wiki                 # an internal MCP behind a static bearer
    endpoint: https://wiki-mcp.internal.example/mcp
    auth: {mode: bearer, token_ref: toolgw/providers/wiki#token}
    default_policy: {risk: read, approval: none}
    grants:
      - {app: console, tenants: ["*"]}
```

- **Auth modes to the upstream:**

  | Mode | Sends | Secret |
  |---|---|---|
  | `none` | nothing; the runtime token is never forwarded | none |
  | `runtime_token` | the runtime's tool token (`aud` = provider name, `app` claim set) | none; the upstream verifies with the runtime JWKS |
  | `bearer` | `Authorization: Bearer <token>` | `token_ref` in OpenBao |
  | `mtls` | client certificate on the TLS connection | `client_cert_ref`, `client_key_ref` (and optional `ca_ref`) in OpenBao |
  | `oauth_client_credentials` | a cached access token from `token_url` (RFC 6749 §4.4), refreshed before expiry | `client_secret_ref` in OpenBao (or `private_key_jwt` with `client_key_ref`) |
  | `person` (R7) | the per-person token from the broker (§12d), plus `Agent-Context` | the broker's vault paths (§12d.2); configured per connection descriptor, not here |
  | `web_session` (**reserved, not implemented**; §4.7) | nothing from toolgw to the browser provider but the person's session reference; the cookies are applied inside the browser provider | the person's sealed session cookies (§4.7) |

  A `*_ref` is `path#field` under toolgw's own OpenBao mount `toolgw/` (KV v2). **A secret value never appears in YAML or KV**; a field named like a secret (`token`, `secret`, `key`, `password`) with an inline value is refused.
- **Lists and policy:** `allow` (if present, only these exist), `deny` (never exist; wins over allow), `tools.<name>` overrides, `default_policy` for unlisted tools. Risk is `read | write | destructive`; approval `none | single | double`. Consistency: `write` needs at least `single`, `destructive` needs `double`. The operator's policy always wins over server annotations.
- **Grants:** `{app: <registry name | local>, tenants: ["*"] | [ids]}`. No grant, no visibility. Tenant ids are the app's own (raw) tenant ids; toolgw compares them after verifying the token and never logs them (telemetry uses the app label only).
- **Limits:** `timeout`, `max_response_bytes`, `rate_limit` (per provider, per node), `per_app_rate_limit`.

### 4.3 Validation and apply

- **Strict:** YAML decoded with known fields only; `version` required; names, endpoints (https unless `dev`, no userinfo, no fragment), ranges, the policy consistency, unique names, reserved names, grants naming an existing registry `name` (checked at apply against the current registry), and secret refs well-formed. Production refuses `dev: true`.
- **Applied to NATS KV `tool_providers`** with **`artctl tools apply -f FILE [--confirm]`** (the binaries plan's `artctl`): prints a diff per provider (endpoint, auth mode, lists, policy, grants, limits); a removal, an endpoint change, an auth-mode change or a widened grant needs `--confirm`. One key per provider, a `generation` per record, history 5.
- **Live updates:** every toolgw node watches the bucket and the issuer registry; a change is live within the watch latency (about 5 ms in-process in the spike). A record that fails validation on read is dropped and counted (fail closed for that provider). A node whose watch is stale beyond 10 s reports not ready (F12).

### 4.4 Catalogues and invalidation

- A provider's catalogue (`tools/list`) is fetched with the provider's auth and cached per (provider, generation) for `catalogue_ttl` (default 60 s).
- **App-hosted catalogues are static and tenant-wide** (§12f.2, decided with the Kin lead): `tools/list` returns no person content, and every gate is applied **at call time** (the call token of §12f.1, the app's own authorisation of `sub`) and by §12.3 `allowed_tools`. toolgw fetches it with the app+tenant **list token** (no person `sub`) and caches it per **(app, tenant, generation)** for `catalogue_ttl`. Because it holds no person or run content, caching it does not touch §12.7 (per-run content sealed under run keys).
- Invalidation: a provider or registry change (new generation) drops its cache entries at once; an upstream `notifications/tools/list_changed` is not used (stateless; F13 later).
- The view applies allow, deny, grants and stops on every list and call, after the cache.

### 4.5 One model for app tools and providers

**App tools and §12.3.** The tools an app hosts are **intersected with §12.3 `allowed_tools`** like every other tool. Names that collide with the core app tools (`app/memory_search`, `app/memory_write`, `app/memory_forget`, `app/document_search`, `app/document_read`, `app/space_search`, `app/file_get`) are **barred**, and names outside the §12c pattern are **dropped**; both are counted and audited at catalogue load, never offered.


`Provider{Name, Kind (configured | app), Endpoint, Auth, Allow, Deny, Policy, Limits, Grants}`. For an app entry with `tools`: `Name = app`, `Kind = app`, `Auth = runtime_token`, `Grants = [{app: <its name>, tenants: ["*"]}]`, `Policy` from the entry's `tools.policy` (default `{risk: write, approval: single}`), limits from `tools.limits` or the deployment defaults.

### 4.6 Where the config lives

- **Dev:** `deploy/dev/tool-providers.yaml`, applied by `scripts/dev.sh` with `artctl tools apply` (dev allows `--confirm` automatically only for its own file).
- **Production:** the infra repository, one file per environment, delivered by Flux as a ConfigMap to a Kubernetes Job that runs `artctl tools apply --confirm` with the operator's NATS write credential, after review in the infra repository's merge request. The diff is printed into the Job's log. Secrets live only in OpenBao.

### 4.7 Web session connections (later; R7+)

**Use.** Sites with only a browser login and no API or OAuth, for example paywalled content a person pays for.

**Order of preference** (stated policy): an official API, MCP server or licensed feed as a configured provider → an OAuth connection (R7, §12d) → a **web session** → **never stored passwords**. A web session is offered only when the earlier options do not exist for that site.

**Flow.**
1. The person connects the site from the app. The app opens a **controlled remote-browser view** (pixels streamed to the app; the browser runs on our side) on the site's login page. The person types their own password and second factor **themselves**; the runtime never sees, logs or stores the password (keystrokes go straight to the remote browser, which is reset after login and has no recording).
2. When the session is established, the login service captures **only the resulting session cookies** for the locked domain, with their expiry, and seals them **per person in OpenBao**, like refresh tokens (§12d.2: `conn/<ak>/data/<tk>/<con>/<pk>`, transit key `conn-<ak>-<tk>-<pk>`).
3. On expiry (or a site answering "logged out") the tool fails with `session_expired`, and the app asks the person to log in again. **Disconnect** deletes the sealed cookies and, where the site offers it, calls its logout.

**The browser-tool provider.** A **separate service** (`browser-tools`, a headless browser) behind toolgw, configured like any provider, with its own process, image and NATS/OpenBao identities. It is **never the code sandbox** (which has no network). Per call it loads the person's cookies for the connection, opens only the locked domain, extracts what the tool asks for, and discards the browser context.

**Domain lock.** A session is bound to one site (`domain`, plus explicitly listed sub-domains); the browser's egress is allow-listed to those hosts only (netguard rules plus a per-call egress policy); cookies for other domains are dropped at capture and never set; downloads go through file grants (§12a), never to a path the model chooses.

**Labels and untrusted content.** Results are labelled **private to that person** (`level` at least `confidential`, a per-person compartment), so they never enter a team space or another person's run. Page text is **untrusted**: it is returned as tool output with an untrusted marker, and never treated as instructions (the runtime's prompt-injection rules for tool output apply).

**Approved sites only, off by default.** A site needs an entry on an operator allow-list that the owner or legal approves after a per-service terms check (the site's terms must permit automated access on the person's behalf). With no entry, `web_session` is refused at apply time.

**Config sketch (reserved now; apply refuses `web_session` until it is implemented):**

```yaml
web_sites:                         # the approved-site allow-list (owner or legal)
  - id: example-news               # ^[a-z][a-z0-9-]{1,30}$
    domain: news.example.com
    extra_hosts: [cdn.news.example.com]
    login_url: https://news.example.com/login
    terms_check: {approved_by: legal, at: 2027-01-10, ref: LEGAL-123}
    session_max_age: 720h          # cap, even if the cookie claims longer
    label: {level: confidential, per_person: true}

providers:
  - name: browser
    endpoint: https://browser-tools.internal:8443/mcp
    auth:
      mode: web_session            # RESERVED: refused until implemented
      sites: [example-news]        # only allow-listed sites
    tools:
      read_article: {risk: read, approval: none}
    default_policy: {risk: write, approval: single}
    grants:
      - {app: kin, tenants: ["*"]}
```

**Trust boundary: who holds the cookies.**

| Process | Holds |
|---|---|
| login service (part of `browser-tools`, its own identity) | the cookies only between capture and sealing; writes them sealed with the broker's transit key; no read access to stored sessions |
| `browser-tools` | per call, the person's unsealed cookies for the one connection, in memory, discarded after the call; its OpenBao role decrypts only `conn-*` keys for web-session connections |
| toolgw | a session **reference** (connection id and person key) passed to `browser-tools`, never the cookies |
| runtime, apps | nothing |

**Size and dependencies.** The remote login view (browser streaming, input relay, isolation and reset) is the large part, with a headless browser image to keep patched. It is an **R7+** item, after the broker exists; no tasks are planned yet.

## 5. Process and trust model

| Process | Runs | Holds | Never holds |
|---|---|---|---|
| runtime (`serve runtime`) | agent loop | the tool-token **signing key**; its own OpenBao role (keyring) | upstream credentials, provider secrets, per-person tokens |
| toolgw (`serve toolgw`, **its own process in production**) | verification, policy, forwarding | the runtime **JWKS** (public); its own NATS identity (read and watch `issuers`, `controls`, `tool_providers` only; write nothing); its own OpenBao role `toolgw` (read `toolgw/providers/*`; with R7, the broker's paths and transit keys) | the tool-token signing key, the issuer signing keys, app call-token keys |
| operator (`artctl tools apply`) | config | NATS write on `tool_providers` | — |

- **Why the runtime never holds upstream credentials:** the runtime runs model-driven code paths; a prompt-injected run that could read a provider secret could exfiltrate it through any tool. Splitting the signing key (runtime) from the credentials (toolgw) means compromising one side yields neither the ability to mint tool tokens and use credentials together.
- **Why toolgw is its own process in production:** it holds credentials and faces upstreams; `serve all` co-locates it only in dev and small installs (binaries plan), where the owner accepts the shared process.

## 6. Migration from agentgateway

1. **Release N (both):** toolgw deployed beside agentgateway; the runtime's MCP target list points at toolgw for app tools and new providers, at agentgateway for the existing targets. The tool token is the same format (plus the `app` claim, which agentgateway ignores), so switching a target back is configuration.
2. **Switch:** move toolsd and every remaining target to toolgw (`tool-providers.yaml`), keep agentgateway running but unused for the rest of the release; compare telemetry (call counts, errors, latency).
3. **Release N+1:** remove agentgateway from compose and manifests, `artctl gateway` (ex-gatewayctl), `deploy/dev/agentgateway/`, the agentgateway image pin and its docs. The kill-switch design §5.3 is rewritten for toolgw.

## 7. Security

### 7.1 Threat model

| Threat | Control |
|---|---|
| Forged or replayed tool token | EdDSA only, runtime JWKS, exact `typ`, ≤ 60 s, `scope` bound to one tool and method, a single-use `jti` and the `args` hash checked by the app (§12f.1); no refusal reason in the response (F1) |
| **A compromised or misbehaving toolgw** | toolgw holds no signing key, so it cannot mint a token or invent a run (`mjti` must name a run the app knows, §2.9); it cannot replay a call (the app consumes each `jti` once); it cannot change the arguments (the app recomputes `args`, the §9.1 action hash, over what it receives); it cannot skip an approval (`approval` must name a decided approval when the app's policy requires one). What it can still do is refuse or delay calls, and see arguments and results in transit: contained by its own process, least-privilege identities, audit and the review in §7.3 |
| Confused deputy: an app's token used for another app's tools | the verified `app` claim picks the view; the registry entry is re-read; grants per app (F2) |
| Token forwarded to the wrong upstream | `runtime_token` forwards only when `aud` = that provider; `none`/secret modes never forward it |
| Raw tenant or person ids leaking to a third party | the tool token (with `tenant`) is forwarded only to `runtime_token` providers (the runtime's own and app-hosted); third parties get service credentials and, in R7, `Agent-Context` with pairwise `sub` (§12e) |
| SSRF through a provider endpoint or a redirect | netguard dial rules, no redirects, https, endpoint fixed by config only (F9) |
| Header smuggling (`X-AR-*`, hop-by-hop, `Authorization` passthrough) | outbound headers built from an allow-list; inbound headers never copied |
| Oversized or slow upstream | timeout, size cap with a clean error, rate limits (F7, F8) |
| Stale policy after a watch failure | not ready when stale; invalid records dropped; stops fail closed (F6, F12) |
| Config tampering | NATS write only for the operator credential; strict validation; diff and `--confirm` |
| Credential theft from toolgw | its own OpenBao role and process; secrets cached in memory only, sealed for per-person tokens (R7); no secret in logs, spans, audit or errors (canary tests) |
| Web sessions (later, §4.7): password capture, cookie theft, cross-domain use, injected page text, terms violations | the person types into the remote browser only, no recording, browser reset after login; cookies sealed per person, unsealed only in `browser-tools` per call; domain lock on capture and egress; results private to the person and marked untrusted; approved-site allow-list after a terms check, off by default |
| Name confusion (`app_x` vs a provider named `app`) | reserved names; `_` not allowed in provider names; fuzzed split |

### 7.2 Fuzzing plan

Go native fuzzing, each target run 10 minutes in the security-review task and 30 s in CI: the wire-name split (`FuzzSplitWireName`), the `aud`/`app` view selection (`FuzzSelectView`), the JSON-RPC envelope reader (`FuzzReadMethodAndName`), the provider YAML and KV record decoders (`FuzzProviderRecord`), and the size-capped reply reader (`FuzzCappedReader`). Seed corpora from the conformance cases.

### 7.3 Review checklist (before production)

- every refusal path returns a bare 401/403 with no detail; logged with a reason code only;
- no secret, token, tenant id or argument in any log, span, metric, audit record or error (canary test over a full call);
- the outbound header allow-list; the inbound headers never forwarded;
- netguard on every dial (including OAuth token fetches and JWKS fetches);
- registry and provider re-read on every request path that trusts them;
- the stop check after the cache, on list and call;
- the NATS and OpenBao permissions of the toolgw identity, tested against the dev servers;
- the MCP go-sdk version and supported protocol versions pinned, with conformance tests per version.

### 7.4 Conformance cases (new, `TGW-n`, contract §12f)

| Id | Side | Phase | Case |
|---|---|---|---|
| TGW-1 | runtime | R3+ | a tool token without a valid `app` claim (absent, malformed, an unknown `ap_`) is refused for an app view |
| TGW-2 | both | R3+ | an app's `tools` endpoint receives a call token with exactly the §12f.1 claims (`typ` `runtime-tool+jwt`, `aud` = its `tools` audience, `app` = its own `ap_` key, `act {kind: tool, name: app/<tool>}`, `scope` = the bare tool name, `args`, `jti`, `mjti`); the app refuses any other `app` |
| TGW-3 | runtime | R3+ | app A's run cannot list or call app B's tools (`not_found`-shaped refusal, identical to an absent tool) |
| TGW-4 | runtime | R3+ | an app stop of `app/<tool>` for tenant T hides and refuses the tool for T only |
| TGW-5 | runtime | R3+ | an operator `tool.<qualified>` stop hides and refuses the tool for every app |
| TGW-6 | runtime | R3+ | a provider with `auth: none` or a secret mode never receives the runtime tool token |
| TGW-7 | runtime | R3+ | a redirect from an upstream is not followed; a loopback or metadata address is refused at dial |
| TGW-8 | runtime | R3+ | the operator's approval policy overrides an upstream `readOnlyHint` |
| TGW-9 | both | R3+ | the app's `tools` policy in the issuer entry decides approval; the app's own annotations never do |
| TGW-10 | runtime | R3+ | toolgw is not ready while a watch is stale; calls are refused, not served from old policy |
| TGW-11 | app | R3+ | wrong `typ` (including `runtime-call+jwt`), an `iss` other than the thread's deployment, or a wrong `aud` is refused; a `runtime-tool+jwt` is refused at the §2.5 endpoints |
| TGW-12 | app | R3+ | an expired token, or one whose `exp − iat` exceeds 60 s (beyond the §2.7 leeway), is refused |
| TGW-13 | app | R3+ | an unknown `kid` triggers at most one JWKS refetch (pinned URL for that deployment id), then is refused |
| TGW-14 | app | R3+ | a reused `jti` is refused |
| TGW-15 | both | R3+ | arguments changed after minting (any byte of the canonical form) fail the `args` check; arguments forwarded unchanged by toolgw pass |
| TGW-16 | app | R3+ | `scope` different from the called tool's name is refused |
| TGW-17 | app | R3+ | an unknown `mjti`, or a thread that has ended, is refused |
| TGW-18 | app | R3+ | a `sub` without the right to the tool in that tenant and space is refused; a label the tool's maximum sensitivity does not cover is refused; results carry labels (§11.2) |
| TGW-19 | both | R3+ | a tool whose policy requires approval is refused without an `approval` id, or with one that does not name a decided approval for that run and action hash |
| TGW-21 | app | R3+ | a list token (`runtime-tool-list+jwt`) presented on `tools/call` is refused |
| TGW-22 | app | R3+ | a call token (`runtime-tool+jwt`) presented on `tools/list` is refused; any MCP method other than `tools/list` and `tools/call` is refused |
| TGW-23 | app | R3+ | a reused list-token `jti` is refused |
| TGW-24 | app | R3+ | `tools/list` for a suspended or unknown tenant is refused |
| TGW-20 | runtime | R3+ | the list token carries `typ` `runtime-tool-list+jwt` and exactly the §12f.2 claims (no `sub`); the catalogue is cached per (app, tenant, generation); colliding and malformed names are dropped; app tools are intersected with `allowed_tools` |

### 7.5 Contract changes (Kin lead review required)

- **TG-1, the `tools` capability** in the issuer entry (§2.2's table gains a row): `tools: {endpoint, audience, policy?, limits?}`; when declared, the runtime offers the app's MCP tools (through toolgw) to that app's runs, as `app/<tool>`; default: no app-hosted tools. Its audience must be **unique across all capabilities** of every issuer entry (§2.6, AUD-5). Two explicit, narrowed exceptions:
  - **to AUD-5's one-act-kind-per-audience rule:** the `tools` audience is the one audience that takes both `act` kinds, and only with the matching `typ`: `act.kind` `tool` only in a `runtime-tool+jwt` (`tools/call`), `act {runtime, toolgw}` only in a `runtime-tool-list+jwt` (`tools/list`);
  - **to the rule that `act = runtime` tokens stay inside the runtime:** the list token (§12f.2) is the one `runtime`-act token sent to an app.
- **TG-2, the tool tokens** become contract objects (new §12f) on the §2.5 call-token model, because app tool servers verify them. (The first draft reused toolsd's internal token; the Kin lead's review replaced it.) The Kin lead confirmed as fine: the wire-name split (§3), `aud` preventing reuse across providers, and third parties never receiving the token.

  **§12f.1 The tool call token** (one per `tools/call`):

  | Claim | Value |
  |---|---|
  | header `typ`, `alg`, `kid` | `runtime-tool+jwt`, `EdDSA`, a key from the runtime JWKS |
  | `iss` | the runtime's deployment id (the thread's deployment) |
  | `aud` | the app's `tools` audience (or, for a `runtime_token` provider, the provider's name) |
  | `app` | the issuer's app key `ap_…` (§12d.2) |
  | `sub` | the run's person, whom the app authorises in `tenant` and `space` |
  | `tenant`, `space`, `thread` | copied from the run, as §2.5 |
  | `mjti` | the run's binding (§2.9) |
  | `agent`, `grant` | copied from the run's message token, as §2.5; absent when it has none (§2.10, §12.8) |
  | `act` | `{"kind": "tool", "name": "app/<tool>"}` (§2.6; the qualified name, `<provider>/<tool>` for a provider) |
  | `scope` | exactly the **bare upstream tool name** as the app lists it (no `app_` or provider prefix) |
  | `args` | the **action hash v1** (§9.1) over `{"v": 1, "tool": <act.name>, "arguments": <the call's arguments object>}` |
  | `approval` | the approval id, present exactly when the policy required an approval for this call |
  | `label` | the run's label in the §3.1 encoding: `{"level": …, "compartments": [sorted]}` |
  | `jti` | unique; **single use at the app** per `tools/call` |
  | `iat`, `exp` | `exp − iat` ≤ 60 s; no `nbf` |

  **§12f.2 The list token** (for `tools/list` only): an app+tenant service token with its own header `typ` **`runtime-tool-list+jwt`** (so `typ` separates the two tokens, §2.7) and exactly the claims `iss`, `aud` (the app's `tools` audience), `app`, `tenant`, `act {"kind": "runtime", "name": "toolgw"}`, `scope` `tools/list`, `jti`, `iat`, `exp` ≤ 60 s. No `sub`, `space`, `thread`, `mjti`, `agent`, `grant`, `label`, `args` or `approval`. The app answers with its **static, tenant-wide catalogue** (no person content); every gate is applied at call time.

  **§12f.3 What the app checks** on every request:
  - **method bound to token kind:** `tools/list` requires `typ` `runtime-tool-list+jwt`, `act {"kind": "runtime", "name": "toolgw"}`, `scope` `tools/list`, and **no** `sub` or `mjti`; `tools/call` requires `typ` `runtime-tool+jwt` and `act.kind` `tool`; **any other MCP method is refused**. This binding, not the `/` in names, is what keeps the two tokens apart. A `runtime-call+jwt` is refused here, and both tool `typ`s are refused at every §2.5 endpoint;
  - the signature against the runtime JWKS **pinned per deployment id from the app's own configuration**, never from the token; one refetch on an unknown `kid`, then refused;
  - `iss` equals the deployment the app created the thread at (the list token: a deployment the app uses for that tenant);
  - `aud` is its `tools` audience and `app` is its own key;
  - the §2.7 rules: ±60 s leeway, lifetime from `iat`, maximum 60 s;
  - `jti` unused (kept until `exp` plus the leeway), then recorded; **for the list token too**;
  - on `tools/list`: `tenant` is a known, not suspended tenant of this app (otherwise refused);
  - `scope` equals the called tool's name in the JSON-RPC request;
  - `args` equals its own recomputation over the received arguments;
  - `mjti` names a run of a thread that has not ended (§2.9); `agent` and `grant` per §2.10 and §12.8;
  - `sub` has the right to the tool in `tenant` and `space`;
  - the tool's maximum sensitivity covers `label` (§3.1), otherwise refused;
  - `approval`, when the app's policy for the tool requires one, names a decided approval for this run and action hash;
  - **results** come back labelled per §11.2 (each item carries a `SensitivityLabel`; the runtime raises the run's label by the join).

  **§12f.4 What toolgw forwards:** the token unchanged and the JSON-RPC request unchanged (it reads only `method` and `params.name`; the `arguments` bytes are forwarded as received), so the app's `args` recomputation matches. toolgw holds no signing key (§5).

- **TG-3, §12c tool names** gain `<provider>/<tool>` for operator-configured providers (provider names as §4.2).

## 8. Approaches considered

- **Keep agentgateway** (spike §4): mature, full session proxying and transports, global rate limits built in. But dynamic per-app routing is not native (render and reload per change), its kill switch takes up to 10 s and cannot be tenant-exact or enforce app stops, its labels do not match TEL-1, and the credential broker would be an ext_authz service re-parsing JSON-RPC. We would still write and own the hard parts and run three processes.
- **toolgw** (chosen): about 1.4k lines in the spike, already tested for per-app views, live config, tenant-exact stops, upstream guards and telemetry. Costs: we own an auth boundary (contained by size, reuse, fuzzing and review) and MCP protocol churn (official go-sdk only, pinned, conformance per version).
- **Reconsider agentgateway** if server-to-client MCP semantics, non-HTTP transports or global rate limits at scale are needed within two quarters (spike §8).
