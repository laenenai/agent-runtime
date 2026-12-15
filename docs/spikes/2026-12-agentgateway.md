# agentgateway authorization spike — findings

**Date:** 2026-12-15
**Task:** Task 13, agentgateway authorization spike (decision task)
**Pinned gateway:** `cr.agentgateway.dev/agentgateway:v1.8.1`
**Verdict:** **Keep agentgateway. Use `extAuthz` as the authoritative per-call
hook (it receives the MCP tool name and arguments), and keep native
`mcpAuthorization` CEL for the cheap tool/scope/JWT-claim checks and list
filtering.** Plan B (our own Go MCP proxy) is not needed.

The spike stack is in `spikes/agentgateway/`. It runs the gateway, a Go MCP SDK
server with `echo{text}` and `delete_all{confirm}`, and an Envoy ext_authz v3
gRPC server. The acceptance test is
`spikes/agentgateway/client_test.go`; it skips unless `SPIKE_AGENTGATEWAY=1`.

## Answers

### 1. Does the ext_authz `CheckRequest` contain the MCP tool name and arguments?

**Yes, with request-body forwarding enabled.**

`extAuthz.includeRequestBody.maxRequestBytes` makes agentgateway buffer the raw
MCP HTTP request and put it in `CheckRequest.attributes.request.http.body`.
That body is the JSON-RPC envelope, so the tool name is
`params.name` and the arguments are `params.arguments`.

Config used (`spikes/agentgateway/config.yaml`):

```yaml
extAuthz:
  host: authz:9000
  failureMode: deny
  includeRequestBody:
    maxRequestBytes: 65536
    allowPartialMessage: false
  protocol:
    grpc:
      metadata:
        dev.agentgateway.jwt: '{"claims": jwt}'
```

Observed authz log entry for the denied call (newline-delimited JSON written by
`spikes/agentgateway/authz/main.go`):

```json
{
  "http_method": "POST",
  "path": "/mcp",
  "rpc_method": "tools/call",
  "tool": "delete_all",
  "arguments": {"confirm": true},
  "body": "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_all\",\"arguments\":{\"confirm\":true}}}",
  "jwt_claims": {
    "aud": "agent-runtime",
    "iss": "agentgateway.dev",
    "run": "r1",
    "sub": "spike-user",
    "tenant": "t1"
  },
  "decision": "deny",
  "reason": "tool delete_all"
}
```

The `tool`, `arguments` and `body` fields above were parsed by the authz server
from `attributes.request.http.body`, not supplied by the test. The test then
asserts that the log file contains `"tool":"delete_all"` and
`"confirm":true` (`client_test.go`, `TestGatewayAuthz`).

Caveats found in the docs and confirmed by the run:

- **Without `includeRequestBody`, the body is empty** and the external hook
  only sees HTTP method/path/headers plus JWT metadata. Body forwarding is the
  switch that makes argument-level policy possible.
- The default `maxRequestBytes` is 8192. The runtime caps tool output at 32768
  bytes, so the policy stage must configure a limit at least as large as the
  largest legitimate tool call, or an oversize call fails with HTTP 413
  (`allowPartialMessage: false`).
- This is an HTTP-level hook, so it also runs for `initialize`, `tools/list`
  and notifications. The authz server has to ignore non-`tools/call` bodies.
- agentgateway 1.8 also has a newer structured `mcpGuardrails` / ExtMCP hook
  that receives the MCP method and parameters directly. We did not use it
  because this task specifies the Envoy ext_authz v3 interface; it is a viable
  alternative if parsing raw JSON-RPC in the policy service is undesirable.

### 2. Can agentgateway validate our per-call JWT and expose its claims?

**Yes.** `jwtAuth` in strict mode validates the token against a pinned issuer,
audience and JWKS. Validation failures are rejected before MCP processing
(`TestGatewayRejectsBadJWT` gets HTTP 401 for `Bearer not-a-jwt`).

Config used:

```yaml
jwtAuth:
  mode: strict
  issuer: agentgateway.dev
  audiences: [agent-runtime]
  jwks:
    file: /etc/agentgateway/jwt/jwks.json
```

Claims are available in two places:

1. **Native CEL**, through the `jwt` variable, e.g.
   `jwt.tenant == "t1"` and `jwt.scope == mcp.tool.name`.
2. **ext_authz metadata**, because the config maps the validated claims into
   the `dev.agentgateway.jwt` filter metadata:
   `dev.agentgateway.jwt: '{"claims": jwt}'`. The authz log above shows the
   `tenant`, `run`, `aud`, `iss` and `sub` claims arriving at the external
   server.

agentgateway also attaches the Envoy-compatible
`envoy.filters.http.jwt_authn` metadata with `jwt_payload` by default; the
spike authz server accepts either source. Claims with nested objects work in
CEL using dot notation (`jwt.nested.key`), per the upstream docs.

By default the validated token is removed from the request before it reaches
the backend (the spike does not set `preserveToken: true`; we did not inspect
the upstream request to re-verify this).

### 3. Can it deny per tool name natively with CEL?

**Yes, including the RFC 8693 `scope` vs tool-name comparison.** Native
`mcpAuthorization` rules run on `mcp.tool.name` (and `mcp.tool.target`) with the
JWT claims in scope:

```yaml
mcpAuthorization:
  rules:
    - allow: 'jwt.tenant == "t1" && mcp.tool.name == "echo"'
    - allow: 'jwt.scope == mcp.tool.name'
```

With allow rules present, a call matching none is denied. Evidence:

- `tools/list` through the gateway does **not** contain `delete_all`; the
  gateway filters denied tools from list responses. The test asserts this.
- Calling `delete_all` directly is denied even with ext_authz removed. The
  isolated run (`config.cel-only.yaml`, no `extAuthz`) gave:

  ```
  native CEL denial: calling "tools/call": sending "tools/call":
  unknown resource: rejected by transport: Bad Request
  ```

  This is agentgateway's JSON-RPC `-32602` "not found" behaviour for a denied
  tool, surfaced by the Go SDK as a Bad Request.
- The scope comparison works both ways. A token with
  `scope: "echo"` and tenant `t9` is allowed to call `echo` through the
  `jwt.scope == mcp.tool.name` rule; a token with `scope: "crm.get_account"`
  and the same tenant is denied. Both are in `TestGatewayAuthzScope`.

Important limitation: **`mcpAuthorization` rules cannot read
`mcp.tool.arguments` at request time.** The docs say the arguments field is
post-request only; argument-based decisions must use ext_authz (body), a
route-level HTTP `authorization` policy, or `mcpGuardrails` with
`mcp.params.arguments`. That is exactly why the ext_authz result from question 1
matters: CEL alone cannot enforce a rule such as "delete only when
`confirm == true` and the approval id matches".

### 4. Does streamable HTTP with MCP sessions work through it with the Go MCP SDK client?

**Yes.** The test uses `github.com/modelcontextprotocol/go-sdk/mcp` v1.9.1
with `StreamableClientTransport` against `http://localhost:3000/mcp`, with the
JWT supplied on every request. The gateway returned a real, encrypted
`Mcp-Session-Id` and all calls in the session were routed consistently:

```
connected MCP session "wyNi3WKqG8W+m4ofkip8WP69r7vdVnedQYeQ8ZnbYyckN+EFaxvrZyCzblpJ0/9Jm4gVzD4GOc0kSog62WbtkOo53FPr0/PAqaluGy20eRANtMj+vggIT7w2qOVYI39QYdWY3Jn0n4j6v+g=="
```

The client performed a `server/discover` probe for protocol `2026-07-28`, then
initialized with `2025-11-25`; agentgateway accepted both. Tool listing and
tool calls succeeded in that session. `DisableStandaloneSSE: true` was used, so
the long-lived GET/SSE notification stream was not exercised; the POST-based
streamable HTTP session path was.

### 5. Which version was pinned, and which config surface did we rely on?

- Image: `cr.agentgateway.dev/agentgateway:v1.8.1` (latest 1.8.x release at
  spike time; Docker image tag, not a floating `latest`).
- Go MCP SDK: `github.com/modelcontextprotocol/go-sdk` v1.9.1.
- Envoy ext_authz API: `github.com/envoyproxy/go-control-plane/envoy` v1.40.0
  (`envoy/service/auth/v3`).
- Build/runtime image for the two Go services: `golang:1.27.5-bookworm`,
  matching `mise.toml`.

Configuration surface used (standalone, simplified `mcp` mode):

- `mcp.port`, `mcp.targets[].mcp.host` — streamable HTTP MCP target.
- `mcp.policies.jwtAuth` — strict JWT validation and claim extraction.
- `mcp.policies.extAuthz.host`, `.protocol.grpc.metadata`,
  `.includeRequestBody.*`, `.failureMode` — Envoy ext_authz v3 callout with
  body and claims.
- `mcp.policies.mcpAuthorization.rules` — native CEL allow/deny per MCP tool.
- `mcp.policies.cors` — exposed `Mcp-Session-Id` (needed by browser clients;
  harmless for the Go client).

## Decision for the policy stage

Adopt agentgateway as the tier-1 MCP tools gateway, with this split:

1. **Tool Router mints the short-lived per-call JWT.** agentgateway validates it
   with `jwtAuth` in strict mode (issuer, audience, JWKS) and never forwards
   the raw token upstream.
2. **Native `mcpAuthorization` CEL is the fast, in-process gate and the list
   filter.** It enforces `jwt.scope == mcp.tool.name` for the RFC 8693
   per-call-scope model, plus claim checks such as tenant/run/skill/label.
   Denied tools disappear from `tools/list`.
3. **`extAuthz` is the authoritative argument-aware hook.** It receives the
   raw JSON-RPC body with the tool name and arguments, plus the validated JWT
   claims as gRPC metadata. Put approval-id, argument-shape and cross-claim
   checks there, fail closed, and cap the body size deliberately.
4. **Do not rely on `mcpAuthorization` for arguments.** It cannot see them.
   Use ext_authz (or a route-level `authorization` policy, or `mcpGuardrails`)
   for any rule that depends on `params.arguments`.

Plan B is not required.

## Reproduction

The spike is its own Go module, so it does not add gateway/MCP dependencies to
the product's root `go.mod`.

```sh
# Default host port is 3000. If 3000 is occupied, pick another host port:
SPIKE_GATEWAY_PORT=3100 docker compose -f spikes/agentgateway/compose.yaml up -d --build
cd spikes/agentgateway
SPIKE_AGENTGATEWAY=1 SPIKE_GATEWAY_URL=http://localhost:3100/mcp \
  mise exec -- go test ./... -v
cd -
docker compose -f spikes/agentgateway/compose.yaml down
```

The isolated native-CEL check (no ext_authz) starts a second gateway with
`config.cel-only.yaml` on host port 3101, then runs
`TestGatewayCELDeniesDeleteAll` and `TestGatewayAuthzScope` with
`SPIKE_CEL_ONLY=1` and `SPIKE_GATEWAY_URL=http://localhost:3101/mcp` from
`spikes/agentgateway`.

### Mutation checks

Each acceptance test was run against a gateway with the relevant feature
removed, to show it fails for the right reason:

- Removing `includeRequestBody` makes `TestGatewayAuthz` fail after its 5 s log
  wait: the authz entries have no `tool`, `arguments` or `body`, so the log never
  contains `"tool":"delete_all"`.
- Removing the `mcpAuthorization` block makes `TestGatewayAuthz` fail at
  `tools/list exposed delete_all`, and makes the mismatched-scope subtest fail
  with `echo with scope=crm.get_account was allowed`.
- The CEL-only gateway (no `extAuthz`) still denies `delete_all`, so that test
  does not depend on the external hook.

The checked-in `spikes/agentgateway/jwt/private.pem` is a disposable test
fixture for this spike only. It is not a production secret and must not be
reused. The authz service logs the request body because the spike's acceptance
criterion is that the tool name and arguments arrive; production policy
services must not log tool arguments or user content.

## Not tested

- The standalone GET/SSE notification stream was disabled.
- Route-level HTTP `authorization` reading `mcp.tool.arguments` and
  `mcpGuardrails` were not exercised.
- Token exchange itself (the Tool Router minting the JWT) is out of scope; the
  test signs equivalent tokens with a test key.
- Load, latency and ext_authz caching were not measured.
