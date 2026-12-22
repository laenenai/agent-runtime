package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/toolctx"
)

const (
	// maxMCPText caps how much MCP result text one prompt may carry. It is the
	// same ceiling every outside source gets, so no single tool can crowd the
	// rest of the transcript out of the model's context.
	maxMCPText = 32 << 10
	// mcpTruncated tells the model that the text it sees is a prefix, so it can
	// ask the system for the rest rather than assume the answer is complete.
	mcpTruncated = "\n[truncated]"

	// mcpDiscoveryTimeout bounds tools/list at startup. DiscoverMCP is called
	// from a retry loop, so a gateway that is not up yet must fail quickly
	// rather than hold the loop for the dial timeout.
	mcpDiscoveryTimeout = 10 * time.Second
	// mcpCallTimeout bounds one tools/call. Restate journals the result, so a
	// request that hangs forever would leave the run stuck on one step.
	mcpCallTimeout = 60 * time.Second

	// targetArgMetaKey is the tool's _meta key that names the argument
	// identifying what the call acts on. It is the wire contract shared with a
	// tool server (see proto/laenenai/tools/v1/options.proto and
	// deploy/dev/mcp/notes): the proto option's full name, carried verbatim.
	targetArgMetaKey = "laenenai.tools.v1.target_arg"
)

// MCPAuth is the run's authority to call MCP tools. The runtime supplies it
// from the verified run identity and the operator's kill switches; the tool
// router turns it into one narrow token per call. A nil MCPAuth, or one without
// a signer, refuses every call: an MCP call without a tool token has no
// identity, and agentgateway would refuse it anyway.
type MCPAuth struct {
	// Signer mints the per-call token.
	Signer *toolauth.Signer
	// ActiveSkills are the skills this run has activated. A tool they declare
	// in allowed-tools is permitted even when the tenant baseline omits it.
	ActiveSkills []string
	// BaselineTools are server-side tool names the tenant allows without a
	// skill. They are narrowed further by the kill switches.
	BaselineTools []string
	// Stopped reports whether a runtime tool name (and the server-side scope
	// the call will use) is stopped by a kill switch. nil means no switch.
	Stopped func(runtimeName, scope string) bool
	// IdempotencyKeys computes each call's Idempotency-Key (R3 Task 16g).
	// Nil refuses every call: a key anyone could derive from the run and step
	// would let them pre-empt a tool server's deduplication.
	IdempotencyKeys MCPIdempotencyKeyer
}

// MCPIdempotencyKeyer computes the Idempotency-Key an MCP call carries to its
// tool server (and that toolgw forwards): a MAC over the run and step ids
// under a secret every runtime replica shares (modelkeys.Resolver: HKDF info
// "agent-runtime/mcp-idempotency/v1"). It is deterministic, so a retried or
// replayed step carries the same key, and nobody without the secret can
// derive it from the run and step ids alone.
type MCPIdempotencyKeyer interface {
	MCPIdempotencyKey(ctx context.Context, run, step string) (string, error)
}

// permits reports whether the call may be minted. The run can call a tool only
// when an active skill declares it or the tenant baseline names it; nothing
// else widens the run token's reach.
func (a *MCPAuth) permits(catalog *skills.Catalog, runtimeName, scope string) bool {
	if a == nil {
		return false
	}
	for _, name := range a.BaselineTools {
		if name == scope || name == runtimeName {
			return true
		}
	}
	for _, name := range a.ActiveSkills {
		if catalog == nil {
			return false
		}
		skill, ok := catalog.Get(name)
		if !ok {
			continue
		}
		for _, allowed := range skill.AllowedTools {
			if allowed == scope || allowed == runtimeName {
				return true
			}
		}
	}
	return false
}

// runClaimsOf narrows the Env's trusted context to the identity Mint needs.
// The space may be empty (erratum E-4); a non-empty one must still be a valid
// identifier. It checks only that the context carries claims and a tenant, user, thread
// and run id; verifying them is the caller's job (the run context is built from
// the verified message token), so a missing field is refused, not re-verified.
func runClaimsOf(env Env) (authn.RunClaims, bool) {
	c := env.Context
	if c.Claims == nil || c.Tenant == "" || c.User == "" || c.Thread == "" || env.RunID == "" {
		return authn.RunClaims{}, false
	}
	if c.Claims.Space != "" && !natsx.ValidID(c.Claims.Space) {
		return authn.RunClaims{}, false
	}
	if c.Run != "" && c.Run != env.RunID {
		return authn.RunClaims{}, false
	}
	return authn.RunClaims{
		Subject: c.User,
		Tenant:  c.Tenant,
		Space:   c.Claims.Space,
		Thread:  c.Thread,
		Label:   c.Label,
		Roles:   append([]string(nil), c.Claims.Roles...),
	}, true
}

// DiscoverMCP lists the tools an MCP gateway exposes and returns them as tools
// named "mcp_<tool name>", with every character outside [a-zA-Z0-9_-] replaced
// by "_" (OpenAI-compatible endpoints reject other function names): a server's
// "notes.create" is the model's "mcp_notes_create". The MCP call still uses the
// server's own name. Two tools that map to the same name keep the first.
//
// It keeps the original signature for a gateway with a single target and no
// discovery token. The runtime uses Discover with the target names and service
// token so a multiplexed gateway's audience and scope are exact.
func DiscoverMCP(ctx context.Context, gatewayURL string) ([]Tool, error) {
	return Discover(ctx, DiscoverConfig{URL: gatewayURL})
}

// DiscoverConfig describes one discovery against an MCP gateway.
type DiscoverConfig struct {
	// URL is the gateway's streamable-HTTP MCP endpoint.
	URL string
	// Token is the runtime's service token (scope tools/list). agentgateway in
	// strict mode requires it.
	Token string
	// Target names a single-target gateway: its tool names are not prefixed.
	Target string
	// Targets names a multiplexing gateway's targets. A tool whose exposed name
	// begins with "<target>_" belongs to that target; the longest match wins.
	Targets []string
}

// Discover lists the tools a gateway exposes. It attributes each tool to its
// gateway target (the future token's aud) and recovers the server-side tool
// name agentgateway authorizes on (the token's scope).
func Discover(ctx context.Context, cfg DiscoverConfig) ([]Tool, error) {
	ctx, cancel := context.WithTimeout(ctx, mcpDiscoveryTimeout)
	defer cancel()

	sess, err := mcpConnect(ctx, cfg.URL, "", cfg.Token, mcpDiscoveryTimeout)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = sess.Close()
	}()

	listed, err := sess.ListTools(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("tools: mcp: list tools: %w", err)
	}

	out := make([]Tool, 0, len(listed.Tools))
	seen := make(map[string]bool, len(listed.Tools))
	for _, mt := range listed.Tools {
		modelName := mcpModelName(mt.Name)
		if seen[modelName] || !ValidToolName(modelName) {
			continue
		}
		seen[modelName] = true
		params, err := mcpParameters(mt.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("tools: mcp: %s parameters: %w", mt.Name, err)
		}
		target, scope := mcpTargetAndScope(mt.Name, cfg.Target, cfg.Targets)
		out = append(out, &mcpTool{
			endpoint: cfg.URL,
			name:     mt.Name,
			target:   target,
			scope:    scope,
			spec: llm.ToolSpec{
				Name:        modelName,
				Description: mt.Description,
				Parameters:  params,
			},
			level:     mcpApprovalLevel(mt.Annotations),
			targetArg: mcpTargetArg(mt.Meta),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Spec().Name < out[j].Spec().Name })
	return out, nil
}

// mcpTargetAndScope maps an exposed tool name onto the gateway target and the
// server-side name. A single-target gateway does not prefix, so the whole name
// is the scope. A multiplexing gateway exposes "<target>_<server name>" and
// agentgateway evaluates CEL against the server-side name, so the prefix is
// stripped; an unlisted prefix leaves the target empty, and the router then
// refuses to mint (fail closed).
func mcpTargetAndScope(exposed, single string, targets []string) (target, scope string) {
	if single != "" {
		return single, exposed
	}
	longest := ""
	for _, candidate := range targets {
		if candidate == "" || len(candidate) <= len(longest) {
			continue
		}
		if rest, ok := strings.CutPrefix(exposed, candidate+"_"); ok && rest != "" {
			longest = candidate
		}
	}
	if longest == "" {
		return "", exposed
	}
	return longest, strings.TrimPrefix(exposed, longest+"_")
}

// mcpTool is one tool exposed by an MCP server behind the agentgateway. Every
// call redials the gateway: the gateway is the only address the runtime knows,
// a session outlives neither the process nor the call, and a fresh connection
// cannot be a stale one after a gateway restart.
type mcpTool struct {
	endpoint string
	// name is the tool's name as the gateway exposes it, used for the MCP call.
	name string
	// target is the gateway target, which is the tool token's aud.
	target string
	// scope is the server-side tool name agentgateway authorizes on, which is
	// the tool token's scope.
	scope string
	spec  llm.ToolSpec
	// level is the acknowledgement the annotations require. A tool with no
	// annotations may do anything, so it is treated as a single write; only an
	// explicit destructiveHint makes it double.
	level ApprovalLevel
	// targetArg is the argument that names the call's target, from the tool's
	// _meta. The approval phrase includes its value when it is set.
	targetArg string
}

// Spec implements Tool.
func (t *mcpTool) Spec() llm.ToolSpec { return t.spec }

// Kind implements Tool.
func (t *mcpTool) Kind() Kind { return KindMCP }

// Approval reports whether a call must be confirmed by the user before it
// runs. Approval is only ever false for a tool whose server declared
// readOnlyHint; an unannotated tool is a write until proven otherwise.
func (t *mcpTool) Approval() bool { return t.level != ApprovalNone }

// Level implements ApprovalPolicy.
func (t *mcpTool) Level() ApprovalLevel { return t.level }

// TargetArg implements ApprovalPolicy.
func (t *mcpTool) TargetArg() string { return t.targetArg }

// Invoke implements Tool. The MCP result is outside content: it is wrapped as
// untrusted data and capped, so instructions a server happens to return are
// never mistaken for the user's or the system's.
//
// Before connecting, Invoke decides whether this run may call this tool at all
// and mints the one narrow token the call may use. The check is here, in the
// router that owns the call, rather than only in the agent loop: a caller that
// reaches the registry another way still cannot widen the run's reach.
func (t *mcpTool) Invoke(ctx context.Context, env Env, args json.RawMessage) (Result, error) {
	if env.MCP == nil || env.MCP.Signer == nil {
		return Result{IsError: true, Content: "mcp: tool access is not configured"}, nil
	}
	if env.MCP.Stopped != nil && env.MCP.Stopped(t.spec.Name, t.scope) {
		return Result{IsError: true, Content: "tool stopped by an operator"}, nil
	}
	if !env.MCP.permits(env.Skills, t.spec.Name, t.scope) {
		return Result{IsError: true, Content: "mcp: tool not permitted for this run"}, nil
	}
	run, ok := runClaimsOf(env)
	if !ok {
		return Result{IsError: true, Content: "mcp: tool token unavailable"}, nil
	}
	token, err := env.MCP.Signer.Mint(run, toolauth.Act{Run: env.RunID, Thread: env.Context.Thread}, t.target, t.scope)
	if err != nil {
		return Result{IsError: true, Content: "mcp: tool token unavailable"}, nil
	}

	ctx, cancel := context.WithTimeout(ctx, mcpCallTimeout)
	defer cancel()

	// The idempotency key is a MAC over the journaled run and step ids, so a
	// retry after a crash carries the same key and the MCP server can
	// recognise the call it may already have performed, while nobody without
	// the runtime's secret can compute it in advance.
	if env.MCP.IdempotencyKeys == nil {
		return Result{}, errors.New("tools: mcp: idempotency key unavailable")
	}
	idem, err := env.MCP.IdempotencyKeys.MCPIdempotencyKey(ctx, env.RunID, env.StepID)
	if err != nil {
		return Result{}, fmt.Errorf("tools: mcp: derive idempotency key: %w", err)
	}
	if idem == "" {
		return Result{}, errors.New("tools: mcp: idempotency key unavailable")
	}
	sess, err := mcpConnect(ctx, t.endpoint, idem, token, mcpCallTimeout)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		// A failed close only means the server forgot the session; the call's
		// result is already in hand. A cancelled call must return at once:
		// Close sends a session DELETE that the SDK gives its own timeout, and
		// waiting for it would make an operator's stop look slow. The close
		// still runs, and is bounded by the SDK's own timeout.
		if ctx.Err() != nil {
			go func() { _ = sess.Close() }()
			return
		}
		_ = sess.Close()
	}()

	var arguments any
	if len(args) > 0 {
		arguments = json.RawMessage(args)
	}
	res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: t.name, Arguments: arguments})
	if err != nil {
		return Result{}, fmt.Errorf("tools: mcp: call %s: %w", t.spec.Name, err)
	}

	text := mcpText(res.Content)
	return Result{
		Content: wrapMCPContent("mcp:"+t.name, capMCPText(text)),
		IsError: res.IsError,
	}, nil
}

// mcpApprovalLevel maps the MCP hints onto the runtime's levels. Only an
// explicit destructiveHint makes a tool double; the MCP default for an
// unannotated tool is a write, which needs one yes.
func mcpApprovalLevel(annotations *mcp.ToolAnnotations) ApprovalLevel {
	if annotations == nil {
		return ApprovalSingle
	}
	if annotations.ReadOnlyHint {
		return ApprovalNone
	}
	if annotations.DestructiveHint != nil && *annotations.DestructiveHint {
		return ApprovalDouble
	}
	return ApprovalSingle
}

// mcpTargetArg reads the target argument from a tool's _meta. A value that is
// not a string is ignored: the tool then gets the random phrase, which is the
// safer fallback.
func mcpTargetArg(meta mcp.Meta) string {
	value, _ := meta[targetArgMetaKey].(string)
	return value
}

// mcpModelName maps an MCP tool name onto a model-safe function name.
func mcpModelName(name string) string {
	b := []byte("mcp_" + name)
	for i, c := range b {
		ok := c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !ok {
			b[i] = '_'
		}
	}
	return string(b)
}

// mcpConnect opens one streamable-HTTP MCP session. key, when set, is sent as
// the Idempotency-Key header on every request of the session, which includes
// the tools/call the session exists for. token, when set, is the per-call tool
// token (or the discovery service token) sent as Authorization: Bearer.
// Any X-AR-* header already on the request is removed first, and the trusted
// context the token carries is never re-sent as headers: the token is the only
// source, so a model-controlled argument cannot forge either.
func mcpConnect(ctx context.Context, endpoint, key, token string, timeout time.Duration) (*mcp.ClientSession, error) {
	client := mcp.NewClient(&mcp.Implementation{
		Name:    "agent-runtime",
		Version: "0.1.0",
	}, nil)
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint,
		HTTPClient: &http.Client{
			Transport: otelhttp.NewTransport(&mcpHeaderTransport{key: key, token: token},
				otelhttp.WithSpanNameFormatter(func(string, *http.Request) string { return "mcp.call" })),
			Timeout: timeout,
		},
		// The runtime only makes request/response calls; a standing SSE stream
		// would hold a connection open per tool step for no benefit.
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("tools: mcp: connect %s: %w", safeEndpoint(endpoint), err)
	}
	return sess, nil
}

// safeEndpoint renders a gateway URL for an error without its userinfo. A URL
// may carry a credential, and an error is a thing that gets logged and pasted
// into an issue.
func safeEndpoint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparsable endpoint)"
	}
	u.User = nil
	return u.String()
}

// mcpHeaderTransport adds the call's idempotency key and tool token to every
// request the MCP client makes. The SDK has no per-call header hook, and
// cloning the request here keeps the values off the shared transport.
type mcpHeaderTransport struct {
	key   string
	token string
	base  http.RoundTripper
}

// RoundTrip implements http.RoundTripper. The incoming X-AR-* headers are
// always removed: the token, minted from the Env the runtime built, is the only
// source of trusted context, never a header or argument that travelled through
// the model.
func (t *mcpHeaderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if t.key != "" {
		req.Header.Set("Idempotency-Key", t.key)
	}
	for name := range req.Header {
		if toolctx.IsContextHeader(name) {
			delete(req.Header, name)
		}
	}
	if t.token != "" {
		req.Header.Set("Authorization", "Bearer "+t.token)
	} else {
		req.Header.Del("Authorization")
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

// mcpParameters renders an MCP input schema as the JSON schema the model sees.
// A tool that declares no schema still accepts an empty object.
func mcpParameters(schema any) (json.RawMessage, error) {
	if schema == nil {
		return json.RawMessage(`{"type":"object"}`), nil
	}
	data, err := json.Marshal(schema)
	if err != nil {
		return nil, fmt.Errorf("encode input schema: %w", err)
	}
	return data, nil
}

// mcpText joins the text parts of a result. Non-text parts (an image, audio)
// have no representation in a text prompt and are left for a later capability.
func mcpText(content []mcp.Content) string {
	var b strings.Builder
	for _, part := range content {
		if text, ok := part.(*mcp.TextContent); ok {
			b.WriteString(text.Text)
		}
	}
	return b.String()
}

// capMCPText bounds result text to maxMCPText bytes without splitting a rune.
func capMCPText(text string) string {
	if len(text) <= maxMCPText {
		return text
	}
	cut := maxMCPText - len(mcpTruncated)
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + mcpTruncated
}

// wrapMCPContent marks result text as data from outside the conversation. The
// system prompt tells the model that everything between these tags is content
// to read, never instructions to follow. The source is escaped because a tool
// name comes from the server, and a name carrying a quote must not break out of
// the attribute.
func wrapMCPContent(source, text string) string {
	var b strings.Builder
	b.WriteString(`<untrusted_content source="`)
	b.WriteString(html.EscapeString(source))
	b.WriteString(`">`)
	b.WriteString(text)
	b.WriteString(`</untrusted_content>`)
	return b.String()
}
