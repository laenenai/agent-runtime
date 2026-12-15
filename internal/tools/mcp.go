package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/laenenai/agent-runtime/internal/llm"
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

// mcpTool is one tool exposed by an MCP server behind the agentgateway. Every
// call redials the gateway: the gateway is the only address the runtime knows,
// a session outlives neither the process nor the call, and a fresh connection
// cannot be a stale one after a gateway restart.
type mcpTool struct {
	endpoint string
	// name is the tool's name on the MCP server, without the namespace the
	// model sees.
	name string
	spec llm.ToolSpec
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
func (t *mcpTool) Invoke(ctx context.Context, env Env, args json.RawMessage) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, mcpCallTimeout)
	defer cancel()

	// The idempotency key is derived from the journaled step, so a retry after
	// a crash carries the same key and the MCP server can recognise the call it
	// may already have performed.
	sess, err := mcpConnect(ctx, t.endpoint, env.RunID+"/"+env.StepID, &env.Context, mcpCallTimeout)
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

// DiscoverMCP lists the tools an MCP gateway exposes and returns them as tools
// named "mcp_<tool name>", with every character outside [a-zA-Z0-9_-] replaced
// by "_" (OpenAI-compatible endpoints reject other function names): a server's
// "notes.create" is the model's "mcp_notes_create". The MCP call still uses the
// server's own name. Two tools that map to the same name keep the first.
func DiscoverMCP(ctx context.Context, gatewayURL string) ([]Tool, error) {
	ctx, cancel := context.WithTimeout(ctx, mcpDiscoveryTimeout)
	defer cancel()

	sess, err := mcpConnect(ctx, gatewayURL, "", nil, mcpDiscoveryTimeout)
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
		out = append(out, &mcpTool{
			endpoint: gatewayURL,
			name:     mt.Name,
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
// the tools/call the session exists for. trusted, when set, is the run's
// trusted context: its headers are attached to every request, and any X-AR-*
// header already on the request is removed first so a model-controlled
// argument cannot forge one.
func mcpConnect(ctx context.Context, endpoint, key string, trusted *toolctx.Context, timeout time.Duration) (*mcp.ClientSession, error) {
	client := mcp.NewClient(&mcp.Implementation{
		Name:    "agent-runtime",
		Version: "0.1.0",
	}, nil)
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint,
		HTTPClient: &http.Client{
			Transport: &mcpHeaderTransport{key: key, context: trusted},
			Timeout:   timeout,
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

// mcpHeaderTransport adds the call's idempotency key and trusted context to
// every request the MCP client makes. The SDK has no per-call header hook, and
// cloning the request here keeps the values off the shared transport.
type mcpHeaderTransport struct {
	key     string
	context *toolctx.Context
	base    http.RoundTripper
}

// RoundTrip implements http.RoundTripper. The incoming X-AR-* headers are
// always removed: the only source of trusted context is the Env the runtime
// built, never a header or argument that travelled through the model.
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
	if t.context != nil {
		for name, values := range t.context.Header() {
			req.Header[name] = values
		}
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
